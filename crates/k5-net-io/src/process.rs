//! The process (Linux and macOS): the user it runs as, the user at the other end of a
//! Unix socket, a pipe that signals arrive on, and on Linux its capabilities.
//!
//! - [`euid`] and [`peer_uid`]: the daemon's control socket admits only root, by the
//!   user id the kernel recorded for the connecting process (`SO_PEERCRED` on Linux,
//!   `getpeereid` on macOS), not by anything the client says.
//! - [`Signals`]: `SIGTERM` and `SIGINT` turned into a byte on a pipe, which a poll(2)
//!   loop waits on with its other descriptors (the self-pipe pattern: the handler only
//!   writes one byte, which is async-signal-safe).
//! - `caps` (Linux): reading and narrowing the capability sets.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "linux")]
use crate::linux::sys;
#[cfg(target_os = "macos")]
use crate::macos::sys;

/// `SIGTERM`.
pub const SIGTERM: i32 = libc::SIGTERM;
/// `SIGINT`.
pub const SIGINT: i32 = libc::SIGINT;
/// `SIGHUP`: the daemon opens its log file again (after a rotation).
pub const SIGHUP: i32 = libc::SIGHUP;

/// The effective user id of this process.
pub fn euid() -> u32 {
    sys::geteuid()
}

/// The effective group id of this process: a sealed signer key in systemd's credentials
/// directory may be this group's (k5-net's `read_sealed_key`).
pub fn egid() -> u32 {
    // SAFETY: getegid takes no arguments, reads no memory and cannot fail.
    unsafe { libc::getegid() }
}

/// The user id of the process at the other end of a connected Unix socket, as the kernel
/// recorded it when it connected.
pub fn peer_uid(sock: &impl AsRawFd) -> io::Result<u32> {
    sys::peer_uid(sock)
}

static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Signals as bytes on a pipe. One per process: the handler is process-wide.
pub struct Signals {
    read: File,
    /// The write end, kept open for the handler for as long as this lives.
    _write: OwnedFd,
}

impl Signals {
    /// Installs the handler for each of `signals` (`SA_RESTART`). A second call in the
    /// same process is refused (`AlreadyExists`): there is one handler.
    pub fn install(signals: &[i32]) -> io::Result<Signals> {
        if INSTALLED.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the signal handler is already installed in this process",
            ));
        }
        let (r, w) = sys::pipe()?;
        sys::install_signal_pipe(w.as_raw_fd(), signals)?;
        Ok(Signals {
            read: File::from(r),
            _write: w,
        })
    }

    /// The next signal that arrived, if one did. Never blocks.
    pub fn take(&mut self) -> Option<i32> {
        let mut b = [0u8; 1];
        match self.read.read(&mut b) {
            Ok(1) => Some(i32::from(b[0])),
            _ => None,
        }
    }
}

impl AsFd for Signals {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.read.as_fd()
    }
}

/// A user's id and primary group id, by its name (`getpwnam_r`).
pub fn user_ids(name: &str) -> io::Result<(u32, u32)> {
    let c = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a user name with a NUL"))?;
    // SAFETY: a zeroed passwd is a valid out-parameter; getpwnam_r writes it and points
    // its strings into `buf`, which lives across the call; only the two ids are read.
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0 as libc::c_char; 4096];
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        let r = libc::getpwnam_r(c.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut out);
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r));
        }
        if out.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no user named {name}"),
            ));
        }
        Ok((pwd.pw_uid, pwd.pw_gid))
    }
}

/// Becomes user `uid` with group `gid` and no other group, for good: the supplementary
/// groups, the group ids and the user ids (real, effective and saved) are all set, and
/// then it is checked that every id is the new one and that a `setuid(0)` fails. Only
/// root can call it with effect. Call it before any thread starts.
pub fn become_user(uid: u32, gid: u32) -> io::Result<()> {
    if uid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "becoming root is not giving it up",
        ));
    }
    let groups = [gid as libc::gid_t];
    // SAFETY: plain system calls on ids; `groups` lives across the call.
    unsafe {
        if libc::setgroups(1 as _, groups.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setgid(gid) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setuid(uid) != 0 {
            return Err(io::Error::last_os_error());
        }
        let ids = (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        );
        if ids != (uid, uid, gid, gid) {
            return Err(io::Error::other(format!(
                "after the change the ids are uid {} euid {} gid {} egid {}",
                ids.0, ids.1, ids.2, ids.3
            )));
        }
        if libc::setuid(0) == 0 {
            return Err(io::Error::other(
                "root could be taken back after the change",
            ));
        }
    }
    Ok(())
}

/// Which side of a [`fork`] this is.
#[derive(Debug, PartialEq, Eq)]
pub enum Forked {
    /// The new process.
    Child,
    /// The process that called it, with the child's process id.
    Parent(i32),
}

/// `fork(2)`. Only before any thread starts: the child has the calling thread alone.
pub fn fork() -> io::Result<Forked> {
    // SAFETY: called before any other thread exists (the caller's promise), so the child
    // inherits no lock held by another thread.
    let pid = unsafe { libc::fork() };
    match pid {
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(Forked::Child),
        p => Ok(Forked::Parent(p)),
    }
}

/// Ignores each of `signals` from now on (`SIG_IGN`): the macOS root helper outlives a
/// `SIGTERM` sent to its process group, and ends when the loop's end of its socket
/// closes.
pub fn ignore_signals(signals: &[i32]) -> io::Result<()> {
    for &s in signals {
        // SAFETY: setting a signal's disposition to "ignore" runs no handler code.
        if unsafe { libc::signal(s, libc::SIG_IGN) } == libc::SIG_ERR {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Points standard error at the file `path` from now on: opened (made with `mode` if it
/// is missing) for appending, close-on-exec, and put in place of descriptor 2, so that
/// every line written to standard error, a panic's included, goes there. Called again
/// after the file was rotated away, it opens the new one.
pub fn redirect_stderr(path: &std::path::Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(mode)
        .open(path)?;
    // SAFETY: dup2 onto descriptor 2 of a descriptor this process owns; `f` is closed
    // after, and 2 stays open on the file.
    if unsafe { libc::dup2(f.as_raw_fd(), 2) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Gives `path` (not what it links to) to `uid` and `gid`.
pub fn chown(path: &std::path::Path, uid: u32, gid: u32) -> io::Result<()> {
    std::os::unix::fs::lchown(path, Some(uid), Some(gid))
}

/// Linux capabilities: what a thread holds, and narrowing it.
///
/// Capabilities belong to a thread. A thread made after [`caps::restrict`] inherits what
/// is left, so the daemon narrows them first, before it starts any thread.
#[cfg(target_os = "linux")]
pub mod caps {
    use std::io;

    use super::sys;

    /// `CAP_SETPCAP`.
    pub const SETPCAP: u32 = 8;
    /// `CAP_NET_BIND_SERVICE`.
    pub const NET_BIND_SERVICE: u32 = 10;
    /// `CAP_NET_ADMIN`.
    pub const NET_ADMIN: u32 = 12;
    /// `CAP_NET_RAW`.
    pub const NET_RAW: u32 = 13;

    /// A thread's capability sets, as bit masks (bit `n` is capability `n`), and its
    /// `no_new_privs` flag, as `/proc/thread-self/status` gives them.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Caps {
        /// `CapInh`.
        pub inheritable: u64,
        /// `CapPrm`.
        pub permitted: u64,
        /// `CapEff`.
        pub effective: u64,
        /// `CapBnd`.
        pub bounding: u64,
        /// `CapAmb`.
        pub ambient: u64,
        /// `NoNewPrivs`.
        pub no_new_privs: bool,
    }

    /// The names of the capabilities set in `mask` that this code names, and the
    /// numbers of the rest (`cap_<n>`).
    pub fn names(mask: u64) -> Vec<String> {
        (0..64)
            .filter(|n| mask & (1u64 << n) != 0)
            .map(|n| match n {
                SETPCAP => "CAP_SETPCAP".to_string(),
                NET_BIND_SERVICE => "CAP_NET_BIND_SERVICE".to_string(),
                NET_ADMIN => "CAP_NET_ADMIN".to_string(),
                NET_RAW => "CAP_NET_RAW".to_string(),
                n => format!("cap_{n}"),
            })
            .collect()
    }

    /// Parses the capability lines of a `/proc/<pid>/status` file.
    pub fn parse_status(text: &str) -> Option<Caps> {
        let hex = |name: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(name))
                .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        };
        Some(Caps {
            inheritable: hex("CapInh:")?,
            permitted: hex("CapPrm:")?,
            effective: hex("CapEff:")?,
            bounding: hex("CapBnd:")?,
            ambient: hex("CapAmb:").unwrap_or(0),
            no_new_privs: text
                .lines()
                .find_map(|l| l.strip_prefix("NoNewPrivs:"))
                .is_some_and(|v| v.trim() == "1"),
        })
    }

    /// The calling thread's sets now.
    pub fn current() -> io::Result<Caps> {
        let text = std::fs::read_to_string("/proc/thread-self/status")?;
        parse_status(&text).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "/proc/thread-self/status has no capability lines",
            )
        })
    }

    /// Narrows the calling thread to the capabilities in `keep` (a bit mask) that it
    /// has: `no_new_privs` set; every other capability dropped from the bounding set (if
    /// the thread may, that is if it holds `CAP_SETPCAP`; otherwise the bounding set is
    /// left, and the effective and permitted sets are still narrowed); the ambient set
    /// cleared; effective and permitted set to what it had of `keep`, inheritable to none.
    /// Returns the sets after.
    pub fn restrict(keep: u64) -> io::Result<Caps> {
        sys::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0)?;
        let (eff, prm, _) = sys::capget()?;
        if eff & (1u64 << SETPCAP) != 0 {
            let last: u32 = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(40)
                .min(63);
            for cap in 0..=last {
                if keep & (1u64 << cap) != 0 {
                    continue;
                }
                match sys::prctl(libc::PR_CAPBSET_DROP, libc::c_ulong::from(cap), 0) {
                    Ok(_) => {}
                    Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        match sys::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0,
        ) {
            Ok(_) => {}
            // A kernel before 4.3 has no ambient set.
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {}
            Err(e) => return Err(e),
        }
        let k = prm & keep;
        sys::capset(k, k, 0)?;
        current()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn root_is_found_by_name_and_a_made_up_user_is_not() {
        assert_eq!(user_ids("root").unwrap().0, 0);
        let e = user_ids("k5net-no-such-user-here").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
    }

    #[test]
    fn becoming_root_is_refused_and_another_user_needs_root() {
        assert_eq!(
            become_user(0, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        if euid() != 0 {
            // Not root (a compute job): the change is refused by the kernel, and nothing
            // changed.
            let before = euid();
            assert!(become_user(before + 1, before + 1).is_err());
            assert_eq!(euid(), before);
        }
    }

    /// The effective ids are the ones `id` prints for this process (`id -u`, `id -g`: the
    /// effective user and group).
    #[test]
    fn the_effective_ids_are_the_ones_id_prints() {
        let id = |flag: &str| -> u32 {
            let out = std::process::Command::new("id").arg(flag).output().unwrap();
            assert!(out.status.success(), "id {flag}: {out:?}");
            String::from_utf8(out.stdout)
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        };
        assert_eq!(euid(), id("-u"));
        assert_eq!(egid(), id("-g"));
    }

    #[test]
    fn the_peer_of_a_socket_pair_is_this_process() {
        let (a, b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), euid());
        assert_eq!(peer_uid(&b).unwrap(), euid());
        drop((a, b));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn capability_lines_parse() {
        let text = "Name:\tx\nCapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\n\
                    CapEff:\t0000000000001000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n\
                    NoNewPrivs:\t1\n";
        let c = caps::parse_status(text).unwrap();
        assert_eq!(c.effective, 1 << caps::NET_ADMIN);
        assert_eq!(c.permitted, 0x1ff_ffff_ffff);
        assert!(c.no_new_privs);
        assert_eq!(caps::names(c.effective), vec!["CAP_NET_ADMIN"]);
        assert!(caps::parse_status("Name:\tx\n").is_none());
    }

    /// On a thread of its own (capabilities are per thread), narrowing to
    /// `CAP_NET_ADMIN` leaves nothing else in the effective, permitted, inheritable or
    /// ambient sets, sets `no_new_privs`, and, if the thread could, leaves nothing else
    /// in the bounding set either. As root that is a real drop; as another user (a
    /// compute job), a narrowing of what little it had.
    #[cfg(target_os = "linux")]
    #[test]
    fn narrowing_leaves_only_what_was_kept() {
        let keep = 1u64 << caps::NET_ADMIN;
        let (before, after) = std::thread::spawn(move || {
            let before = caps::current().unwrap();
            (before, caps::restrict(keep).unwrap())
        })
        .join()
        .unwrap();
        assert_eq!(after.effective & !keep, 0, "{after:?}");
        assert_eq!(after.permitted & !keep, 0, "{after:?}");
        assert_eq!(after.inheritable, 0);
        assert_eq!(after.ambient, 0);
        assert!(after.no_new_privs);
        assert_eq!(after.effective, before.permitted & keep);
        if before.effective & (1 << caps::SETPCAP) != 0 {
            assert_eq!(after.bounding & !keep, 0, "{after:?}");
        }
        // This thread kept what it had.
        assert_eq!(caps::current().unwrap().permitted, before.permitted);
    }
}
