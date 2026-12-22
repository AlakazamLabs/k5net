//! What the daemon holds, and what it gives up after set-up.
//!
//! **Linux.** The daemon runs as root. Before it starts any thread it narrows itself
//! (`k5net_io::process::caps::restrict`): `no_new_privs` set; the bounding set cut to
//! what it keeps; the ambient and inheritable sets emptied; the effective and permitted
//! sets cut to
//!
//! - `CAP_NET_ADMIN`, always: `k5net up` opens `/dev/net/tun` (`TUNSETIFF`), sets the
//!   interface's addresses, MTU and flags, and adds the mesh's routes; `k5net down`
//!   removes them; each lane's socket asks for its receive buffer with `SO_RCVBUFFORCE`.
//!   `up` and `down` can come at any time, so it is kept for the life of the process.
//!   The running data loop itself changes no route on a network event (it tells the
//!   path manager); it needs the capability only for `up` and `down`.
//! - `CAP_NET_BIND_SERVICE`, only if a configured port is below 1024 (a lane's socket or
//!   the metrics endpoint), since `up` binds the lane sockets again each time.
//!
//! **With `tunnel off`** (the signer's machine only, `config`): there is no interface and
//! no route, so `CAP_NET_ADMIN` is not kept either: only `CAP_NET_BIND_SERVICE` for a
//! port below 1024, and else nothing. Such a daemon may start as a user of its own (its
//! systemd unit's `User=`), with no capability at all; as root it gives up every one.
//!
//! Everything else goes: `CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`, `CAP_SETUID`,
//! `CAP_NET_RAW` (nothing here opens a raw socket; `ping` goes through the tunnel's own
//! data path) and the rest. The user id stays 0: the key file and the control socket are
//! root's, and a uid of 0 with no `CAP_DAC_OVERRIDE` reads only what root owns.
//!
//! **macOS.** There are no capability sets, and a process can't give up part of root.
//! Opening a utun and changing routes through a `PF_ROUTE` socket need root (euid 0),
//! and `k5net up` and `down` do both at any time. So with `--user <name>` (the property
//! list's: `_k5net`, a system user the package makes) the daemon splits (`split`, macOS only;
//! `helper`): a root helper that opens the utun and changes the
//! mesh's routes on request, and refuses anything else; and everything else as that
//! user, with no way back to root. Without `--user` it keeps root for its life, as
//! before (a test, or a machine installed before the split).
//!
//! Before the split, the loop's files become the user's: the state directory and what
//! is in it (but `desk`, the token key files' directory on an admin's machine, which
//! stays root's), and the control and app sockets' directories, made first if missing.

use std::io;

use crate::config::Config;

/// Narrows what the process holds (module documentation) and says what it holds after,
/// in one line. Call it before any thread starts: on Linux capabilities belong to a
/// thread, and threads made later inherit what is left.
#[cfg(target_os = "linux")]
pub fn drop_privileges(cfg: &Config) -> io::Result<String> {
    use k5net_io::process::caps;
    let mut keep = if cfg.tunnel {
        1u64 << caps::NET_ADMIN
    } else {
        0
    };
    if cfg.low_port() {
        keep |= 1u64 << caps::NET_BIND_SERVICE;
    }
    let c = caps::restrict(keep)?;
    Ok(format!(
        "uid {}; capabilities effective [{}] permitted [{}] bounding [{}]; no_new_privs {}",
        k5net_io::process::euid(),
        caps::names(c.effective).join(" "),
        caps::names(c.permitted).join(" "),
        caps::names(c.bounding).join(" "),
        c.no_new_privs
    ))
}

/// Says what the process holds: on macOS, root for its life (module documentation);
/// with `tunnel off`, what it was started with (it needs nothing).
#[cfg(target_os = "macos")]
pub fn drop_privileges(cfg: &Config) -> io::Result<String> {
    if !cfg.tunnel {
        return Ok(format!(
            "uid {}; `tunnel off`: no interface or route, so nothing here needs root",
            k5net_io::process::euid()
        ));
    }
    Ok(format!(
        "uid {}; root kept for the life of the process (macOS has no capability sets, and \
         `up` and `down` open a utun and change routes at any time)",
        k5net_io::process::euid()
    ))
}

/// The macOS split (module documentation): the loop's files given to `user`, the socket
/// pair made, the fork; the child serves as the root helper and never returns; the
/// parent becomes `user`, installs its end of the helper, and says what it holds, in one
/// line. Call it before any thread starts.
#[cfg(target_os = "macos")]
pub fn split(cfg: &Config, user: &str) -> io::Result<String> {
    use std::os::unix::net::UnixStream;

    use k5net_io::process::{self, Forked};

    use crate::helper;

    let (uid, gid) = process::user_ids(user)?;
    if uid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("user {user} is root: the loop must run as a user of its own"),
        ));
    }
    give_tree(&cfg.state_dir, uid, gid, true)?;
    let mut dirs: Vec<&std::path::Path> = cfg.socket.parent().into_iter().collect();
    if let Some(p) = &cfg.user_socket {
        dirs.extend(p.parent());
    }
    for d in dirs {
        std::fs::create_dir_all(d)?;
        process::chown(d, uid, gid)?;
    }
    // The log file (opened already, as root): the user's, so that the loop can open it
    // again on `SIGHUP`.
    if let Some(f) = &cfg.log_file {
        process::chown(f, uid, gid)?;
    }
    let (loop_end, helper_end) = UnixStream::pair()?;
    match process::fork()? {
        Forked::Child => {
            drop(loop_end);
            let code = match process::ignore_signals(&[
                process::SIGTERM,
                process::SIGINT,
                process::SIGHUP,
            ])
            .and_then(|()| helper::serve(&helper_end, &cfg.mesh, &mut helper::Os))
            {
                Ok(()) => 0,
                Err(e) => {
                    let _ = crate::log::reopen();
                    crate::log::warn("helper", &[("why", &e.to_string())]);
                    1
                }
            };
            std::process::exit(code);
        }
        Forked::Parent(pid) => {
            drop(helper_end);
            process::become_user(uid, gid)?;
            helper::install(helper::Helper::new(loop_end)?).map_err(io::Error::other)?;
            Ok(format!(
                "uid {} ({user}), and no way back to root; the root helper is process {pid}: \
                 it opens the utun and changes the mesh's routes, and refuses anything else",
                k5net_io::process::euid()
            ))
        }
    }
}

/// Gives `path` and everything under it to `uid` (links themselves, never what they
/// point at); at the top (`top`), a directory named `desk` is left as it is.
#[cfg(target_os = "macos")]
fn give_tree(path: &std::path::Path, uid: u32, gid: u32, top: bool) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    k5net_io::process::chown(path, uid, gid)?;
    if meta.is_dir() {
        for e in std::fs::read_dir(path)? {
            let e = e?;
            if top && e.file_name() == "desk" {
                continue;
            }
            give_tree(&e.path(), uid, gid, false)?;
        }
    }
    Ok(())
}
