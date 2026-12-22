//! The daemon's local control socket: where `k5net-ctl` (and `k5net <command>`) reach it.
//! The protocol is `k5net_ctl::local`'s.
//!
//! - **Root only.** The socket is made mode 0600 in a directory of mode 0700 that this
//!   process's user owns ([`bind_socket`] refuses a directory another user owns), and
//!   every connection's user id, as the kernel recorded it when it connected
//!   (`SO_PEERCRED` on Linux, `getpeereid` on macOS), must be root's: any other is
//!   answered "refused" and closed. The id comes from the kernel, never from the client.
//!   For tests, [`Access`] is the seam: the user allowed, and where the peer's id is read.
//! - **One request a connection,** each on a thread of its own, at most
//!   [`MAX_CONNECTIONS`] at once. `up` and `down` hold the daemon's lock while they run;
//!   the others take it only to copy what they need.
//! - **Every answer says what to do next** when something failed, and `--json` gives the
//!   same as one JSON object.
//! - **Version 2** (`k5net_ctl::local::Request2`) carries the control plane's commands to
//!   the node ([`crate::node::run::Port`]), each answered in the node's own `handle` call
//!   (A11). A body given as a path is read here, as root, at most
//!   `k5net_ctl::local::MAX_FILE` bytes; `export`'s path is written here, as a new file of
//!   mode 0600, and so is a join decision's add entry. A connection whose body is a path
//!   (an `import`, a large `submit`) gets 30 s, the others 5 s. Version 1's requests are
//!   answered as before.
//! - **Joining** (control §9): `join` is answered with a line at each new stage of the
//!   join as the node's status gives it (the CHECK CODE among them) until the machine is
//!   a member, the join ends, or `k5net_ctl::cli::JOIN_FOLLOW_S` pass. `invite issue`
//!   reads the invite and the file of its code here (the code file must be its owner's
//!   alone), derives the join key and the check key from the code (control §9.1),
//!   refuses a code that is not the invite's, and gives the node both: the check key
//!   first (interface v2.13). A decision's yes names the new file for the add entry,
//!   checked before anything is decided; if it can't be written after the hub was told
//!   yes, the entry goes to a new file in the state directory, and the answer says where.
//! - **Stopped (A10):** while the node's alarm says it stopped, the tunnel is kept down
//!   and every command is answered with the alarm (`doctor` adds its own report).

use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use k5net_ctl::json::Json;
use k5net_ctl::local::{
    self, Body, Command, Confirm, Kind, MAX_FILE, MAX_REQUEST_V2, Request, Request2, Response,
    VERSION2,
};
#[cfg(target_os = "linux")]
use k5net_io::linux::wait_readable;
#[cfg(target_os = "macos")]
use k5net_io::macos::wait_readable;
use k5net_io::process::Signals;
use k5net_path::{State, Via};
use k5p::endpoint::Refused;
use k5p_crypto::Selected;
use k5p_crypto::Zeroizing;

use crate::daemon::{self, Daemon, Device, DownReport, Live, TrafficView, ping_pair, resolve};
use crate::hex;
use crate::log;
use crate::metrics::{path_label, state_name};
use crate::paths::socket_of;
use crate::tap::echo_request;

/// The most connections handled at once.
pub const MAX_CONNECTIONS: usize = 8;
/// How long a connection may take: a request, and its answer.
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one whose body is a file may take (an `import` of up to 16 MiB).
pub const FILE_TIMEOUT: Duration = Duration::from_secs(30);

/// Who may use the socket.
#[derive(Clone, Copy)]
pub struct Access {
    /// The user id allowed: 0 (root), except in tests.
    pub uid: u32,
    /// Reads the user id of a connection's peer from the kernel.
    pub peer_uid: fn(&UnixStream) -> io::Result<u32>,
}

impl Access {
    /// Root only, by the kernel's record.
    pub fn root() -> Access {
        Access {
            uid: 0,
            peer_uid: |s| k5net_io::process::peer_uid(s),
        }
    }
}

/// Makes the control socket at `path`: its directory made if missing and set to 0700
/// (refused if another user owns it), a stale socket of a daemon that is gone removed
/// (a live one refuses: another daemon runs), and the socket made 0600.
pub fn bind_socket(path: &Path) -> io::Result<UnixListener> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "the socket needs a directory")
        })?;
    std::fs::create_dir_all(dir)?;
    let meta = std::fs::metadata(dir)?;
    let me = k5net_io::process::euid();
    if meta.uid() != me {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is owned by user {}, not by this process's user {me}: the control socket's \
                 directory must be the daemon's own",
                dir.display(),
                meta.uid()
            ),
        ));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    if std::fs::symlink_metadata(path).is_ok() {
        if UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "a daemon already answers on {}: stop it first (only one runs at a time)",
                    path.display()
                ),
            ));
        }
        std::fs::remove_file(path)?;
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    l.set_nonblocking(true)?;
    Ok(l)
}

/// Why the serving loop ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// A signal (its number).
    Signal(i32),
    /// The stop flag.
    Stopped,
}

/// Serves the control socket until a signal arrives on `signals` or `stop` is set; then
/// takes the tunnel down, waits (at most 3 s) for the connections being handled, and
/// removes the socket. Returns why it ended and what `down` found.
pub fn serve<D: Device>(
    daemon: Arc<Mutex<Daemon<D>>>,
    listener: UnixListener,
    socket: &Path,
    access: Access,
    mut signals: Option<&mut Signals>,
    stop: &AtomicBool,
) -> io::Result<(Ended, Option<DownReport>)> {
    let active = Arc::new(AtomicUsize::new(0));
    let shutting = Arc::new(AtomicBool::new(false));
    let ended = loop {
        if stop.load(Ordering::Relaxed) {
            break Ended::Stopped;
        }
        if let Some(s) = signals.as_deref_mut()
            && let Some(sig) = s.take()
        {
            // `SIGHUP`: the log file was rotated (newsyslog, macOS); open it again.
            if sig == k5net_io::process::SIGHUP {
                match log::reopen() {
                    Ok(true) => log::info("log-reopened", &[]),
                    Ok(false) => {}
                    Err(e) => log::warn("log-reopen-failed", &[("why", &e.to_string())]),
                }
                continue;
            }
            break Ended::Signal(sig);
        }
        keep_stopped_down(&daemon);
        look_at_forwarding(&daemon);
        let ready = match signals.as_deref() {
            Some(s) => wait_readable(&[listener.as_fd(), s.as_fd()], 100)?,
            None => wait_readable(&[listener.as_fd()], 100)?,
        };
        if !ready {
            continue;
        }
        let Ok((stream, _)) = listener.accept() else {
            continue;
        };
        if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::AcqRel);
            let mut s = stream;
            let _ = s.set_nonblocking(false);
            let _ = local::write_frame(
                &mut s,
                &Response::new(Kind::Failed, "the daemon is busy: try again in a moment").encode(),
            );
            continue;
        }
        let (d, a, sh) = (
            Arc::clone(&daemon),
            Arc::clone(&active),
            Arc::clone(&shutting),
        );
        let spawned = std::thread::Builder::new()
            .name("k5net-control".into())
            .spawn(move || {
                handle(&d, stream, access, &sh);
                a.fetch_sub(1, Ordering::AcqRel);
            });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::AcqRel);
        }
    };
    match ended {
        Ended::Signal(sig) => log::info("signal", &[("signal", &sig), ("doing", &"shutting down")]),
        Ended::Stopped => log::info("stop", &[("doing", &"shutting down")]),
    }
    shutting.store(true, Ordering::Relaxed);
    // The node first: what it saves in answer to the shutdown is waited for (A12).
    daemon
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .shutdown_control();
    let report = daemon.lock().unwrap_or_else(PoisonError::into_inner).down();
    let t0 = Instant::now();
    while active.load(Ordering::Acquire) > 0 && t0.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(listener);
    let _ = std::fs::remove_file(socket);
    Ok((ended, report))
}

/// A node that has stopped keeps the tunnel down (A10): taken down if it is up. Not
/// waited for when another request holds the daemon.
fn keep_stopped_down<D: Device>(daemon: &Mutex<Daemon<D>>) {
    let Ok(mut d) = daemon.try_lock() else {
        return;
    };
    if d.live().is_some()
        && let Some(a) = d.stopped()
    {
        log::warn(
            "node-stopped",
            &[("alarm", &a), ("doing", &"taking the tunnel down")],
        );
        d.down();
    }
}

/// Policy §3.3 while the tunnel is up: the host's forwarding switches read again when a
/// look is due (every 30 s, `Daemon::forwarding_tick`). Here, in the loop that already
/// minds the daemon (`keep_stopped_down`), rather than on a lane or the control plane's
/// thread: a read is a system call (procfs, or two `sysctl`s) that has no place in the
/// data loop, and the switches, the configuration and the alarm are the daemon's. Not
/// waited for when another request holds the daemon: the look stays due, and is made at
/// the next turn, 100 ms on.
fn look_at_forwarding<D: Device>(daemon: &Mutex<Daemon<D>>) {
    let Ok(mut d) = daemon.try_lock() else {
        return;
    };
    let now = d.now_ms();
    d.forwarding_tick(now);
}

fn send(s: &mut UnixStream, kind: Kind, text: impl Into<String>) -> io::Result<()> {
    local::write_frame(s, &Response::new(kind, text).encode())
}

/// A refusal: the connection's last frame, delivered before the socket closes
/// (`local::last_answer`: the writing half shut, and the request the caller may still be
/// writing read and dropped, so its write never meets a closed socket).
fn refuse(s: &mut UnixStream, text: impl Into<String>) -> io::Result<()> {
    local::last_answer(
        s,
        &Response::new(Kind::Refused, text).encode(),
        4 + MAX_REQUEST_V2,
    )
}

/// One connection: the access check, one request, its answer.
pub fn handle<D: Device>(
    daemon: &Mutex<Daemon<D>>,
    mut s: UnixStream,
    access: Access,
    shutting: &AtomicBool,
) {
    let _ = s.set_nonblocking(false);
    let _ = s.set_read_timeout(Some(CONNECTION_TIMEOUT));
    let _ = s.set_write_timeout(Some(CONNECTION_TIMEOUT));
    match (access.peer_uid)(&s) {
        Ok(uid) if uid == access.uid => {}
        Ok(uid) => {
            log::warn("control-refused", &[("uid", &uid)]);
            let _ = refuse(
                &mut s,
                "refused: the control socket is root's. Run this as root (sudo k5net ...)",
            );
            return;
        }
        Err(e) => {
            let _ = refuse(
                &mut s,
                format!("refused: the caller's user could not be read: {e}"),
            );
            return;
        }
    }
    let body = match local::read_frame(&mut s, MAX_REQUEST_V2) {
        Ok(Some(b)) => b,
        Ok(None) => return,
        Err(e) => {
            let _ = send(
                &mut s,
                Kind::BadRequest,
                format!("a bad request frame: {e}"),
            );
            return;
        }
    };
    let req = match body.first() {
        Some(&VERSION2) => match Request2::decode(&body) {
            Ok(r) => r,
            Err(e) => {
                let _ = send(&mut s, Kind::BadRequest, e.to_string());
                return;
            }
        },
        _ => match Request::decode(&body) {
            Ok(r) => Request2::from_v1(&r),
            Err(e) => {
                let _ = send(&mut s, Kind::BadRequest, e.to_string());
                return;
            }
        },
    };
    drop(body);
    log::debug("control", &[("command", &req.command.name())]);
    let stopped = lock(daemon).stopped();
    if let Some(a) = stopped {
        let dir = lock(daemon).config().state_dir.display().to_string();
        let msg = format!(
            "stopped: the control plane raised \"{a}\". The daemon stays up with the tunnel \
             down and answers every command with this; mend what it names (the state \
             directory: {dir}) and restart the daemon"
        );
        let (_, extra) = if req.command == Command::Doctor {
            doctor(daemon, &req.as_v1().expect("doctor is version 1's"))
        } else {
            (Kind::Done, String::new())
        };
        let text = if req.json {
            let mut j = Json::new();
            j.begin_object()
                .key("ok")
                .bool(false)
                .key("stopped")
                .str(&a)
                .key("error")
                .str(&msg)
                .end_object();
            j.finish()
        } else if extra.is_empty() {
            msg
        } else {
            format!("{msg}\n{extra}")
        };
        let _ = send(&mut s, Kind::Failed, text);
        return;
    }
    let Some(v1) = req.as_v1() else {
        let (kind, text) = node_command(daemon, req, &mut s, shutting);
        let _ = send(&mut s, kind, text);
        return;
    };
    let req = v1;
    let (kind, text) = match req.command {
        Command::Up => up(&mut lock(daemon), &req),
        Command::Down => down(&mut lock(daemon), &req),
        Command::Status => status(daemon, &req),
        Command::Ping => ping(daemon, &req),
        Command::Doctor => doctor(daemon, &req),
        Command::Trace => trace(daemon, &req, &mut s, shutting),
        Command::DevPacing => dev_pacing(daemon, &req),
        Command::Connect => connect(daemon, &req),
        Command::Watch => (
            Kind::BadRequest,
            "watch is answered on the app's socket only (`user-socket`)".into(),
        ),
        _ => (
            Kind::BadRequest,
            "a version 2 command in a version 1 request".into(),
        ),
    };
    let text = match req.command {
        Command::Status | Command::Doctor => with_node(daemon, text, req.json),
        _ => text,
    };
    let _ = send(&mut s, kind, text);
}

/// What the status's line on the last `HEAD` begins with; `k5net suspend` reads the
/// number after it (control §7: no notice is signed on stale knowledge).
pub const LAST_HEAD: &str = "last HEAD from a hub or the signer: ";

/// Status and doctor: the node's view added, if the daemon has a node (as a `node`
/// object in JSON).
pub(crate) fn with_node<D: Device>(daemon: &Mutex<Daemon<D>>, text: String, json: bool) -> String {
    let (view, clock_ms) = {
        let d = lock(daemon);
        (d.node_view(), d.now_ms())
    };
    let Some(v) = view else {
        return text;
    };
    let summary = crate::node::run::summary(&v);
    let now = crate::node::suspensions::unix_now();
    let head_s = v.last_head_ms.map(|at| clock_ms.saturating_sub(at) / 1000);
    // The control plane's alarms, then K5P §8.6's (draft 104), which are kept apart so
    // that they take no other alarm's place.
    let alarms: Vec<String> = v
        .alarms
        .iter()
        .cloned()
        .chain(pair_key_alarm_words(daemon))
        .collect();
    if json {
        let Some(head) = text.strip_suffix('}') else {
            return text;
        };
        let mut j = Json::new();
        j.begin_object()
            .key("ready")
            .bool(v.ready)
            .key("stopped")
            .bool(v.stopped.is_some())
            .key("rules")
            .num(v.rules.len() as u64)
            .key("policy_members")
            .num(v.policy_members as u64)
            .key("summary")
            .str(&summary)
            .key("frozen")
            .bool(v.frozen)
            .key("rotation")
            .str(v.rotation.as_deref().unwrap_or(""))
            .key("device_key_next")
            .str(
                &v.next_device
                    .map(|p| crate::hex::encode(&p))
                    .unwrap_or_default(),
            )
            .key("last_head_s")
            .opt_num(head_s)
            .key("suspensions")
            .begin_array();
        for s in &v.suspensions {
            s.json(&mut j, now);
        }
        j.end_array().key("alarms").begin_array();
        for a in &alarms {
            j.str(a);
        }
        j.end_array().end_object();
        let sep = if head.ends_with('{') { "" } else { "," };
        format!("{head}{sep}\"node\":{}}}", j.finish())
    } else {
        let mut t = format!("{text}\ncontrol plane: {summary}");
        if v.frozen {
            let _ = write!(t, "\n  {FROZEN_LINE}");
        }
        for s in &v.suspensions {
            let _ = write!(t, "\n  {}", s.words(now));
        }
        let _ = write!(t, "\n  {LAST_HEAD}");
        let _ = match head_s {
            Some(s) => write!(t, "{s} s ago"),
            None => write!(t, "none since this daemon started"),
        };
        if let Some(r) = &v.rotation {
            let _ = write!(t, "\n  rotation: {r}");
        }
        if let Some(next) = &v.next_device {
            let _ = write!(
                t,
                "\n  next device key: {} (given at this start)",
                crate::hex::encode(next)
            );
        }
        for a in &alarms {
            let _ = write!(t, "\n  alarm: {a}");
        }
        for r in &v.rules {
            let _ = write!(t, "\n  rule: {r:?}");
        }
        t
    }
}

/// The alarms of wrong pair-key tags shown now (K5P §8.6, draft 104), in words: none
/// while the tunnel is down.
fn pair_key_alarm_words<D: Device>(daemon: &Mutex<Daemon<D>>) -> Vec<String> {
    let Some(live) = lock(daemon).live() else {
        return Vec::new();
    };
    let now = live.now_ms();
    live.observer
        .pair_key_alarms(now)
        .iter()
        .map(|a| a.words(now))
        .collect()
}

/// K5P §8.6 (draft 104): each peer's alarm of wrong pair-key tags, as status's JSON
/// gives it (`pair_key_alarms`): the peer, the wrong tags counted since it was raised,
/// how long ago the last was, the address it was counted against, and whether pair-key
/// frames from that address are being ignored now.
pub fn pair_key_alarms_json(
    j: &mut Json,
    alarms: &[crate::pair_key_alarm::PairKeyAlarm],
    now_ms: u64,
) {
    j.key("pair_key_alarms").begin_array();
    for a in alarms {
        j.begin_object()
            .key("peer")
            .str(&hex::encode(&a.peer))
            .key("count")
            .num(a.count)
            .key("last_ms_ago")
            .num(now_ms.saturating_sub(a.last_ms))
            .key("address")
            .str(&a.address_words())
            .key("muted")
            .bool(a.muted_at(now_ms))
            .end_object();
    }
    j.end_array();
}

/// A body: the bytes, or the file a path names, read as root (at most
/// [`MAX_FILE`] bytes, a regular file). Erased when dropped.
fn read_body(body: Body) -> Result<Zeroizing<Vec<u8>>, String> {
    use std::io::Read as _;
    match body {
        Body::None => Ok(Zeroizing::new(Vec::new())),
        Body::Bytes(b) => Ok(Zeroizing::new(b)),
        Body::Path(p) => {
            let f = std::fs::File::open(&p).map_err(|e| format!("{p}: {e}"))?;
            let meta = f.metadata().map_err(|e| format!("{p}: {e}"))?;
            if !meta.is_file() {
                return Err(format!("{p}: not a regular file"));
            }
            if meta.len() > MAX_FILE as u64 {
                return Err(format!(
                    "{p}: {} bytes; a file may be at most {MAX_FILE} (a 16 MiB entry in its \
                     container)",
                    meta.len()
                ));
            }
            let mut b = Zeroizing::new(Vec::with_capacity(meta.len() as usize + 1));
            f.take(MAX_FILE as u64 + 1)
                .read_to_end(&mut b)
                .map_err(|e| format!("{p}: {e}"))?;
            if b.len() > MAX_FILE {
                return Err(format!("{p}: longer than {MAX_FILE} bytes"));
            }
            Ok(b)
        }
    }
}

/// Hex digits as bytes (an even count).
fn unhex(h: &str) -> Option<Vec<u8>> {
    if !h.len().is_multiple_of(2) {
        return None;
    }
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok())
        .collect()
}

/// The longest file of a join code read (`invite issue`): a code as typed is 20
/// characters, with hyphens and spaces.
const MAX_CODE_FILE: u64 = 1024;

/// Refused unless `path` is a regular file that only its owner may read or write (no
/// group or other bit): `what` says what the file holds.
fn owner_only(path: &str, what: &str) -> Result<(), String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{path}: mode {:o}; {what} must be readable by its owner only (chmod 600): \
             whoever holds it can join first",
            meta.mode() & 0o777
        ));
    }
    Ok(())
}

/// The code file of `invite issue`: a regular file readable by its owner only (the code
/// lets whoever holds it join first, control §9.2's stolen line), read as root, and
/// brought to its 20 characters (K5P §4.9). Erased when dropped.
fn read_code(path: &str) -> Result<Zeroizing<[u8; 20]>, String> {
    use std::io::Read as _;
    let f = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let meta = f.metadata().map_err(|e| format!("{path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{path}: mode {:o}; a join code's file must be readable by its owner only \
             (chmod 600): whoever holds the code can join first",
            meta.mode() & 0o777
        ));
    }
    let mut b = Zeroizing::new(Vec::new());
    f.take(MAX_CODE_FILE + 1)
        .read_to_end(&mut b)
        .map_err(|e| format!("{path}: {e}"))?;
    if b.len() as u64 > MAX_CODE_FILE {
        return Err(format!("{path}: longer than a join code"));
    }
    std::str::from_utf8(&b)
        .ok()
        .and_then(|t| k5control::objects::normalize_code(t.trim()))
        .ok_or_else(|| format!("{path}: not a join code (20 characters of K5P's code alphabet)"))
}

/// `invite issue`'s command (control §9.1): the invite, and the join key and check key
/// its code gives under its network, after checking that the code is this invite's
/// (`invite_id` and `psk_commit`) and that the invite is this daemon's network's.
fn issue_command(
    invite: &[u8],
    code_path: &str,
    network_id: &[u8; 32],
) -> Result<crate::node::run::OwnedCommand, String> {
    use k5control::objects::{Invite, JoinKeys};
    let decoded = Invite::decode(invite)
        .map_err(|_| "not an invite: an invite is 3,607 bytes (control §9.1)".to_string())?;
    if &decoded.network_id != network_id {
        return Err("the invite is for another network than this daemon's".into());
    }
    let code = read_code(code_path)?;
    let p = Selected::at_start_up().provider;
    let keys = JoinKeys::derive(&p, &decoded.network_id, &code)
        .map_err(|_| "the code's keys could not be derived".to_string())?;
    if keys.invite_id != decoded.invite_id || keys.psk_commit(&p) != decoded.psk_commit {
        return Err(
            "the code is not this invite's: the invite id or the join key's commitment it gives differs"
                .into(),
        );
    }
    Ok(crate::node::run::OwnedCommand::IssueInvite {
        invite: invite.to_vec(),
        join_psk: Zeroizing::new(*keys.join_psk),
        check_key: Zeroizing::new(*keys.check_key),
    })
}

/// What a join's stage is, from the node's status (`k5-node`'s words after `; join: `);
/// `None` before a join.
fn join_stage(status: &str) -> Option<&str> {
    let at = status.find("; join: ")? + "; join: ".len();
    let rest = &status[at..];
    // An issuer's own invites follow on its machine; a joiner has none.
    Some(rest.find("; invite ").map_or(rest, |end| &rest[..end]))
}

/// `k5net join`, after the node took the line: each new stage of the join as a line, until
/// the machine is a member (the node said `Ready`), the join stops or is refused, the
/// client goes, the daemon shuts down, or [`k5net_ctl::cli::JOIN_FOLLOW_S`] pass. The join
/// itself goes on whatever the client does.
fn follow_join<D: Device>(
    daemon: &Mutex<Daemon<D>>,
    s: &mut UnixStream,
    first: &str,
    json: bool,
    shutting: &AtomicBool,
) -> (Kind, String) {
    let line = |text: &str| -> String {
        if json {
            let mut j = Json::new();
            j.begin_object().key("join").str(text).end_object();
            j.finish()
        } else {
            format!("join: {text}")
        }
    };
    if send(s, Kind::Line, line(first)).is_err() {
        return (Kind::Done, String::new());
    }
    let start = Instant::now();
    let mut shown = String::new();
    let Some(port) = lock(daemon).port() else {
        return (Kind::Done, String::new());
    };
    while start.elapsed() < Duration::from_secs(k5net_ctl::cli::JOIN_FOLLOW_S)
        && !shutting.load(Ordering::Relaxed)
    {
        // The stage is asked of the node (`node-status`'s command): a stage that changes
        // without a `Status` effect (`J_HELLO` sent) would leave the view behind. The view
        // is read after the answer: the effects of the input that ended a join (`Ready`
        // among them) are carried out before the node answers the next command, so a
        // status with no join and a view not ready is a join that stopped.
        let status = port.call(crate::node::run::OwnedCommand::Status, CONNECTION_TIMEOUT);
        let Some(view) = lock(daemon).node_view() else {
            break;
        };
        let status = match status {
            Some(crate::node::Answer::Done(t)) => t,
            _ => view.status.clone(),
        };
        if view.ready {
            let network = view.network_id.map(|n| hex::encode(&n)).unwrap_or_default();
            let text = format!(
                "joined: this machine is a member of the network {network}; its log is checked and saved"
            );
            return if json {
                let mut j = Json::new();
                j.begin_object()
                    .key("ok")
                    .bool(true)
                    .key("joined")
                    .bool(true)
                    .key("network_id")
                    .str(&network)
                    .end_object();
                (Kind::Done, j.finish())
            } else {
                (Kind::Done, text)
            };
        }
        // A join that was under way and is no more, and no member: it stopped by itself
        // (control draft 90: 600 s with no `J_NONCE`; or its session ended before the
        // check code). The node says why in an alarm.
        if !shown.is_empty() && join_stage(&status).is_none() {
            let why = view
                .alarms
                .iter()
                .rev()
                .find(|a| a.contains("join stopped"))
                .cloned()
                .unwrap_or_else(|| "the join is no longer under way".into());
            let r = Request {
                command: Command::Status,
                json,
                all: false,
                param: 0,
                arg: String::new(),
            };
            return failed(&r, &format!("the join ended: {why}"));
        }
        if let Some(stage) = join_stage(&status)
            && stage != shown
        {
            shown = stage.to_string();
            if stage.starts_with("refused") || stage.starts_with("stopped") {
                let r = Request {
                    command: Command::Status,
                    json,
                    all: false,
                    param: 0,
                    arg: String::new(),
                };
                return failed(&r, &format!("the join ended: {stage}"));
            }
            if send(s, Kind::Line, line(stage)).is_err() {
                return (Kind::Done, String::new());
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let text = "the join goes on; `k5net node-status` shows its stage";
    if json {
        let mut j = Json::new();
        j.begin_object()
            .key("ok")
            .bool(true)
            .key("joined")
            .bool(false)
            .key("note")
            .str(text)
            .end_object();
        (Kind::Done, j.finish())
    } else {
        (Kind::Done, text.into())
    }
}

/// Where a join decision's yes writes the add entry when the file the request named can't
/// be written after the hub was told yes: a new file in the state directory, so the entry
/// is never lost.
fn add_entry_fallback(state_dir: &Path, invite: &str, bytes: &[u8]) -> io::Result<String> {
    for n in 0..100u32 {
        let name = if n == 0 {
            format!("k5net-add-{invite}.entry")
        } else {
            format!("k5net-add-{invite}.{n}.entry")
        };
        let path = state_dir.join(name);
        match write_new(&path, bytes) {
            Ok(()) => return Ok(path.display().to_string()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "a hundred earlier add entries of this invite are in the state directory",
    ))
}

/// A version 2 command for the node: the request made a command, given to the node, and
/// its answer made a response (an export's file, or a join decision's add entry, written
/// here; a join's stages followed).
fn node_command<D: Device>(
    daemon: &Mutex<Daemon<D>>,
    mut req: Request2,
    s: &mut UnixStream,
    shutting: &AtomicBool,
) -> (Kind, String) {
    use crate::node::run::OwnedCommand;
    use crate::node::{Answer, ExportKind};
    let json = req.json;
    let fail = |msg: &str| -> (Kind, String) {
        let r = Request {
            command: Command::Status,
            json,
            all: false,
            param: 0,
            arg: String::new(),
        };
        failed(&r, msg)
    };
    let Some(port) = lock(daemon).port() else {
        return fail(
            "this daemon has no control plane (no device key; static peers, development), \
             so only version 1's commands are answered",
        );
    };
    let wait = if matches!(req.body, Body::Path(_)) && req.command != Command::Export {
        FILE_TIMEOUT
    } else {
        CONNECTION_TIMEOUT
    };
    let _ = s.set_write_timeout(Some(wait));
    let t0 = Instant::now();
    let mut export_to = None;
    let command = req.command;
    let taken = std::mem::replace(&mut req.body, Body::None);
    if let (Command::Export | Command::JoinDecision, Body::Path(p)) = (command, &taken) {
        export_to = Some(p.clone());
    }
    // The co-signed invite's new file (control §9.1: "the whole invite is written to
    // one"), checked before the signer is asked: an invite co-signed is not asked again.
    if command == Command::CosignInvite {
        let p = Path::new(&req.arg);
        if std::fs::symlink_metadata(p).is_ok() {
            return fail(&format!(
                "{} exists: name a new file for the co-signed invite (nothing was co-signed)",
                req.arg
            ));
        }
        if !p.parent().is_some_and(Path::is_dir) {
            return fail(&format!(
                "{}: its directory is not there (nothing was co-signed)",
                req.arg
            ));
        }
        export_to = Some(req.arg.clone());
    }
    // The invite's files are the daemon's to read and write, inside its state directory:
    // the unit's sandbox hides /home and /tmp from it.
    if matches!(command, Command::IssueInvite | Command::CosignInvite) {
        let state = lock(daemon).config().state_dir.clone();
        let mut paths = vec![req.arg.clone()];
        if let Body::Path(p) = &taken {
            paths.push(p.clone());
        }
        for p in paths {
            if let Err(e) = crate::tools::inside_state_dir(&state, Path::new(&p)) {
                return fail(&e);
            }
        }
    }
    // A join line's file is its owner's alone: whoever reads the line can
    // join first (control §9.2).
    if let (Command::Join, Body::Path(p)) = (command, &taken)
        && let Err(e) = owner_only(p, "a join line's file")
    {
        return fail(&e);
    }
    let body = move || read_body(taken);
    let cmd = match command {
        Command::NodeStatus => OwnedCommand::Status,
        Command::TimeSettle => OwnedCommand::TimeSettle {
            confirm: match req.confirm {
                Some(Confirm::Issued(n)) => Some(n),
                _ => None,
            },
        },
        // The file's messages joined here, on the socket thread (control §5.1): the node
        // is handed messages, never the raw bytes.
        Command::Import => match body() {
            Ok(b) => match k5control::file::read(&b) {
                Ok(messages) => OwnedCommand::Imported { messages },
                Err(e) => {
                    return fail(&format!(
                        "not a file of control messages (control §5.1): {e:?}"
                    ));
                }
            },
            Err(e) => return fail(&e),
        },
        Command::Export => {
            if export_to.is_none() {
                return fail("export needs a path");
            }
            let Some((kind, id)) = req.arg.split_once(':') else {
                return fail("export names `kind:id`");
            };
            let kind = match kind {
                "entry" => ExportKind::Entry,
                "notice" => ExportKind::Notice,
                "veto" => ExportKind::Veto,
                _ => ExportKind::Held,
            };
            let Some(id) = unhex(id) else {
                return fail("the id is not hex");
            };
            OwnedCommand::Export { kind, id }
        }
        Command::Submit => match body() {
            Ok(b) => OwnedCommand::Submit {
                body: b.to_vec(),
                confirm: match req.confirm {
                    Some(Confirm::Entry(id)) => Some(id),
                    _ => None,
                },
                // The second yes (control §3.4, interface v2.14): the socket takes it with
                // a confirmation only (`local::Request2::decode`).
                hub_guard: req.param == 1,
            },
            Err(e) => return fail(&e),
        },
        Command::CosignInvite => match body() {
            Ok(b) => OwnedCommand::CosignInvite {
                approved: b.to_vec(),
            },
            Err(e) => return fail(&e),
        },
        Command::Publish => match body() {
            Ok(b) => OwnedCommand::Publish {
                ctype: req.param as u8,
                body: b.to_vec(),
            },
            Err(e) => return fail(&e),
        },
        Command::Join => match body() {
            Ok(b) => match std::str::from_utf8(&b) {
                Ok(line) => OwnedCommand::Join {
                    line: Zeroizing::new(line.to_string()),
                },
                Err(_) => return fail("a join line is UTF-8"),
            },
            Err(e) => return fail(&e),
        },
        Command::IssueInvite => {
            let network = lock(daemon).config().network_id;
            match body().and_then(|b| issue_command(&b, &req.arg, &network)) {
                Ok(cmd) => cmd,
                Err(e) => return fail(&e),
            }
        }
        Command::JoinDecision => {
            let Some(id) = hex::decode::<8>(&req.arg) else {
                return fail("the invite id is 16 hex digits");
            };
            // The add entry's file is checked before the hub is told anything: a yes
            // is sent once and its entry must land somewhere.
            if let Some(p) = &export_to {
                let path = Path::new(p);
                if std::fs::symlink_metadata(path).is_ok() {
                    return fail(&format!(
                        "{p} exists: name a new file for the add entry (nothing was decided)"
                    ));
                }
                if !path.parent().is_some_and(Path::is_dir) {
                    return fail(&format!(
                        "{p}: its directory is not there (nothing was decided)"
                    ));
                }
            }
            OwnedCommand::JoinDecision {
                invite_id: id,
                yes: req.param == 1,
            }
        }
        // This machine's own rotation (control §3.4, interface v2.19): the node loop
        // makes the keys, writes them beside the current ones, then asks the node.
        Command::Rotate => OwnedCommand::Rotate,
        Command::RotateCancel => OwnedCommand::RotateCancel,
        _ => return fail("not a control plane command"),
    };
    let left = wait.saturating_sub(t0.elapsed());
    let Some(answer) = port.call(cmd, left) else {
        return fail(&format!(
            "the control plane did not answer within {} s: see `k5net doctor`",
            wait.as_secs()
        ));
    };
    let ok = |text: String| -> (Kind, String) {
        if json {
            let mut j = Json::new();
            j.begin_object()
                .key("ok")
                .bool(true)
                .key("answer")
                .str(&text)
                .end_object();
            (Kind::Done, j.finish())
        } else {
            (Kind::Done, text)
        }
    };
    match answer {
        Answer::Done(t) if command == Command::Join => follow_join(daemon, s, &t, json, shutting),
        Answer::Done(t) if command == Command::NodeStatus => ok(explain_results(&t)),
        Answer::Done(t) => ok(t),
        Answer::Refused(t) => fail(&t),
        Answer::File { bytes, text } => {
            let Some(path) = export_to else {
                return fail("the control plane answered with a file, and no file was named");
            };
            // An add entry: the member record's fingerprint, as each approver's screen
            // shows it, so that each compares it with this, the maker's screen.
            let text = match (command, add_record_fp(&bytes)) {
                (Command::JoinDecision, Some(fp)) => format!(
                    "{text}; the member record's fingerprint is {fp} (each approver's screen \
                     shows it: compare)"
                ),
                _ => text,
            };
            match write_new(Path::new(&path), &bytes) {
                Ok(()) => ok(format!("{text}; written to {path} ({} bytes)", bytes.len())),
                Err(e) if command == Command::JoinDecision => {
                    // The hub was told yes already: the entry goes where it can.
                    let dir = lock(daemon).config().state_dir.clone();
                    match add_entry_fallback(&dir, &req.arg, &bytes) {
                        Ok(other) => ok(format!(
                            "{text}; it could not be written to {path} ({e}), so it is written to {other} ({} bytes)",
                            bytes.len()
                        )),
                        Err(e2) => fail(&format!(
                            "the hub was told yes, and the add entry could be written neither to {path} ({e}) nor to the state directory ({e2}): it is lost, the invite runs out 600 seconds after the yes, and a new invite is needed"
                        )),
                    }
                }
                Err(e) => fail(&format!(
                    "writing {path}: {e} (the file is made new: name one that is not there)"
                )),
            }
        }
    }
}

/// The 128-bit fingerprint of the member record an add entry's body (or entry) adds
/// (`tools::member_fp`, as an approver's screen shows it); `None` for anything else.
fn add_record_fp(bytes: &[u8]) -> Option<String> {
    use k5control::entry::{Body, Change, SignedEntry};
    let body = SignedEntry::decode(bytes)
        .map(|e| e.body)
        .or_else(|_| Body::decode(bytes))
        .ok()?;
    let p = k5p_crypto::Selected::at_start_up().provider;
    match body.change(&p).ok()? {
        Change::AddMember(m) => Some(crate::tools::member_fp(&p, &m)),
        _ => None,
    }
}

/// Writes `bytes` to a new file at `path`, mode 0600, synced. One that exists is refused.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// A failure, with what to do: as text, or as `{"ok":false,"error":…}`.
fn failed(req: &Request, msg: &str) -> (Kind, String) {
    if req.json {
        let mut j = Json::new();
        j.begin_object()
            .key("ok")
            .bool(false)
            .key("error")
            .str(msg)
            .end_object();
        (Kind::Failed, j.finish())
    } else {
        (Kind::Failed, msg.to_string())
    }
}

fn lock<D: Device>(d: &Mutex<Daemon<D>>) -> std::sync::MutexGuard<'_, Daemon<D>> {
    d.lock().unwrap_or_else(PoisonError::into_inner)
}

const DOWN_HINT: &str = "the tunnel is down: run `k5net up` (and `k5net doctor` if it fails)";

/// `up`, for this socket and the app's (`appsock`), which holds the daemon's lock already.
pub(crate) fn up<D: Device>(d: &mut Daemon<D>, req: &Request) -> (Kind, String) {
    match d.up() {
        Ok(changed) => {
            let live = d.live().expect("up");
            if req.json {
                let mut j = Json::new();
                j.begin_object()
                    .key("ok")
                    .bool(true)
                    .key("changed")
                    .bool(changed)
                    .key("interface")
                    .str(&live.name)
                    .key("lanes")
                    .num(live.lanes.len() as u64)
                    .key("routes")
                    .begin_array();
                for r in &live.routes {
                    j.str(&r.to_string());
                }
                j.end_array().end_object();
                (Kind::Done, j.finish())
            } else if changed {
                (
                    Kind::Done,
                    format!(
                        "up: {} with {} lane(s), routes {}",
                        live.name,
                        live.lanes.len(),
                        log::List(&live.routes)
                    ),
                )
            } else {
                (Kind::Done, format!("already up on {}", live.name))
            }
        }
        Err(e) => failed(req, &e),
    }
}

/// `down`, as [`up`].
pub(crate) fn down<D: Device>(d: &mut Daemon<D>, req: &Request) -> (Kind, String) {
    let Some(r) = d.down() else {
        return if req.json {
            (Kind::Done, r#"{"ok":true,"changed":false}"#.into())
        } else {
            (Kind::Done, "already down".into())
        };
    };
    let ok = r.left.is_empty();
    let text = if req.json {
        let mut j = Json::new();
        j.begin_object()
            .key("ok")
            .bool(ok)
            .key("changed")
            .bool(true)
            .key("interface")
            .str(&r.interface)
            .key("lanes_stopped")
            .num(r.lanes as u64)
            .key("routes_removed")
            .begin_array();
        for p in &r.routes_removed {
            j.str(&p.to_string());
        }
        j.end_array().key("left").begin_array();
        for l in &r.left {
            j.str(l);
        }
        j.end_array().end_object();
        j.finish()
    } else if ok {
        format!(
            "down: {} lane(s) stopped, routes removed ({}), {} closed and gone",
            r.lanes,
            log::List(&r.routes_removed),
            r.interface
        )
    } else {
        format!(
            "down, but not everything is gone: {}. See `k5net doctor`; removing it by hand may \
             be needed",
            r.left.join("; ")
        )
    };
    (if ok { Kind::Done } else { Kind::Failed }, text)
}

/// The pieces status needs, copied out under the daemon's lock.
struct Seen {
    me: [u8; 16],
    peers: Vec<crate::Peer>,
    cfg: crate::config::Config,
    live: Option<Live>,
    /// The node's view, if the daemon has a control plane.
    node: Option<crate::node::run::NodeView>,
    /// The host's forwarding switches as `up` and the looks since read them (policy §3.3).
    forwarding: daemon::HostForwarding,
}

/// Every peer an operator can name: the static peers and the roster's, as the data loop
/// holds them now ([`daemon::named`]).
fn nameable(statics: &[crate::Peer], live: &Live) -> Vec<daemon::Named> {
    daemon::named(
        statics,
        live.observer.peers().into_iter().map(|v| (v.id, v.inner)),
    )
}

fn seen<D: Device>(daemon: &Mutex<Daemon<D>>) -> Seen {
    let d = lock(daemon);
    Seen {
        me: d.peer_id(),
        peers: d.peers().to_vec(),
        cfg: d.config().clone(),
        live: d.live(),
        node: d.node_view(),
        forwarding: d.forwarding().clone(),
    }
}

fn ago(now_ms: u64, at: Option<u64>) -> String {
    match at {
        Some(t) => format!("{:.1} s ago", now_ms.saturating_sub(t) as f64 / 1000.0),
        None => "never".into(),
    }
}

fn kind_name(k: Option<k5p::session::Kind>) -> &'static str {
    match k {
        Some(k5p::session::Kind::Normal) => "normal",
        Some(k5p::session::Kind::Restricted) => "restricted",
        Some(k5p::session::Kind::ControlOnly) => "control-only",
        Some(k5p::session::Kind::Join) => "join",
        None => "none",
    }
}

fn suite_name(s: k5p::wire::Suite) -> &'static str {
    match s {
        k5p::wire::Suite::AesGcm => "aes-256-gcm",
        k5p::wire::Suite::ChaChaPoly => "chacha20-poly1305",
    }
}

/// A peer's drops by the access rules, by reason (policy §6), in words for the status:
/// `None` when there are none.
pub fn policy_dropped_words(c: Option<&crate::policy::engine::PeerCounts>) -> Option<String> {
    let c = c.filter(|c| c.dropped() > 0)?;
    let reasons: Vec<String> = c
        .by_reason()
        .into_iter()
        .map(|(r, n)| format!("{r} {n}"))
        .collect();
    Some(format!(
        "access rules dropped {} packet(s): {}",
        c.dropped(),
        reasons.join(", ")
    ))
}

/// The same in the status's JSON: `policy_dropped`, the total and each reason with any.
fn policy_dropped_json(j: &mut Json, c: Option<&crate::policy::engine::PeerCounts>) {
    j.key("policy_dropped").begin_object().key("total");
    j.num(c.map_or(0, |c| c.dropped()));
    for (r, n) in c.map(|c| c.by_reason()).unwrap_or_default() {
        j.key(r).num(n);
    }
    j.end_object();
}

/// The hub's settings raised to a floor (relay §5: "a setting it has raised to a floor is
/// shown in its status, with the value that was set and the value in use, for as long as
/// the two differ"): each by its name, as set, the largest value in use, and whether the
/// sets use different values. Today one setting can be: `relay-depth`, never used below
/// one datagram of the largest size the hub forwards on a set (§6: each set's bucket is at
/// least `max(figure + 10, 1322)`).
pub fn relay_hub_raised(v: &crate::dataplane::RelayHubView) -> Vec<(&'static str, u64, u64, bool)> {
    let mut out = Vec::new();
    let set = v.config.depth;
    if let Some(used) = v.sets.iter().map(|s| s.depth).filter(|d| *d != set).max() {
        let varies = v.sets.iter().any(|s| s.depth != used);
        out.push(("relay-depth", set, used, varies));
    }
    out
}

/// "4010", or "up to 4010" while the sets use different values.
fn raised_used(used: u64, varies: bool) -> String {
    if varies {
        format!("up to {used}")
    } else {
        used.to_string()
    }
}

/// A hub's relay in words, for the status (relay §4 and §6, "counted for status"): one
/// line for the hub, one for its link, one for each setting raised to a floor, then one
/// for each live path set with its drops by step (step 3's
/// are the failed source checks).
pub fn relay_hub_words(v: &crate::dataplane::RelayHubView) -> Vec<String> {
    let c = &v.counters;
    let mut out = vec![format!(
        "relay hub: {} path set(s); dropped: {} malformed, {} with an unknown id, {} frame(s); \
         opens refused by code 1 to 4: {}/{}/{}/{}",
        v.sets.len(),
        c.malformed,
        c.unknown_id,
        c.frames_dropped,
        c.refused[0],
        c.refused[1],
        c.refused[2],
        c.refused[3]
    )];
    let l = &v.loop_counts;
    out.push(format!(
        "relay hub link: {} queued, {} sent from the queue, {} dropped by its bound (relay §6)",
        l.link_queued, l.link_sent, l.link_dropped
    ));
    for (name, set, used, varies) in relay_hub_raised(v) {
        out.push(format!(
            "relay hub {name}: set {set}, in use {}: raised to one datagram of the largest \
             size the hub forwards (relay §5)",
            raised_used(used, varies)
        ));
    }
    for set in &v.sets {
        let n = &set.counters;
        out.push(format!(
            "  set {}…/{}… ({} lane(s)): forwarded {} ({} bytes); dropped: source {}, limit {}, \
             too long {}, no path {}",
            hex::encode(&set.lo[..4]),
            hex::encode(&set.hi[..4]),
            set.lanes,
            n.forwarded,
            n.bytes,
            n.source,
            n.limit,
            n.too_long,
            n.no_path
        ));
    }
    out
}

/// The same in the status's JSON: `relay_hub`.
fn relay_hub_json(j: &mut Json, v: &crate::dataplane::RelayHubView) {
    let c = &v.counters;
    j.key("relay_hub")
        .begin_object()
        .key("sets")
        .num(v.sets.len() as u64)
        .key("malformed")
        .num(c.malformed)
        .key("unknown_id")
        .num(c.unknown_id)
        .key("frames_dropped")
        .num(c.frames_dropped)
        .key("refused")
        .begin_array();
    for n in c.refused {
        j.num(n);
    }
    j.end_array()
        .key("link_queued")
        .num(v.loop_counts.link_queued)
        .key("link_sent")
        .num(v.loop_counts.link_sent)
        .key("link_dropped")
        .num(v.loop_counts.link_dropped);
    j.key("raised").begin_array();
    for (name, set, used, varies) in relay_hub_raised(v) {
        j.begin_object()
            .key("setting")
            .str(name)
            .key("set")
            .num(set)
            .key("used")
            .num(used)
            .key("varies")
            .bool(varies)
            .end_object();
    }
    j.end_array();
    j.key("set").begin_array();
    for set in &v.sets {
        let n = &set.counters;
        j.begin_object()
            .key("peers")
            .begin_array()
            .str(&hex::encode(&set.lo))
            .str(&hex::encode(&set.hi))
            .end_array()
            .key("lanes")
            .num(u64::from(set.lanes))
            .key("forwarded")
            .num(n.forwarded)
            .key("bytes")
            .num(n.bytes)
            .key("source")
            .num(n.source)
            .key("limit")
            .num(n.limit)
            .key("too_long")
            .num(n.too_long)
            .key("no_path")
            .num(n.no_path)
            .end_object();
    }
    j.end_array().end_object();
}

/// `doctor`'s check of a hub's relay: its sets, and what it dropped of the envelopes it
/// was sent (failed source checks among them).
fn relay_hub_check(v: &crate::dataplane::RelayHubView) -> Check {
    let sum = |f: fn(&k5net_relay::hub::SetCounters) -> u64| -> u64 {
        v.sets.iter().map(|s| f(&s.counters)).sum()
    };
    let mut detail = format!(
        "{} path set(s); envelopes dropped: {} failing the source check, {} over a limit, \
         {} too long, {} with no path, {} with an unknown id, {} malformed",
        v.sets.len(),
        sum(|c| c.source),
        sum(|c| c.limit),
        sum(|c| c.too_long),
        sum(|c| c.no_path),
        v.counters.unknown_id,
        v.counters.malformed
    );
    let raised = relay_hub_raised(v);
    for (name, set, used, varies) in &raised {
        detail.push_str(&format!(
            "; {name} set {set}, in use {}: raised to one datagram of the largest size the \
             hub forwards (relay §5)",
            raised_used(*used, *varies)
        ));
    }
    check(
        "relay hub",
        if raised.is_empty() { "ok" } else { "warn" },
        detail,
    )
}

/// The status's line for a peer with which this machine lists no suite in common (K5P
/// §4.1): it sends that peer no INIT.
pub const NO_SUITE_IN_COMMON: &str = "no suite in common: this machine and this peer list no \
     suite in common in their records (K5P §4.1), so no handshake is sent to it";

/// The fields the `status` that no part of the daemon reports yet: a peer's
/// software version (no frame carries it) and a pending signer replacement (the standby
/// signer's tool, after v0.1). A peer's lease and suspension are its `roster:` line; the
/// roster's epoch and a fork alarm are the `control plane:` part of the status.
const NOT_REPORTED: [&str; 2] = ["version", "pending signer replacement"];

/// What the roster says of a peer, as the node last admitted it: its `roster:` line.
fn roster_text(node: Option<&crate::node::run::NodeView>, peer: &[u8; 16]) -> String {
    let Some(v) = node else {
        return "a static peer: this daemon has no control plane (a development build)".into();
    };
    let Some(a) = v.admitted.get(peer) else {
        return "not admitted by the roster now".into();
    };
    let yes = |b: bool| if b { "yes" } else { "no" };
    format!(
        "{}, lease direct {} relayed {}{}",
        if a.hub {
            "a hub".to_string()
        } else {
            format!("role {}", crate::tools::role_name(a.role))
        },
        yes(a.lease.direct),
        yes(a.lease.relayed),
        if a.suspended { ", SUSPENDED" } else { "" }
    )
}

/// What a person reads for the signer's `SUBMIT_RESULT` code 8 (control §5.1, §5.2):
/// "not caught up", which passes. Said beside each such result in `node-status`.
pub const NOT_CAUGHT_UP: &str =
    "the signer is catching up: run the same `k5net publish` again in a few seconds";

/// The node's status, each `SUBMIT_RESULT code 8` among the results of its own requests
/// said in words a person acts on ([`NOT_CAUGHT_UP`]).
pub fn explain_results(status: &str) -> String {
    status.replace(
        "\"SUBMIT_RESULT code 8\"",
        &format!("\"SUBMIT_RESULT code 8: {NOT_CAUGHT_UP}\""),
    )
}

/// `doctor`'s line for the machines' names: where they go, whether the last
/// block was taken, and whether the hosts file holds it now.
fn names_check(cfg: &crate::config::Config, v: &crate::node::run::NodeView) -> Check {
    use crate::config::Names;
    #[cfg(target_os = "macos")]
    let split = crate::helper::installed().is_some();
    #[cfg(not(target_os = "macos"))]
    let split = false;
    let names = cfg
        .names
        .clone()
        .unwrap_or_else(|| Names::default_for(cfg.tunnel, split));
    let hosts = match &names {
        Names::Off => return check("names block", "ok", "off: no names are written"),
        Names::Hosts(p) => p.clone(),
        Names::Block(_) | Names::Helper => std::path::PathBuf::from(crate::config::SYSTEM_HOSTS),
    };
    if let Some(why) = &v.names_error {
        return check("names block", "warn", format!("not written: {why}"));
    }
    let Some(block) = &v.names else {
        return check(
            "names block",
            "warn",
            "no members given yet: nothing written",
        );
    };
    let n = block.lines().count() / 2;
    let held = std::fs::read_to_string(&hosts).map(|t| {
        t.contains(&format!(
            "{}\n{block}{}\n",
            crate::names::BEGIN,
            crate::names::END
        ))
    });
    match held {
        Ok(true) => check(
            "names block",
            "ok",
            format!("{n} name(s) <name>.k5net in {}", hosts.display()),
        ),
        Ok(false) => check(
            "names block",
            "warn",
            format!(
                "{n} name(s) given, but {} does not hold that block yet{}",
                hosts.display(),
                if matches!(names, Names::Block(_)) {
                    " (k5net-hosts.service puts it there: `systemctl status k5net-hosts.path k5net-hosts.service`)"
                } else {
                    ""
                }
            ),
        ),
        Err(e) => check("names block", "warn", format!("{}: {e}", hosts.display())),
    }
}

/// The status's line while the log is frozen by a fork proof (control §4.2).
pub const FROZEN_LINE: &str = "FROZEN by a fork proof: two co-signed entries on one parent; no \
     ordinary entry is accepted until a re-root (control §4.2)";

fn status<D: Device>(daemon: &Mutex<Daemon<D>>, req: &Request) -> (Kind, String) {
    let s = seen(daemon);
    let Some(live) = s.live else {
        return if req.json {
            let mut j = Json::new();
            j.begin_object()
                .key("ok")
                .bool(true)
                .key("up")
                .bool(false)
                .key("peer_id")
                .str(&hex::encode(&s.me))
                .key("hint")
                .str(DOWN_HINT)
                .end_object();
            (Kind::Done, j.finish())
        } else {
            (
                Kind::Done,
                format!("down. This machine is {}. {DOWN_HINT}", hex::encode(&s.me)),
            )
        };
    };
    let now = live.now_ms();
    let o = &live.observer;
    let peers = o.peers();
    let settings = o.settings();
    let listed = o.suites();
    let policy = o.policy_view();
    let dropped_of = |peer: &[u8; 16]| {
        policy
            .counts
            .iter()
            .find(|(id, _)| id == peer)
            .map(|(_, c)| c)
    };
    let provider = settings.provider;
    let traffic = live.traffic(Duration::from_millis(500)).unwrap_or_default();
    let lanes = live.lane_snaps();
    let stats = lanes.iter().fold(o.stats(), |a, l| a.plus(l.stats));
    if req.json {
        let mut j = Json::new();
        j.begin_object()
            .key("ok")
            .bool(true)
            .key("up")
            .bool(true)
            .key("peer_id")
            .str(&hex::encode(&s.me))
            .key("interface")
            .str(&live.name)
            .key("up_seconds")
            .num(live.up_at.elapsed().as_secs())
            .key("lanes")
            .num(lanes.len() as u64)
            .key("provider")
            .str(provider.provider.name())
            .key("provider_reason")
            .str(provider.reason)
            .key("handshakes")
            .num(stats.established)
            .key("randomness_broken")
            .num(o.endpoint_counters().randomness_broken);
        if let Some(a) = randomness_alarm(o.endpoint_counters().randomness_broken) {
            j.key("randomness_alarm").str(&a);
        }
        // Policy §3.3: the host's forwarding, as `up` and the looks since read it.
        if let Some(a) = s.forwarding.alarm() {
            j.key("forwarding_alarm").str(a);
        }
        pair_key_alarms_json(&mut j, &o.pair_key_alarms(now), now);
        if let Some(v) = o.relay_hub_view() {
            relay_hub_json(&mut j, &v);
        }
        j.key("peers").begin_array();
        for p in &peers {
            let paths = o.paths_of(&p.id, now);
            let t = traffic.iter().find(|t| t.peer == p.id);
            j.begin_object()
                .key("id")
                .str(&hex::encode(&p.id))
                .key("inner")
                .begin_array();
            for a in &p.inner {
                j.str(&a.to_string());
            }
            j.end_array()
                .key("session")
                .str(kind_name(p.session))
                .key("suite_offered")
                .opt_str(o.suite_with(&p.id).flatten().map(suite_name))
                .key("suite_in_common")
                .bool(o.suite_with(&p.id) != Some(None))
                .key("suite_in_use")
                .null()
                .key("pq")
                .str(if p.pair_key.is_some_and(|k| k.current.is_some()) {
                    "pair key in use"
                } else {
                    "no pair key yet"
                })
                .key("key_phase")
                .opt_num(p.counts.phase().map(u64::from))
                .key("last_handshake_ms_ago")
                .opt_num(p.counts.last_handshake_ms.map(|t| now.saturating_sub(t)))
                .key("handshakes")
                .num(p.counts.handshakes)
                .key("wants_session")
                .bool(p.wants)
                .key("hand_given_starts")
                .num(p.hand_starts)
                .key("tx_bytes")
                .num(p.counts.tx_bytes)
                .key("rx_bytes")
                .num(p.counts.rx_bytes)
                .key("tx_packets")
                .num(p.counts.tx_packets)
                .key("rx_packets")
                .num(p.counts.rx_packets)
                .key("lanes")
                .num(u64::from(p.lanes))
                .key("loss_ppm")
                .opt_num(t.and_then(|t| t.loss_ppm))
                .key("pacer")
                .begin_object()
                .key("on")
                .bool(t.is_some_and(|t| t.pacing))
                .key("rate_bytes_per_s")
                .opt_num(t.and_then(|t| t.rate))
                .key("queued_latency")
                .num(t.map_or(0, |t| t.queued.0 as u64))
                .key("queued_bulk")
                .num(t.map_or(0, |t| t.queued.1 as u64));
            policy_dropped_json(&mut j, dropped_of(&p.id));
            if req.all
                && let Some(t) = t
            {
                pacer_detail(&mut j, t);
            }
            j.end_object().key("paths").begin_array();
            for v in paths
                .iter()
                .filter(|v| req.all || v.state != State::Probing)
            {
                let remote = match v.via {
                    Via::Direct { remote, .. } => Some(o.real_addr(socket_of(remote))),
                    Via::Relayed(_) => None,
                };
                j.begin_object()
                    .key("id")
                    .num(u64::from(v.id.0))
                    .key("in_use")
                    .bool(p.current == Some(v.id))
                    .key("lane")
                    .num(u64::from(v.lane))
                    .key("remote")
                    .opt_str(remote.map(|r| r.to_string()).as_deref())
                    .key("state")
                    .str(state_name(v.state))
                    .key("rank")
                    .num(u64::from(v.rank))
                    .key("size")
                    .num(v.size as u64)
                    .key("srtt_ms")
                    .opt_num(v.srtt_ms)
                    .key("rto_ms")
                    .num(v.rto_ms)
                    .end_object();
            }
            j.end_array().key("roster").begin_object();
            match (
                s.node.as_ref(),
                s.node.as_ref().and_then(|v| v.admitted.get(&p.id)),
            ) {
                (None, _) => {
                    j.key("admitted").bool(false).key("static").bool(true);
                }
                (Some(_), None) => {
                    j.key("admitted").bool(false).key("static").bool(false);
                }
                (Some(_), Some(a)) => {
                    j.key("admitted")
                        .bool(true)
                        .key("static")
                        .bool(false)
                        .key("hub")
                        .bool(a.hub)
                        .key("role")
                        .num(u64::from(a.role))
                        .key("lease_direct")
                        .bool(a.lease.direct)
                        .key("lease_relayed")
                        .bool(a.lease.relayed)
                        .key("suspended")
                        .bool(a.suspended);
                }
            }
            j.end_object().key("not_reported").begin_array();
            for f in NOT_REPORTED {
                j.str(f);
            }
            j.end_array().end_object();
        }
        j.end_array();
        if req.all {
            j.key("counters")
                .begin_object()
                .key("sealed")
                .num(stats.sealed)
                .key("opened")
                .num(stats.opened)
                .key("held")
                .num(stats.held)
                .key("hold_dropped")
                .num(stats.hold_dropped)
                .key("held_too_big")
                .num(stats.held_too_big)
                .key("queue_dropped")
                .num(stats.traffic_dropped)
                .key("paced")
                .num(stats.paced)
                .key("dropped_datagrams")
                .num(o.endpoint_counters().dropped)
                .key("relay_wrong_principal")
                .num(o.endpoint_counters().relay_wrong_principal)
                .key("randomness_broken")
                .num(o.endpoint_counters().randomness_broken)
                .key("tun_packets")
                .num(stats.tun_packets)
                .key("tun_read_failed")
                .num(stats.tun_read_failed)
                .key("tun_failing")
                .num(stats.tun_failing)
                .key("tun_reopens")
                .num(stats.tun_reopens)
                .key("tun_reads")
                .num(lanes.iter().map(|l| l.tx.reads).sum())
                .key("tun_fills")
                .num(lanes.iter().map(|l| l.tx.fills).sum())
                .key("tun_full")
                .num(lanes.iter().map(|l| l.tx.full).sum())
                .key("lane_cpu_ms")
                .num(lanes.iter().map(|l| l.cpu_ns / 1_000_000).sum())
                .key("tun_read_calls")
                .num(
                    lanes
                        .iter()
                        .filter_map(|l| l.calls)
                        .map(|c| c.read_calls)
                        .sum(),
                )
                .key("tun_empty_reads")
                .num(
                    lanes
                        .iter()
                        .filter_map(|l| l.calls)
                        .map(|c| c.empty_reads)
                        .sum(),
                )
                .key("tun_write_calls")
                .num(
                    lanes
                        .iter()
                        .filter_map(|l| l.calls)
                        .map(|c| c.write_calls)
                        .sum(),
                )
                .key("tun_writes")
                .num(stats.tun_writes)
                .key("udp_send_calls")
                .num(sockets(&lanes, udp_send_calls))
                .key("udp_sent")
                .num(sockets(&lanes, |u| u.sent))
                .key("udp_recv_calls")
                .num(sockets(&lanes, udp_recv_calls))
                .key("udp_received")
                .num(sockets(&lanes, |u| u.received))
                .key("passes")
                .num(stats.passes)
                .key("waits")
                .num(stats.waits)
                .key("blocked_waits")
                .num(stats.blocked_waits)
                .key("send_shares")
                .num(stats.send_shares)
                .key("send_share_max")
                .num(stats.send_share_max)
                .key("bulk_share_max")
                .num(stats.bulk_share_max)
                .key("share_dropped")
                .num(stats.share_dropped)
                .key("zero_waits")
                .num(stats.zero_waits)
                .key("idle_wakes")
                .num(stats.idle_wakes)
                .key("no_buffers")
                .num(stats.no_buffers)
                .key("lane_records_sent")
                .num(stats.lane_records_sent)
                .key("lane_records_taken")
                .num(stats.lane_records_taken)
                .key("lane_intervals")
                .num(stats.lane_intervals)
                .key("lane_intervals_no_loss")
                .num(stats.lane_intervals_no_loss)
                .key("lane_records_stale")
                .num(stats.lane_records_stale)
                .key("lane_records_ahead")
                .num(stats.lane_records_ahead)
                .key("lane_records_more")
                .num(stats.lane_records_more)
                .key("traffic_dropped")
                .num(stats.traffic_dropped)
                .key("latency_dropped")
                .num(stats.latency_dropped)
                .key("stale_dropped")
                .num(stats.stale_dropped)
                .key("head_dropped")
                .num(stats.head_dropped)
                .key("tun_written")
                .num(stats.written)
                .key("tun_write_failed")
                .num(stats.write_failed)
                .key("refused")
                .num(stats.refused)
                .key("ecn_dropped")
                .num(stats.ecn_dropped)
                .key("duplicated")
                .num(stats.duplicated)
                .key("bad_inner")
                .num(stats.bad_inner)
                .key("bad_source")
                .num(stats.bad_source)
                .key("data_no_lease")
                .num(stats.data_no_lease)
                .key("icmp_sent")
                .num(stats.icmp_sent)
                .key("icmp_limited")
                .num(stats.icmp_limited)
                .key("too_big_dropped")
                .num(stats.too_big_dropped)
                .key("fragments")
                .num(stats.fragments)
                .key("send_failed")
                .begin_object()
                .key("handshake")
                .num(stats.send_failed_handshake)
                .key("control")
                .num(stats.send_failed_control)
                .key("outbox")
                .num(stats.send_failed_outbox)
                .end_object()
                .key("handshake_out")
                .begin_object()
                .key("init")
                .num(stats.out_init)
                .key("resp")
                .num(stats.out_resp)
                .key("conf")
                .num(stats.out_conf)
                .key("cookie_request")
                .num(stats.out_cookie_request)
                .key("cookie_reply")
                .num(stats.out_cookie_reply)
                .key("fragments")
                .num(stats.out_fragments)
                .end_object()
                .key("wants_given")
                .num(stats.wants_given)
                .key("wants_withdrawn")
                .num(stats.wants_withdrawn)
                .key("timing")
                .bool(s.cfg.timing);
            // With `timing on`: every lane's stages, added (nanoseconds; 0 with it off).
            let st = |f: fn(&crate::dataplane::Stages) -> u64| -> u64 {
                lanes.iter().map(|l| f(&l.stages)).sum()
            };
            for (k, v) in [
                ("stage_recv_ns", st(|x| x.recv_ns)),
                ("stage_open_ns", st(|x| x.open_ns)),
                ("stage_rx_lane_wait_ns", st(|x| x.rx_lane_wait_ns)),
                ("stage_rx_aead_ns", st(|x| x.rx_aead_ns)),
                ("stage_rx_lane_hold_ns", st(|x| x.rx_lane_hold_ns)),
                ("stage_rx_core_hold_ns", st(|x| x.rx_core_hold_ns)),
                ("stage_deliver_ns", st(|x| x.deliver_ns)),
                ("stage_output_ns", st(|x| x.output_ns)),
                ("stage_write_ns", st(|x| x.write_ns)),
                ("stage_lock_ns", st(|x| x.lock_ns)),
                ("stage_timers_ns", st(|x| x.timers_ns)),
                ("stage_tun_read_ns", st(|x| x.tun_read_ns)),
                ("stage_split_ns", st(|x| x.split_ns)),
                ("stage_classify_ns", st(|x| x.classify_ns)),
                ("stage_route_ns", st(|x| x.route_ns)),
                ("stage_seal_ns", st(|x| x.seal_ns)),
                ("stage_train_ns", st(|x| x.train_ns)),
                ("stage_send_ns", st(|x| x.send_ns)),
            ] {
                j.key(k).num(v);
            }
            j.end_object();
            // Each lane's own: where a backlog waits (its queues, its batch), what it read.
            j.key("lane_detail").begin_array();
            for l in &lanes {
                let st = &l.stats;
                j.begin_object()
                    .key("lane")
                    .num(u64::from(l.lane))
                    .key("cpu_ms")
                    .num(l.cpu_ns / 1_000_000)
                    .key("tun_packets")
                    .num(st.tun_packets)
                    .key("inner_udp")
                    .num(st.inner_udp)
                    .key("queued_latency")
                    .num(l.queued.0 as u64)
                    .key("queued_bulk")
                    .num(l.queued.1 as u64)
                    .key("unsent")
                    .num(l.unsent as u64)
                    .key("blocked_waits")
                    .num(st.blocked_waits)
                    .key("head_dropped")
                    .num(st.head_dropped)
                    .key("share_dropped")
                    .num(st.share_dropped)
                    .end_object();
            }
            j.end_array();
        }
        j.end_object();
        return (Kind::Done, j.finish());
    }
    let mut t = String::new();
    let _ = writeln!(
        t,
        "up {}s on {} ({} lane(s)); this machine {}; {} peer(s); {} handshake(s)",
        live.up_at.elapsed().as_secs(),
        live.name,
        lanes.len(),
        hex::encode(&s.me),
        peers.len(),
        stats.established
    );
    let _ = writeln!(
        t,
        "cipher provider: {} ({})",
        provider.provider, provider.reason
    );
    // The path the daemon was started as: `/usr/local/lib/k5net/current/k5net` once it is
    // installed in versions (the release review's condition 1; `k5net upgrade --adopt`).
    let _ = writeln!(
        t,
        "program: started as {}",
        std::env::args().next().unwrap_or_default()
    );
    // Which release keys this build trusts, for a person checking a machine before an
    // upgrade (the key-statement chain begins at one of them).
    let _ = writeln!(
        t,
        "{}",
        crate::release::keys_said(&k5p_crypto::Selected::at_start_up().provider)
    );
    if let Some(v) = o.relay_hub_view() {
        for line in relay_hub_words(&v) {
            let _ = writeln!(t, "{line}");
        }
    }
    if let Some(a) = randomness_alarm(o.endpoint_counters().randomness_broken) {
        let _ = writeln!(t, "alarm: {a}");
    }
    if let Some(a) = s.forwarding.alarm() {
        let _ = writeln!(t, "alarm: {a}");
    }
    // K5P §8.6 (draft 104). With a control plane they are among its alarms, below
    // (`with_node`); without one, here.
    if s.node.is_none() {
        for a in o.pair_key_alarms(now) {
            let _ = writeln!(t, "alarm: {}", a.words(now));
        }
    }
    if peers.is_empty() {
        let _ = writeln!(
            t,
            "no peers yet: the control plane admits them from the network's roster (its state \
             is the `control plane:` part below), or in a development build they come from \
             `dev-static-peers`"
        );
    }
    for p in &peers {
        let tv = traffic.iter().find(|x| x.peer == p.id);
        let inner: Vec<String> = p.inner.iter().map(ToString::to_string).collect();
        let _ = writeln!(t, "peer {}  {}", hex::encode(&p.id), inner.join(", "));
        let _ = writeln!(
            t,
            "  session {}, last handshake {} ({} in all, {} started by hand), key phase {}{}",
            kind_name(p.session),
            ago(now, p.counts.last_handshake_ms),
            p.counts.handshakes,
            p.hand_starts,
            p.counts.phase().map_or("-".to_string(), |x| x.to_string()),
            if p.wants {
                "; something to send: the next attempt starts when the back-off allows"
            } else {
                ""
            }
        );
        match o.suite_with(&p.id) {
            Some(None) => {
                let _ = writeln!(t, "  {NO_SUITE_IN_COMMON}");
            }
            Some(Some(suite)) => {
                let _ = writeln!(
                    t,
                    "  suite: {} for an INIT (K5P §4.1: this machine lists {}; the session's \
                     own is not exposed by k5-p yet)",
                    suite_name(suite),
                    listed.byte()
                );
            }
            None => {}
        }
        if let Some(words) = policy_dropped_words(dropped_of(&p.id)) {
            let _ = writeln!(t, "  {words}");
        }
        let _ = writeln!(
            t,
            "  post-quantum: {}",
            if p.pair_key.is_some_and(|k| k.current.is_some()) {
                "pair key in use (ML-KEM-768 in every handshake)"
            } else {
                "no pair key yet (ML-KEM-768 in every handshake; the pair key comes with the first session)"
            }
        );
        let paths = o.paths_of(&p.id, now);
        let mut shown = 0;
        for v in &paths {
            if !req.all && v.state == State::Probing {
                continue;
            }
            shown += 1;
            let remote = match v.via {
                Via::Direct { remote, .. } => Some(o.real_addr(socket_of(remote))),
                Via::Relayed(_) => None,
            };
            let role = if p.current == Some(v.id) {
                "in use"
            } else {
                "warm"
            };
            let _ = writeln!(
                t,
                "  path {role}: {} {} srtt {} size {}",
                path_label(v, remote),
                state_name(v.state),
                v.srtt_ms.map_or("-".into(), |m| format!("{m} ms")),
                v.size
            );
        }
        if shown == 0 {
            let _ = writeln!(
                t,
                "  no validated path yet (`--all` shows the ones being probed)"
            );
        }
        match tv {
            Some(x) => {
                let _ = writeln!(
                    t,
                    "  loss {} (the last interval), pacer {}{} ({}), queued {} latency / {} bulk",
                    x.loss_ppm.map_or("-".into(), |l| format!("{l} ppm")),
                    match (x.pacing, x.evidence_on) {
                        (true, _) => "on",
                        (false, true) => "off (the evidence says on)",
                        (false, false) => "off",
                    },
                    x.rate.map_or(String::new(), |r| format!(" at {r} B/s")),
                    x.pacer.mode(),
                    x.queued.0,
                    x.queued.1
                );
            }
            None => {
                let _ = writeln!(t, "  pacer: lane 0 did not answer in time");
            }
        }
        let _ = writeln!(
            t,
            "  sent {} B in {} packets, received {} B in {} packets; lanes {}",
            p.counts.tx_bytes, p.counts.tx_packets, p.counts.rx_bytes, p.counts.rx_packets, p.lanes
        );
        let _ = writeln!(t, "  roster: {}", roster_text(s.node.as_ref(), &p.id));
        let _ = writeln!(t, "  not reported yet: {}", NOT_REPORTED.join(", "));
    }
    if req.all {
        let _ = writeln!(
            t,
            "counters: read from the tunnel {} (failed reads {}, reopens {}) sealed {} opened {} held {} hold-dropped {} (too big for their lane's path {}) queue-dropped {} paced {} dropped-datagrams {} relay-wrong-principal {} randomness-broken {}",
            stats.tun_packets,
            stats.tun_read_failed,
            stats.tun_reopens,
            stats.sealed,
            stats.opened,
            stats.held,
            stats.hold_dropped,
            stats.held_too_big,
            stats.traffic_dropped,
            stats.paced,
            o.endpoint_counters().dropped,
            o.endpoint_counters().relay_wrong_principal,
            o.endpoint_counters().randomness_broken
        );
        let _ = writeln!(
            t,
            "send failed: {} handshake, {} control, {} outbox; handshake messages sent: {} INIT, {} RESP, {} CONF, {} cookie request, {} cookie reply, {} fragments; wants given {} withdrawn {}",
            stats.send_failed_handshake,
            stats.send_failed_control,
            stats.send_failed_outbox,
            stats.out_init,
            stats.out_resp,
            stats.out_conf,
            stats.out_cookie_request,
            stats.out_cookie_reply,
            stats.out_fragments,
            stats.wants_given,
            stats.wants_withdrawn
        );
    }
    (Kind::Done, t.trim_end().to_string())
}

/// The pacer's settings, counters and last intervals, for `status --all --json` (inside
/// the peer's `pacer` object). Each interval (between two lane records, by counter) is
/// `[seq, at_ms, sent, rx, sent_now, loss_ppm (-1: no evidence), rx_rate, on, rate]`
/// (`k5net_traffic::ReportLog`).
fn pacer_detail(j: &mut Json, t: &TrafficView) {
    let st = &t.pacer_stats;
    j.key("enabled")
        .bool(t.pacer.enabled)
        .key("bucket_us")
        .num(t.pacer.bucket_ns / 1_000)
        .key("evidence_on")
        .bool(t.evidence_on)
        .key("reports")
        .num(st.reports)
        .key("lossy")
        .num(st.lossy)
        .key("turned_on")
        .num(st.turned_on)
        .key("turned_off")
        .num(st.turned_off)
        .key("expired")
        .num(st.expired)
        .key("on_ms")
        .num(st.on_ns / 1_000_000)
        .key("earned")
        .num(st.earned)
        .key("spent")
        .num(st.spent)
        .key("forfeited")
        .num(st.forfeited)
        .key("trains_cut")
        .num(t.stats.paced)
        .key("dropped_stale")
        .num(t.stats.dropped_stale)
        .key("dropped_bulk_full")
        .num(t.stats.dropped_bulk_full)
        .key("log")
        .begin_array();
    for r in &t.log {
        j.begin_array()
            .num(r.seq)
            .num(r.at / 1_000_000)
            .num(r.sent)
            .num(r.rx)
            .num(r.sent_now);
        if r.loss_ppm == u64::MAX {
            j.int(-1);
        } else {
            j.num(r.loss_ppm);
        }
        j.num(u64::from(r.rx_rate))
            .num(u64::from(r.on))
            .num(r.rate)
            .end_array();
    }
    j.end_array();
}

/// The pacer's setting from `dev-pacing`'s argument: `off`, `on`, or `on:<ms>` (a bucket
/// of 1 to 50 ms).
pub fn pacing_setting(arg: &str) -> Result<k5net_traffic::PacerConfig, String> {
    let d = k5net_traffic::PacerConfig::default();
    match arg.split_once(':') {
        None if arg == "off" => Ok(k5net_traffic::PacerConfig {
            enabled: false,
            ..d
        }),
        None if arg == "on" => Ok(k5net_traffic::PacerConfig { enabled: true, ..d }),
        Some(("on", ms)) => match ms.parse::<u64>() {
            Ok(ms @ 1..=50) => Ok(k5net_traffic::PacerConfig {
                enabled: true,
                bucket_ns: ms * 1_000_000,
            }),
            _ => Err(format!("`{ms}`: the bucket is 1 to 50 ms")),
        },
        _ => Err(format!("`{arg}`: off, on, or on:<ms>")),
    }
}

/// `dev-pacing`: the pacer's setting on every lane, for measurement only (a build with
/// the development feature; refused otherwise).
fn dev_pacing<D: Device>(daemon: &Mutex<Daemon<D>>, req: &Request) -> (Kind, String) {
    if !crate::config::DEV {
        return failed(
            req,
            "`dev-pacing` is for measurement only, in a build with the development feature",
        );
    }
    let cfg = match pacing_setting(&req.arg) {
        Ok(c) => c,
        Err(e) => return failed(req, &e),
    };
    let s = seen(daemon);
    let Some(live) = s.live else {
        return failed(req, DOWN_HINT);
    };
    live.set_pacing(cfg);
    log::info(
        "dev-pacing",
        &[
            ("enabled", &cfg.enabled),
            ("bucket_us", &(cfg.bucket_ns / 1_000)),
        ],
    );
    let text = format!(
        "pacing: {} (bucket {} us); each lane takes it within 100 ms",
        cfg.mode(),
        cfg.bucket_ns / 1_000
    );
    if req.json {
        let mut j = Json::new();
        j.begin_object()
            .key("ok")
            .bool(true)
            .key("enabled")
            .bool(cfg.enabled)
            .key("bucket_us")
            .num(cfg.bucket_ns / 1_000)
            .end_object();
        (Kind::Done, j.finish())
    } else {
        (Kind::Done, text)
    }
}

/// `k5net connect <peer>`: one handshake with the peer started now, not held by the
/// back-off (K5P §9.1, draft 40), unless one is under way. It is one attempt and sets no
/// standing want; the endpoint counts it (`status` shows the count).
fn connect<D: Device>(daemon: &Mutex<Daemon<D>>, req: &Request) -> (Kind, String) {
    let s = seen(daemon);
    let Some(live) = s.live else {
        return failed(req, DOWN_HINT);
    };
    let all = nameable(&s.peers, &live);
    let peer = match resolve(&all, &req.arg) {
        Ok(p) => p.clone(),
        Err(e) => return failed(req, &e),
    };
    let id = hex::encode(&peer.id);
    let r = live.observer.connect_by_hand(&peer.id, live.now_ms());
    log::info(
        "connect-by-hand",
        &[("peer", &id), ("result", &format!("{r:?}"))],
    );
    let (ok, text) = match r {
        Ok(()) => (
            true,
            format!("a handshake with {id} started: see `k5net status` for its session"),
        ),
        Err(Refused::Busy) => (
            false,
            format!("a handshake with {id} is already under way: see `k5net status`"),
        ),
        Err(Refused::NotAllowed) => (
            false,
            format!("{id} may not be connected to now (the roster does not admit it)"),
        ),
        Err(e) => (
            false,
            format!("the handshake with {id} did not start: {e:?}"),
        ),
    };
    if req.json {
        let mut j = Json::new();
        j.begin_object()
            .key("ok")
            .bool(ok)
            .key("peer")
            .str(&id)
            .key(if ok { "started" } else { "error" })
            .str(if ok { "yes" } else { text.as_str() })
            .end_object();
        (if ok { Kind::Done } else { Kind::Failed }, j.finish())
    } else {
        (if ok { Kind::Done } else { Kind::Failed }, text)
    }
}

static PING: Mutex<()> = Mutex::new(());

fn ping<D: Device>(daemon: &Mutex<Daemon<D>>, req: &Request) -> (Kind, String) {
    let s = seen(daemon);
    let Some(live) = s.live else {
        return failed(req, DOWN_HINT);
    };
    let all = nameable(&s.peers, &live);
    let peer = match resolve(&all, &req.arg) {
        Ok(p) => p.clone(),
        Err(e) => return failed(req, &e),
    };
    let Some((src, dst)) = ping_pair(&s.cfg, &peer.inner) else {
        return failed(
            req,
            "this machine has no tunnel address of the peer's families: check `address` in the configuration",
        );
    };
    let _one = PING.lock().unwrap_or_else(PoisonError::into_inner);
    let mut id = [0u8; 2];
    let _ = crate::random::os_random(&mut id);
    let ident = u16::from_be_bytes(id);
    live.echo.watch(ident);
    let count = req.param.max(1);
    let mut sent = Vec::new();
    let mut rtts: Vec<Option<f64>> = Vec::new();
    for seq in 1..=count {
        let mut payload = crate::tap::MAGIC.to_vec();
        payload.resize(56, 0x6b);
        let Some(pkt) = echo_request(src, dst, ident, seq, &payload) else {
            break;
        };
        let at = Instant::now();
        live.echo.send(pkt);
        live.wake0.wake();
        sent.push((seq, at));
        // The next goes after 500 ms, or once this one is back.
        while at.elapsed() < Duration::from_millis(500) {
            if live.echo.replies().iter().any(|r| r.seq == seq) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let last = Instant::now();
    while last.elapsed() < Duration::from_secs(2) {
        let got = live.echo.replies();
        if sent.iter().all(|(q, _)| got.iter().any(|r| r.seq == *q)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let got = live.echo.replies();
    live.echo.unwatch();
    for (seq, at) in &sent {
        rtts.push(
            got.iter()
                .find(|r| r.seq == *seq)
                .map(|r| r.at.saturating_duration_since(*at).as_secs_f64() * 1000.0),
        );
    }
    let now = live.now_ms();
    let o = &live.observer;
    let current = o
        .peers()
        .into_iter()
        .find(|p| p.id == peer.id)
        .and_then(|p| p.current);
    let paths = o.paths_of(&peer.id, now);
    let answered = rtts.iter().filter(|r| r.is_some()).count();
    let kind = if answered > 0 {
        Kind::Done
    } else {
        Kind::Failed
    };
    if req.json {
        let mut j = Json::new();
        j.begin_object()
            .key("ok")
            .bool(answered > 0)
            .key("peer")
            .str(&hex::encode(&peer.id))
            .key("from")
            .str(&src.to_string())
            .key("to")
            .str(&dst.to_string())
            .key("echoes")
            .begin_array();
        for (k, r) in rtts.iter().enumerate() {
            j.begin_object().key("seq").num(k as u64 + 1).key("rtt_ms");
            match r {
                Some(ms) => j.float(*ms),
                None => j.null(),
            };
            j.end_object();
        }
        j.end_array().key("paths").begin_array();
        for v in &paths {
            let remote = match v.via {
                Via::Direct { remote, .. } => Some(o.real_addr(socket_of(remote))),
                Via::Relayed(_) => None,
            };
            j.begin_object()
                .key("path")
                .str(&path_label(v, remote))
                .key("in_use")
                .bool(current == Some(v.id))
                .key("state")
                .str(state_name(v.state))
                .key("probe_srtt_ms")
                .opt_num(v.srtt_ms)
                .key("last_alive_ms_ago")
                .opt_num(v.alive_at.map(|a| now.saturating_sub(a)))
                .end_object();
        }
        j.end_array();
        if answered == 0 {
            j.key("error").str(&no_reply(&peer, count));
        }
        j.end_object();
        return (kind, j.finish());
    }
    let mut t = format!(
        "ping {} ({dst}) from {src}, over the tunnel:\n",
        hex::encode(&peer.id)
    );
    for (k, r) in rtts.iter().enumerate() {
        let _ = match r {
            Some(ms) => writeln!(
                t,
                "  echo {}: {ms:.3} ms (on the path in use, answered by the peer's daemon)",
                k + 1
            ),
            None => writeln!(t, "  echo {}: no reply", k + 1),
        };
    }
    let _ = writeln!(t, "each path, by its own probes inside the session:");
    for v in &paths {
        let remote = match v.via {
            Via::Direct { remote, .. } => Some(o.real_addr(socket_of(remote))),
            Via::Relayed(_) => None,
        };
        let _ = writeln!(
            t,
            "  {} {}{}: srtt {}, last heard {}",
            path_label(v, remote),
            state_name(v.state),
            if current == Some(v.id) {
                " (in use)"
            } else {
                ""
            },
            v.srtt_ms.map_or("-".into(), |m| format!("{m} ms")),
            ago(now, v.alive_at)
        );
    }
    if answered == 0 {
        let _ = writeln!(t, "{}", no_reply(&peer, count));
    }
    (kind, t.trim_end().to_string())
}

fn no_reply(peer: &daemon::Named, count: u16) -> String {
    format!(
        "no reply from {} to {count} echo(es): see `k5net status` for its session and paths, \
         and `k5net doctor`",
        hex::encode(&peer.id)
    )
}

/// `doctor`'s answer on the access rules (`spec/k5net-policy-v1.md` §6): the rules that
/// apply to this machine in words, what was refused and why, and the last refusals. A
/// refusal is never a mystery: each names its peer, protocol, ports, direction and reason.
fn access_rules_check(v: &crate::dataplane::PolicyView) -> Check {
    use crate::policy::form::Dir;
    if !v.on {
        return check(
            "access rules",
            "warn",
            "not enforced: a development build with static peers and no rules from the control plane",
        );
    }
    if !v.given {
        return check(
            "access rules",
            "warn",
            "no rules from the control plane yet: every packet is refused until they come",
        );
    }
    let rules = if v.rules.is_empty() {
        "no rule names this machine: it opens no flow and takes none".to_string()
    } else {
        v.rules.join("; ")
    };
    let dropped: u64 = v.counts.iter().map(|(_, c)| c.dropped()).sum();
    let mut detail = format!(
        "{rules}. Refused: {dropped} packet(s) ({} recorded); flows {}, fragments {}",
        v.recorded, v.flows, v.frags
    );
    for r in v.refusals.iter().rev().take(5) {
        let dir = match r.dir {
            Dir::In => "in",
            Dir::Out => "out",
        };
        detail.push_str(&format!(
            "; {} {dir} proto {} ports {}->{}: {}",
            &hex::encode(&r.peer)[..8],
            r.proto,
            r.ports.0,
            r.ports.1,
            r.reason.words()
        ));
    }
    check("access rules", "ok", detail)
}

/// One check of `doctor`.
struct Check {
    name: &'static str,
    /// "ok", "warn", "fail" or "later" (not built yet).
    state: &'static str,
    detail: String,
}

/// A warning when a peer's path ceiling (`path=` in the static-peer file; probing never
/// confirms more) carries smaller inner packets than the tunnel's MTU: every full-size
/// packet then gets an ICMP "too big" and, below a path of 1312, goes with "don't
/// fragment" clear and so without UDP GSO, packet by packet (perf round 2: the daemon at
/// half the first light's rate). `None` when every peer's ceiling carries the MTU.
fn path_ceiling_check(cfg: &crate::config::Config, peers: &[crate::Peer]) -> Option<Check> {
    let mtu = cfg.mtu as usize;
    let short: Vec<String> = peers
        .iter()
        .filter(|p| crate::inner::inner_max(p.path_size) < mtu)
        .map(|p| {
            format!(
                "{} (path {} carries inner packets of at most {})",
                &crate::hex::encode(&p.id)[..8],
                p.path_size,
                crate::inner::inner_max(p.path_size)
            )
        })
        .collect();
    (!short.is_empty()).then(|| {
        check(
            "path ceiling",
            "warn",
            format!(
                "mtu {mtu}, but {}: full-size packets get ICMP \"too big\", and under a path of {} they go without UDP GSO. Raise the peer's `path=` (or lower `mtu`)",
                short.join("; "),
                crate::inner::FLOOR
            ),
        )
    })
}

/// The TUN's transmit queue length, the discipline asked for and whether the TUN is kept
/// drained (Linux), for the interface line: ", transmit queue 64 (set), qdisc fq_codel
/// (set), drained on (the default)".
#[cfg(target_os = "linux")]
fn tun_queue_note(name: &str, cfg: &crate::config::Config) -> String {
    let len = k5net_io::linux::link_tx_queue_len(name)
        .map_or_else(|e| format!("unreadable ({e})"), |l| l.to_string());
    let set = if cfg.tun_queue.is_some() {
        "set"
    } else {
        "the system's"
    };
    let qdisc = cfg
        .tun_qdisc
        .map_or_else(|| "the system's".to_string(), |q| format!("{q} (set)"));
    let drain = if cfg.tun_drain {
        "on"
    } else {
        "off (latency under load may exceed the bare link's)"
    };
    let default = if cfg.tun_drain == crate::config::DEFAULT_TUN_DRAIN {
        "the default"
    } else {
        "set"
    };
    format!(", transmit queue {len} ({set}), qdisc {qdisc}, drained {drain} ({default})")
}

#[cfg(not(target_os = "linux"))]
fn tun_queue_note(_name: &str, cfg: &crate::config::Config) -> String {
    format!(", drained {}", if cfg.tun_drain { "on" } else { "off" })
}

/// K5P draft 66: a handshake whose 32 further index draws were all in use, counted by
/// k5-p (`Counters::randomness_broken`): the alarm in plain words if there was any, for
/// status and doctor. Two machines' indexes collide that often only if the randomness
/// they come from repeats itself.
pub fn randomness_alarm(broken: u64) -> Option<String> {
    (broken > 0).then(|| {
        format!(
            "this machine's source of randomness looks broken: {broken} time(s) every index \
             it drew for a session was one already in use (K5P draft 66). Its keys and \
             handshakes depend on it: stop the tunnel and have the machine's random number \
             source looked at"
        )
    })
}

/// Doctor's line for [`randomness_alarm`]: ok while the count is 0, else a failure.
fn randomness_check(broken: u64) -> Check {
    match randomness_alarm(broken) {
        Some(a) => check("randomness", "fail", a),
        None => check(
            "randomness",
            "ok",
            "no handshake found every index it drew already in use (K5P draft 66)",
        ),
    }
}

/// Doctor's `forwarding` line (policy §3.3, ruling P5): the host's switches as `up` and
/// the looks every 30 s since read them. Allowed by `allow-forwarding-host yes`: a
/// warning; switched on and not allowed, or unreadable, while the tunnel is up: a failure.
fn forwarding_check(f: &daemon::HostForwarding) -> Check {
    match f.alarm() {
        Some(alarm) if f.fails() => check("forwarding", "fail", alarm),
        Some(alarm) => check("forwarding", "warn", alarm),
        None => check(
            "forwarding",
            "ok",
            "the host forwards no IP packets between interfaces: read when the tunnel came up, and every 30 s since (policy §3.3)",
        ),
    }
}

fn check(name: &'static str, state: &'static str, detail: impl Into<String>) -> Check {
    Check {
        name,
        state,
        detail: detail.into(),
    }
}

/// The shipped systemd unit.
pub const SYSTEMD_UNIT: &str = include_str!("units/k5net.service");
/// The shipped LaunchDaemon property list.
pub const LAUNCHD_PLIST: &str = include_str!("units/dev.k5net.daemon.plist");

/// Where launchd reads the property list, and starts the daemon from at every boot
/// (`RunAtLoad`). The run sheet's B1 leaves it staged beside the program; D1 (E4 on a
/// joining member) installs it here.
pub const LAUNCHD_PLIST_PATH: &str = "/Library/LaunchDaemons/dev.k5net.daemon.plist";

/// Doctor's `boot` warning (macOS): the property list is where launchd starts it at every
/// boot, yet this machine has no roster: a reboot starts the daemon, its tunnel and
/// routes, before the network exists (a machine between the run sheet's B and D). None
/// once it has a roster, or with the property list only staged.
fn boot_hold_check(plist_at_boot: bool, has_roster: bool) -> Option<Check> {
    (plist_at_boot && !has_roster).then(|| {
        check(
            "boot",
            "warn",
            format!(
                "{LAUNCHD_PLIST_PATH} is installed and this machine has no roster yet: launchd \
                 starts the daemon at every boot, before the network exists. Unless the run \
                 sheet's D1 or E4 put it there for this start, take it out (`launchctl bootout \
                 system/dev.k5net.daemon`, then `rm {LAUNCHD_PLIST_PATH}`); the copy B1 \
                 staged beside the program stays"
            ),
        )
    })
}

/// The service unit's state: whether this process was started by it, whether it is
/// installed where the platform looks, and whether it is the one shipped.
pub fn unit_state() -> (&'static str, String) {
    let (by, places, shipped, name) = if cfg!(target_os = "macos") {
        (
            std::env::var("XPC_SERVICE_NAME").is_ok_and(|v| v == "dev.k5net.daemon"),
            &[LAUNCHD_PLIST_PATH][..],
            LAUNCHD_PLIST,
            "launchd (dev.k5net.daemon)",
        )
    } else {
        (
            std::env::var_os("INVOCATION_ID").is_some(),
            &[
                "/etc/systemd/system/k5net.service",
                "/usr/lib/systemd/system/k5net.service",
                "/lib/systemd/system/k5net.service",
            ][..],
            SYSTEMD_UNIT,
            "systemd (k5net.service)",
        )
    };
    let installed = places.iter().find(|p| Path::new(p).exists());
    let file = match installed {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(text) if text == shipped => format!("installed at {p}, the same as shipped"),
            Ok(_) => format!("installed at {p}, but it differs from the one shipped"),
            Err(e) => format!("installed at {p}, unreadable: {e}"),
        },
        None => "not installed (see crates/k5-net/INSTALL.md)".to_string(),
    };
    let state = if by && installed.is_some() {
        "ok"
    } else {
        "warn"
    };
    (
        state,
        format!(
            "started by {name}: {}; unit file {file}",
            if by { "yes" } else { "no" }
        ),
    )
}

/// What the process holds, said for doctor.
pub fn privileges() -> String {
    let euid = k5net_io::process::euid();
    #[cfg(target_os = "linux")]
    {
        match k5net_io::process::caps::current() {
            Ok(c) => format!(
                "uid {euid}; capabilities effective [{}], bounding [{}]; no_new_privs {}",
                k5net_io::process::caps::names(c.effective).join(" "),
                if c.bounding.count_ones() > 8 {
                    format!("{} capabilities", c.bounding.count_ones())
                } else {
                    k5net_io::process::caps::names(c.bounding).join(" ")
                },
                c.no_new_privs
            ),
            Err(e) => format!("uid {euid}; capabilities unreadable: {e}"),
        }
    }
    #[cfg(target_os = "macos")]
    {
        if crate::helper::installed().is_some() {
            format!(
                "uid {euid}, not root: the utun and the mesh's routes go through the root \
                 helper, which refuses anything else"
            )
        } else {
            format!(
                "uid {euid}; not split (no `--user`): the daemon keeps root for `up` and `down`"
            )
        }
    }
}

/// `doctor`'s line for the signer key, when the node's loop has found that a sealed key
/// in use is not the active one: a failure, with the command that ends it.
pub(crate) fn signer_key_check(
    view: &crate::node::run::NodeView,
) -> Option<(&'static str, String)> {
    view.signer_key_stale
        .as_ref()
        .map(|what| ("fail", what.clone()))
}

pub(crate) fn doctor<D: Device>(daemon: &Mutex<Daemon<D>>, req: &Request) -> (Kind, String) {
    let (s, kernel, exists) = {
        let d = lock(daemon);
        let s = Seen {
            me: d.peer_id(),
            peers: d.peers().to_vec(),
            cfg: d.config().clone(),
            live: d.live(),
            node: d.node_view(),
            forwarding: d.forwarding().clone(),
        };
        let kernel = d.kernel();
        let exists = s.live.as_ref().map(|l| d.interface_exists(&l.name));
        (s, kernel, exists)
    };
    let mut checks = vec![check(
        "daemon",
        "ok",
        format!(
            "k5net {}; this machine {}; {}",
            env!("CARGO_PKG_VERSION"),
            hex::encode(&s.me),
            privileges()
        ),
    )];
    let key = crate::keyfile::path(&s.cfg.state_dir);
    checks.push(match std::fs::metadata(&key) {
        Ok(m) if m.mode() & 0o077 == 0 => check(
            "key file",
            "ok",
            format!("{} mode {:o}", key.display(), m.mode() & 0o777),
        ),
        Ok(m) => check(
            "key file",
            "fail",
            format!(
                "{} mode {:o}: readable by others; it must be 0600",
                key.display(),
                m.mode() & 0o777
            ),
        ),
        Err(e) => check("key file", "fail", format!("{}: {e}", key.display())),
    });
    let (ustate, udetail) = unit_state();
    checks.push(check("unit", ustate, udetail));
    if cfg!(target_os = "macos")
        && let Some(v) = &s.node
        && let Some(c) = boot_hold_check(
            Path::new(LAUNCHD_PLIST_PATH).exists(),
            v.ready || v.roster_epoch.is_some(),
        )
    {
        checks.push(c);
    }
    // The approver directory's exclusion from Time Machine (macOS), as read at start-up.
    if let Some(Some(read)) = crate::tools::approver::backups_at_start() {
        let dir = std::path::Path::new(crate::tools::approver::DEFAULT_DIR);
        let (state, detail) = crate::tools::approver::backups_check_text(dir, read);
        checks.push(check("approver folder", state, detail));
    }
    // A sealed signer key that is not the active one (re-root part 2, the retiring
    // re-root): a failure until the brand-new credential is the signer's.
    if let Some((state, detail)) = s.node.as_ref().and_then(signer_key_check) {
        checks.push(check("signer key", state, detail));
    }
    // The sealed standby on this Mac, if there is one (re-root part 2), as read at start-up.
    if let Some(Some(read)) = crate::tools::standby::standby_at_start() {
        let (state, detail) = crate::tools::standby::standby_check_text(read);
        checks.push(check("standby", state, detail));
    }
    // The provider in use while up; down, the one `up` would choose.
    let choice = s
        .live
        .as_ref()
        .map_or_else(Selected::at_start_up, |l| l.observer.settings().provider);
    let built: Vec<&str> = Selected::ALL.iter().map(|p| p.name()).collect();
    checks.push(check(
        "cipher provider",
        "ok",
        format!(
            "{} ({}); built in: {}",
            choice.provider,
            choice.reason,
            built.join(", ")
        ),
    ));
    // The pacer's mode: by default it paces on the evidence, which is by counter (paths
    // draft 10's lane records); `dev-pacing off` only logs it.
    let pacing = s
        .live
        .as_ref()
        .map_or_else(k5net_traffic::PacerConfig::default, |l| l.pacing());
    checks.push(check(
        "pacing",
        "ok",
        format!(
            "{} (bucket {} us){}",
            pacing.mode(),
            pacing.bucket_ns / 1_000,
            if s.live.is_none() {
                "; the default"
            } else {
                ""
            }
        ),
    ));
    match &s.live {
        None => checks.push(check("tunnel", "warn", DOWN_HINT)),
        Some(live) => {
            let sum = |f: fn(&crate::dataplane::Stats) -> u64| -> u64 {
                live.lane_snaps().iter().map(|l| f(&l.stats)).sum()
            };
            checks.push(tunnel_check(
                live.up_at.elapsed().as_secs(),
                live.lanes.len(),
                TunReads {
                    failing: sum(|s| s.tun_failing),
                    failed: sum(|s| s.tun_read_failed),
                    reopens: sum(|s| s.tun_reopens),
                },
            ));
            checks.push(if !s.cfg.tunnel {
                check(
                    "interface",
                    "ok",
                    "none: `tunnel off` (the signer's machine: no interface, address or route)",
                )
            } else if !kernel {
                check(
                    "interface",
                    "ok",
                    format!("{} (a stand-in, not a kernel interface)", live.name),
                )
            } else if exists == Some(true) {
                match link_mtu(&live.name) {
                    Ok(m) if m == s.cfg.mtu => check(
                        "interface",
                        "ok",
                        format!(
                            "{} index {:?}, MTU {m}{}",
                            live.name,
                            live.index,
                            tun_queue_note(&live.name, &s.cfg)
                        ),
                    ),
                    Ok(m) => check(
                        "interface",
                        "warn",
                        format!("{} MTU {m}, not the configured {}", live.name, s.cfg.mtu),
                    ),
                    Err(e) => check(
                        "interface",
                        "warn",
                        format!("{}: MTU unreadable: {e}", live.name),
                    ),
                }
            } else {
                check(
                    "interface",
                    "fail",
                    format!(
                        "{} is gone while the tunnel is up: run `k5net down` and `k5net up`",
                        live.name
                    ),
                )
            });
            checks.push(check("offloads", "ok", live.offloads.clone()));
            checks.push(forwarding_check(&s.forwarding));
            checks.push(access_rules_check(&live.observer.policy_view()));
            if let Some(v) = live.observer.relay_hub_view() {
                checks.push(relay_hub_check(&v));
            }
            checks.push(randomness_check(
                live.observer.endpoint_counters().randomness_broken,
            ));
            let warnings = live.observer.setup_warnings();
            let gso_off: u64 = live
                .lane_snaps()
                .iter()
                .flat_map(|l| [l.udp.0, l.udp.1])
                .flatten()
                .map(batched_off)
                .sum();
            if warnings.is_empty() && gso_off == 0 {
                checks.push(check(
                    "sockets",
                    "ok",
                    "batched sends and receives in use on every socket (GSO/GRO on Linux, sendmsg_x/recvmsg_x on macOS)",
                ));
            }
            for w in warnings {
                checks.push(check("sockets", "warn", w));
            }
            if gso_off > 0 {
                checks.push(check(
                    "sockets",
                    "warn",
                    format!(
                        "batched calls turned off {gso_off} time(s) after an error: one datagram a call instead (correct, slower)"
                    ),
                ));
            }
            if kernel && let Some(ix) = live.index {
                match daemon::route_table() {
                    Ok(t) => {
                        for p in &s.cfg.mesh {
                            let ok = t.iter().any(|r| r.dst == *p && r.index == ix);
                            checks.push(if ok {
                                check("route", "ok", format!("{p} through {}", live.name))
                            } else {
                                check(
                                    "route",
                                    "fail",
                                    format!("{p} is not routed through {}: run `k5net down` and `k5net up`", live.name),
                                )
                            });
                        }
                    }
                    Err(e) => checks.push(check(
                        "route",
                        "fail",
                        format!("reading the routing table: {e:?}"),
                    )),
                }
            }
        }
    }
    if kernel {
        let tunnel = s.live.as_ref().and_then(|l| l.index);
        let mut clash = Vec::new();
        for p in &s.cfg.mesh {
            match daemon::clashes(p, tunnel, &s.cfg.addresses) {
                Ok(c) if c.is_empty() => {}
                Ok(c) => clash.push(format!(
                    "{p} overlaps {}",
                    c.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; ")
                )),
                Err(e) => clash.push(format!("{p}: reading the routing table: {e:?}")),
            }
        }
        checks.push(if clash.is_empty() {
            check(
                "route clash",
                "ok",
                "no route of this machine overlaps the mesh",
            )
        } else {
            check(
                "route clash",
                "fail",
                format!(
                    "{}: remove the route, or choose another mesh prefix",
                    clash.join("; ")
                ),
            )
        });
    }
    checks.push(match s.cfg.metrics {
        Some(a) => check(
            "metrics",
            "ok",
            format!("on, http://{a}/metrics (localhost only)"),
        ),
        None => check(
            "metrics",
            "ok",
            "off (`metrics 127.0.0.1:<port>` turns it on)",
        ),
    });
    checks.push(match (&s.node, s.peers.len()) {
        (Some(v), _) if v.admitted.is_empty() => check(
            "peers",
            "warn",
            "none admitted yet: the control plane admits them from the network's roster once \
             this machine is in a network and ready",
        ),
        (Some(v), _) => check(
            "peers",
            "ok",
            format!("{} admitted by the network's roster", v.admitted.len()),
        ),
        (None, 0) => check(
            "peers",
            "warn",
            "none: this daemon has no control plane and its static-peer file lists nobody",
        ),
        (None, n) => check(
            "peers",
            "ok",
            format!("{n} (from the development static-peer file)"),
        ),
    });
    if let Some(c) = path_ceiling_check(&s.cfg, &s.peers) {
        checks.push(c);
    }
    checks.push(match &s.node {
        Some(v) => names_check(&s.cfg, v),
        None => check(
            "names block",
            "ok",
            "none: a development build with static peers: no roster, no names",
        ),
    });
    checks.push(match &s.node {
        None => check(
            "roster",
            "ok",
            "none: a development build with static peers: no roster, no control plane",
        ),
        Some(v) => match (&v.stopped, v.ready, v.roster_epoch) {
            (Some(why), _, _) => check("roster", "fail", format!("the node stopped: {why}")),
            (None, false, _) => check(
                "roster",
                "warn",
                "not ready: this machine is in no network yet, or its roster is still being read",
            ),
            (None, true, epoch) if v.frozen => check(
                "roster",
                "warn",
                format!(
                    "ready; epoch {}; {FROZEN_LINE}",
                    epoch.map_or("unknown".into(), |e| e.to_string()),
                ),
            ),
            (None, true, epoch) => check(
                "roster",
                "ok",
                format!(
                    "ready; epoch {}",
                    epoch.map_or("unknown".into(), |e| e.to_string()),
                ),
            ),
        },
    });
    let failed = checks.iter().any(|c| c.state == "fail");
    let kind = if failed { Kind::Failed } else { Kind::Done };
    if req.json {
        let mut j = Json::new();
        j.begin_object()
            .key("ok")
            .bool(!failed)
            .key("checks")
            .begin_array();
        for c in &checks {
            j.begin_object()
                .key("check")
                .str(c.name)
                .key("state")
                .str(c.state)
                .key("detail")
                .str(&c.detail)
                .end_object();
        }
        j.end_array().end_object();
        return (kind, j.finish());
    }
    let mut t = String::new();
    for c in &checks {
        let _ = writeln!(t, "{:<5} {:<12} {}", c.state, c.name, c.detail);
    }
    if failed {
        let _ = writeln!(t, "some checks failed: each says what to do");
    }
    (kind, t.trim_end().to_string())
}

#[cfg(target_os = "linux")]
use k5net_io::linux::UdpStats;
#[cfg(target_os = "macos")]
use k5net_io::macos::UdpStats;

/// A counter of every lane's sockets, summed.
fn sockets(lanes: &[crate::metrics::LaneSnap], f: impl Fn(&UdpStats) -> u64) -> u64 {
    lanes
        .iter()
        .flat_map(|l| [l.udp.0, l.udp.1])
        .flatten()
        .map(|u| f(&u))
        .sum()
}

/// The send system calls of a socket: GSO, `sendmmsg` and plain sends on Linux.
#[cfg(target_os = "linux")]
fn udp_send_calls(u: &UdpStats) -> u64 {
    u.gso_sends + u.mmsg_sends + u.single_sends
}

/// The send system calls of a socket: `sendmsg_x`, plain batch sends and one-off sends
/// on macOS.
#[cfg(target_os = "macos")]
fn udp_send_calls(u: &UdpStats) -> u64 {
    u.x_sends + u.plain_sends + u.single_sends
}

/// The receive system calls of a socket that took something (Linux).
#[cfg(target_os = "linux")]
fn udp_recv_calls(u: &UdpStats) -> u64 {
    u.recv_calls
}

/// The receive system calls of a socket that took something (macOS).
#[cfg(target_os = "macos")]
fn udp_recv_calls(u: &UdpStats) -> u64 {
    u.x_recvs + u.plain_recvs
}

/// The reads of the tunnel's device, for doctor: failed reads in a row now, failed reads
/// and reopens since the start.
struct TunReads {
    failing: u64,
    failed: u64,
    reopens: u64,
}

/// doctor's `tunnel` line for a tunnel that is up: `warn` while reads of its device are
/// failing (`tun_failing`): this machine's packets are not read, so none is sent, until
/// a read succeeds again or the device is reopened (a utun whose read side ended, macOS
/// 26). Failed reads and reopens since the start are said on an `ok` line too.
fn tunnel_check(up_secs: u64, lanes: usize, r: TunReads) -> Check {
    let base = format!("up {up_secs}s, {lanes} lane(s)");
    if r.failing > 0 {
        return check(
            "tunnel",
            "warn",
            format!(
                "{base}; reading the tunnel's device is failing ({} in a row): this machine's packets are not sent meanwhile; after 3 s of failed reads the device is reopened (the log's tun-read-failed and tun-reopened say why)",
                r.failing
            ),
        );
    }
    if r.failed > 0 || r.reopens > 0 {
        return check(
            "tunnel",
            "ok",
            format!(
                "{base}; reads of the tunnel's device failed {} time(s) since the start and it was reopened {} time(s); reading now",
                r.failed, r.reopens
            ),
        );
    }
    check("tunnel", "ok", base)
}

/// How often a socket turned its batched sends off after an error.
#[cfg(target_os = "linux")]
fn batched_off(u: k5net_io::linux::UdpStats) -> u64 {
    u.gso_turned_off
}

/// How often a socket turned its batched sends or receives off after an error.
#[cfg(target_os = "macos")]
fn batched_off(u: k5net_io::macos::UdpStats) -> u64 {
    u.send_x_off + u.recv_x_off
}

#[cfg(target_os = "linux")]
fn link_mtu(name: &str) -> io::Result<u32> {
    k5net_io::linux::link_mtu(name)
}

#[cfg(target_os = "macos")]
fn link_mtu(name: &str) -> io::Result<u32> {
    k5net_io::macos::link_mtu(name)
}

fn trace<D: Device>(
    daemon: &Mutex<Daemon<D>>,
    req: &Request,
    s: &mut UnixStream,
    shutting: &AtomicBool,
) -> (Kind, String) {
    let seen = seen(daemon);
    let Some(live) = seen.live else {
        return failed(req, DOWN_HINT);
    };
    let all = nameable(&seen.peers, &live);
    let peer = match resolve(&all, &req.arg) {
        Ok(p) => p.clone(),
        Err(e) => return failed(req, &e),
    };
    let o = &live.observer;
    let ring = o.trace();
    let mut cursor = ring.start();
    let start = Instant::now();
    let base = live.now_ms();
    let mut shown = 0u64;
    let mut lost = 0u64;
    let mut recs = Vec::new();
    let mut gone = false;
    while start.elapsed() < Duration::from_secs(u64::from(req.param))
        && !shutting.load(Ordering::Relaxed)
    {
        std::thread::sleep(Duration::from_millis(100));
        // The peer's addresses, as the sockets see them: its stand-in list and every path.
        let now = live.now_ms();
        let mut addrs: Vec<SocketAddr> =
            peer.addrs.iter().copied().map(|a| o.real_addr(a)).collect();
        for v in o.paths_of(&peer.id, now) {
            if let Via::Direct { remote, .. } = v.via {
                addrs.push(o.real_addr(socket_of(remote)));
            }
        }
        recs.clear();
        let (last, l) = ring.read(cursor, &mut recs);
        cursor = last;
        lost += l;
        for r in &recs {
            let mine = r
                .peer
                .map_or_else(|| addrs.contains(&r.remote), |p| p == peer.id);
            if !mine {
                continue;
            }
            shown += 1;
            let line = trace_line(r, base, req.json);
            if send(s, Kind::Line, line).is_err() {
                gone = true;
                break;
            }
        }
        if gone {
            break;
        }
    }
    ring.stop();
    if req.json {
        let mut j = Json::new();
        j.begin_object()
            .key("ok")
            .bool(true)
            .key("shown")
            .num(shown)
            .key("lost")
            .num(lost)
            .end_object();
        (Kind::Done, j.finish())
    } else {
        (
            Kind::Done,
            format!("{shown} packet(s) shown, {lost} lost (the trace fell behind)"),
        )
    }
}

fn trace_line(r: &crate::trace::Record, base: u64, json: bool) -> String {
    let t = r.at_ms.saturating_sub(base) as f64 / 1000.0;
    let queue = r.queue.map(|q| match q {
        crate::trace::Queue::Latency => "latency",
        crate::trace::Queue::Bulk => "bulk",
    });
    if json {
        let mut j = Json::new();
        j.begin_object()
            .key("t")
            .float(t)
            .key("dir")
            .str(if r.out { "out" } else { "in" })
            .key("lane")
            .num(u64::from(r.lane))
            .key("type")
            .str(r.kind())
            .key("class")
            .opt_str(r.class())
            .key("k5p_lane")
            .opt_num(r.k5p_lane().map(u64::from))
            .key("key_phase")
            .opt_num(r.phase().map(u64::from))
            .key("queue")
            .opt_str(queue)
            .key("size")
            .num(u64::from(r.len))
            .key("path")
            .str(&r.remote.to_string())
            .end_object();
        return j.finish();
    }
    let mut l = format!(
        "{t:>9.3} {:<3} lane{} {:<14}",
        if r.out { "out" } else { "in" },
        r.lane,
        r.kind()
    );
    if let Some(c) = r.class() {
        let _ = write!(
            l,
            " class={c} k5p-lane={} phase={}",
            r.k5p_lane().unwrap_or(0),
            r.phase().unwrap_or(0)
        );
    }
    if let Some(q) = queue {
        let _ = write!(l, " queue={q}");
    }
    let _ = write!(l, " {}B {}", r.len, r.remote);
    l
}

#[cfg(test)]
mod path_ceiling_tests {
    use super::*;

    fn peer(path: usize) -> crate::Peer {
        crate::Peer {
            id: [7; 16],
            static_key: [0; 32],
            kem_key: Box::new([0; k5p_crypto::KEM_EK_LEN]),
            endpoint: "198.19.10.2:51820".parse().unwrap(),
            also: Vec::new(),
            inner: vec!["198.18.0.2".parse().unwrap()],
            path_size: path,
        }
    }

    #[test]
    fn a_path_ceiling_below_the_mtu_is_warned_about() {
        let cfg = crate::config::parse(&format!(
            "network-id {}\naddress 198.18.0.1\nmesh 198.18.0.0/16\nmtu 1400\n",
            "07".repeat(32)
        ))
        .unwrap();
        let c = path_ceiling_check(&cfg, &[peer(1232)]).expect("a warning");
        let text = c.detail.clone();
        assert!(
            text.contains("path 1232 carries inner packets of at most 1280"),
            "{text}"
        );
        assert!(path_ceiling_check(&cfg, &[peer(1472)]).is_none());
        assert!(path_ceiling_check(&cfg, &[]).is_none());
    }
}

#[cfg(test)]
mod relay_hub_tests {
    use super::{Json, relay_hub_check, relay_hub_json, relay_hub_words};
    use crate::dataplane::RelayHubView;
    use k5net_relay::frames::SetNo;
    use k5net_relay::hub::{Counters, SetCounters, SetView};

    fn view() -> RelayHubView {
        RelayHubView {
            config: Default::default(),
            counters: Counters {
                malformed: 1,
                unknown_id: 2,
                frames_dropped: 3,
                refused: [0, 4, 0, 5],
                made: 1,
                deleted: 0,
            },
            sets: vec![SetView {
                lo: [0xA1; 16],
                hi: [0xB2; 16],
                lanes: 2,
                set_no: SetNo([0x44; 8]),
                counters: SetCounters {
                    forwarded: 10,
                    bytes: 1000,
                    source: 7,
                    limit: 6,
                    too_long: 1,
                    no_path: 2,
                },
                depth: k5net_relay::hub::Config::default().depth,
            }],
            loop_counts: crate::relay::RelayCounts {
                link_queued: 9,
                link_sent: 8,
                link_dropped: 1,
                ..Default::default()
            },
        }
    }

    /// Relay §5 and EN43: a setting raised to a floor shows as set and as used, in the
    /// words, the JSON and `doctor` (a warning); a setting at or above its floor shows
    /// nothing of the kind.
    #[test]
    fn a_setting_raised_to_its_floor_is_shown_and_one_at_it_is_not() {
        let v = view();
        assert!(!relay_hub_words(&v).iter().any(|w| w.contains("raised")));
        assert_eq!(relay_hub_check(&v).state, "ok");
        let mut j = Json::new();
        j.begin_object();
        relay_hub_json(&mut j, &v);
        j.end_object();
        assert!(j.finish().contains("\"raised\":[]"));
        let mut v = view();
        v.config.depth = 1_000;
        v.sets[0].depth = 4_010;
        let words = relay_hub_words(&v);
        assert_eq!(
            words[2],
            "relay hub relay-depth: set 1000, in use 4010: raised to one datagram of the largest \
             size the hub forwards (relay §5)"
        );
        let mut j = Json::new();
        j.begin_object();
        relay_hub_json(&mut j, &v);
        j.end_object();
        let text = j.finish();
        assert!(
            text.contains("\"raised\":[{\"setting\":\"relay-depth\",\"set\":1000,\"used\":4010,\"varies\":false}]"),
            "{text}"
        );
        let c = relay_hub_check(&v);
        assert_eq!(c.state, "warn");
        // A second set whose figure gives it 1,322: the sets differ, "up to" the largest.
        let mut two = v.clone();
        let mut other = two.sets[0];
        other.lo = [0xC3; 16];
        other.depth = 1_322;
        two.sets.push(other);
        assert_eq!(
            relay_hub_words(&two)[2],
            "relay hub relay-depth: set 1000, in use up to 4010: raised to one datagram of the \
             largest size the hub forwards (relay §5)"
        );
        assert!(
            c.detail.contains("relay-depth set 1000, in use 4010"),
            "{}",
            c.detail
        );
    }

    /// Relay §4 and §6: the hub's counters and each set's, failed source checks
    /// included, in the status's words and JSON and in `doctor`.
    #[test]
    fn a_hubs_sets_and_their_drops_in_the_status_and_doctor() {
        let v = view();
        let words = relay_hub_words(&v);
        assert_eq!(
            words[0],
            "relay hub: 1 path set(s); dropped: 1 malformed, 2 with an unknown id, 3 frame(s); \
             opens refused by code 1 to 4: 0/4/0/5"
        );
        assert_eq!(
            words[1],
            "relay hub link: 9 queued, 8 sent from the queue, 1 dropped by its bound (relay §6)"
        );
        assert_eq!(
            words[2],
            "  set a1a1a1a1…/b2b2b2b2… (2 lane(s)): forwarded 10 (1000 bytes); dropped: source 7, \
             limit 6, too long 1, no path 2"
        );
        let mut j = Json::new();
        j.begin_object();
        relay_hub_json(&mut j, &v);
        j.end_object();
        let text = j.finish();
        for want in [
            "\"sets\":1",
            "\"unknown_id\":2",
            "\"refused\":[0,4,0,5]",
            "\"source\":7",
            "\"limit\":6",
            "\"too_long\":1",
            "\"no_path\":2",
            "\"link_dropped\":1",
        ] {
            assert!(text.contains(want), "{want} in {text}");
        }
        let c = relay_hub_check(&v);
        assert_eq!(c.name, "relay hub");
        assert!(
            c.detail.contains("7 failing the source check") && c.detail.contains("6 over a limit"),
            "{}",
            c.detail
        );
    }
}

#[cfg(test)]
mod policy_dropped_tests {
    use super::{Json, policy_dropped_json, policy_dropped_words};
    use crate::policy::engine::PeerCounts;
    use crate::policy::form::Drop;

    /// Policy §6: a peer's drops by reason in the status, in words and in JSON.
    #[test]
    fn a_peers_drops_by_reason_in_the_status() {
        let mut c = PeerCounts::default();
        let at = |d: Drop| Drop::ALL.iter().position(|x| *x == d).unwrap();
        c.form[at(Drop::NotCarried)] = 1;
        c.flow = 4;
        assert_eq!(
            policy_dropped_words(Some(&c)).as_deref(),
            Some("access rules dropped 5 packet(s): not_carried 1, flow 4")
        );
        assert_eq!(policy_dropped_words(Some(&PeerCounts::default())), None);
        assert_eq!(policy_dropped_words(None), None);
        let mut j = Json::new();
        j.begin_object();
        policy_dropped_json(&mut j, Some(&c));
        j.end_object();
        assert_eq!(
            j.finish(),
            r#"{"policy_dropped":{"total":5,"not_carried":1,"flow":4}}"#
        );
    }
}

#[cfg(test)]
mod service_unit_tests {
    use super::{LAUNCHD_PLIST, SYSTEMD_UNIT};

    const HOSTS_PATH: &str = include_str!("units/k5net-hosts.path");
    const HOSTS_SERVICE: &str = include_str!("units/k5net-hosts.service");

    /// The names' split on Linux (the release review's condition): the daemon's own unit
    /// can't write /etc (`ProtectSystem=strict`, no `ReadWritePaths` naming /etc or a
    /// file in it); the root oneshot started when the daemon's block file changes can
    /// write /etc and nothing else, with no new privileges, no network and no capability.
    #[test]
    fn only_the_hosts_oneshot_can_write_etc_and_it_has_nothing_else() {
        let daemon = section(SYSTEMD_UNIT, "Service");
        assert!(daemon.contains(&"ProtectSystem=strict"), "{daemon:?}");
        assert!(
            daemon
                .iter()
                .filter(|l| l.starts_with("ReadWritePaths="))
                .all(|l| !l.contains("/etc")),
            "the daemon's unit can write /etc: {daemon:?}"
        );
        let path = section(HOSTS_PATH, "Path");
        assert_eq!(
            path,
            [
                "PathChanged=/run/k5net/hosts.block",
                "Unit=k5net-hosts.service"
            ]
        );
        assert_eq!(
            section(HOSTS_PATH, "Install"),
            ["WantedBy=multi-user.target"]
        );
        let one = section(HOSTS_SERVICE, "Service");
        for want in [
            "Type=oneshot",
            "ExecStart=/usr/local/lib/k5net/current/k5net hosts-apply --config /etc/k5net/k5net.conf",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "PrivateNetwork=yes",
            "ProtectSystem=strict",
            "ReadWritePaths=/etc",
        ] {
            assert!(one.contains(&want), "{want}: {one:?}");
        }
        let writable: Vec<&&str> = one
            .iter()
            .filter(|l| l.starts_with("ReadWritePaths=") || l.starts_with("ReadWriteDirectories="))
            .collect();
        assert_eq!(writable, [&"ReadWritePaths=/etc"], "only /etc is writable");
        assert!(
            !one.iter().any(|l| l.starts_with("User=")),
            "root: /etc/hosts is root's"
        );
        assert!(
            section(HOSTS_SERVICE, "Install").is_empty(),
            "started by its path unit alone"
        );
    }

    const INSTALL: &str = include_str!("../INSTALL.md");

    /// The lines of a systemd unit's section, without comments.
    fn section<'a>(unit: &'a str, name: &str) -> Vec<&'a str> {
        let head = format!("[{name}]");
        unit.lines()
            .map(str::trim)
            .skip_while(|l| *l != head)
            .skip(1)
            .take_while(|l| !l.starts_with('['))
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    }

    /// the systemd unit is a system service that starts
    /// at boot before any login, is restarted after every failure with no start limit,
    /// runs as root, and reads nothing of a user's: no home, no user unit, no keyring.
    #[test]
    fn the_systemd_unit_starts_at_boot_and_needs_nobody() {
        let unit = section(SYSTEMD_UNIT, "Unit");
        let service = section(SYSTEMD_UNIT, "Service");
        let install = section(SYSTEMD_UNIT, "Install");
        assert_eq!(
            install,
            vec!["WantedBy=multi-user.target"],
            "enabled into the boot target, not a user's default.target"
        );
        assert!(unit.contains(&"StartLimitIntervalSec=0"), "{unit:?}");
        assert!(
            service.contains(&"Restart=on-failure") || service.contains(&"Restart=always"),
            "{service:?}"
        );
        // The restart after a device-key replacement (control §3.4): a clean exit with
        // its own status, restarted.
        for unit in [SYSTEMD_UNIT, include_str!("units/k5net-signer.service")] {
            let service = section(unit, "Service");
            let status = format!("{}", crate::run::RESTART_STATUS);
            for key in ["RestartForceExitStatus=", "SuccessExitStatus="] {
                assert!(
                    service.contains(&format!("{key}{status}").as_str()),
                    "{key}{status}: {service:?}"
                );
            }
        }
        for l in &service {
            assert!(
                !l.starts_with("User=")
                    && !l.starts_with("Group=")
                    && !l.starts_with("DynamicUser="),
                "runs as root: {l}"
            );
            assert!(
                !l.starts_with("PAMName=") && !l.starts_with("KeyringMode=shared"),
                "no user session or shared keyring: {l}"
            );
        }
        assert!(service.contains(&"ProtectHome=yes"), "no home directory");
        assert!(
            service.contains(&"StateDirectory=k5net"),
            "keys in /var/lib/k5net"
        );
        assert!(service.contains(
            &"ExecStart=/usr/local/lib/k5net/current/k5net run --config /etc/k5net/k5net.conf"
        ));
        assert!(!SYSTEMD_UNIT.contains("%h") && !SYSTEMD_UNIT.contains("default.target"));
        assert!(
            INSTALL.contains("install -m 0644 k5net.service /etc/systemd/system/k5net.service")
        );
        assert!(INSTALL.contains("systemctl enable --now k5net.service"));
        assert!(
            INSTALL.contains("before\nanyone logs in") || INSTALL.contains("before anyone logs in")
        );
    }

    /// the macOS property list is a LaunchDaemon (root, the system domain,
    /// loaded at boot before any login, kept alive), never a LaunchAgent of a user's
    /// session, and its keys are not in a user's keychain or home.
    #[test]
    fn the_launchd_plist_is_a_boot_time_launch_daemon() {
        let p = LAUNCHD_PLIST;
        let after = |key: &str| {
            let k = format!("<key>{key}</key>");
            let i = p.find(&k).unwrap_or_else(|| panic!("no {key}")) + k.len();
            p[i..]
                .trim_start()
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        };
        assert_eq!(after("Label"), "<string>dev.k5net.daemon</string>");
        assert_eq!(after("RunAtLoad"), "<true/>");
        assert!(p.contains("<key>KeepAlive</key>"));
        for user_only in [
            "<key>UserName</key>",
            "<key>GroupName</key>",
            "<key>LimitLoadToSessionType</key>",
            "<key>SessionCreate</key>",
            "Aqua",
            "LoginWindow",
            "/Users/",
            "~/",
        ] {
            assert!(
                !p.contains(user_only),
                "a user's session or home: {user_only}"
            );
        }
        assert!(INSTALL.contains("/Library/LaunchDaemons/"));
        assert!(
            INSTALL.contains(
                "launchctl bootstrap system /Library/LaunchDaemons/dev.k5net.daemon.plist"
            )
        );
        // Staged beside the program at install, put where launchd looks only at the start:
        // a reboot before the machine has its network starts nothing.
        assert!(INSTALL.contains(
            "install -m 0644 -o root -g wheel dev.k5net.daemon.plist /usr/local/lib/k5net/$v/\n"
        ));
        assert!(INSTALL.contains(
            "install -m 0644 -o root -g wheel /usr/local/lib/k5net/current/dev.k5net.daemon.plist /Library/LaunchDaemons/\nlaunchctl bootstrap system /Library/LaunchDaemons/dev.k5net.daemon.plist\n"
        ));
        // Never the package's copy straight into /Library/LaunchDaemons at install.
        assert!(!INSTALL.contains(" dev.k5net.daemon.plist /Library/LaunchDaemons/"));
        assert!(
            !INSTALL.contains("LaunchAgents/") && !INSTALL.contains("launchctl bootstrap gui/")
        );
        assert!(INSTALL.contains("keychain"));
    }

    /// The key's directory is the system's, on both platforms: never under a home.
    #[test]
    fn the_state_directory_is_the_systems() {
        let d = crate::config::default_state_dir();
        let s = d.to_str().unwrap();
        assert!(s == "/var/lib/k5net" || s == "/var/db/k5net", "{s}");
    }
}

#[cfg(test)]
mod pacing_setting_tests {
    use super::pacing_setting;

    /// `dev-pacing`'s argument: `off`, `on`, `on:1` to `on:50`; anything else (the fuzz
    /// target's `abcd` among them) is refused with what to write.
    #[test]
    fn settings_parse_and_the_rest_is_refused() {
        assert!(!pacing_setting("off").unwrap().enabled);
        let on = pacing_setting("on").unwrap();
        assert_eq!(on, k5net_traffic::PacerConfig::ON);
        assert_eq!(
            pacing_setting("on").unwrap(),
            k5net_traffic::PacerConfig::default(),
            "on is the default: pacing on the evidence by counter"
        );
        assert_eq!(
            pacing_setting("off").unwrap(),
            k5net_traffic::PacerConfig::LOGGED
        );
        let four = pacing_setting("on:4").unwrap();
        assert!(four.enabled && four.bucket_ns == 4_000_000);
        assert_eq!(pacing_setting("on:50").unwrap().bucket_ns, 50_000_000);
        for bad in [
            "abcd", "", "on:0", "on:51", "on:", "off:4", "on:x", "ON", "on:4:5",
        ] {
            let e = pacing_setting(bad).unwrap_err();
            assert!(
                e.contains("off, on") || e.contains("1 to 50 ms"),
                "{bad}: {e}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The signer's "not caught up" (`SUBMIT_RESULT` 8) is said in `node-status` as what
    /// to do: publish again in a few seconds. Another code is left as it is.
    #[test]
    fn node_status_says_what_to_do_on_a_not_caught_up() {
        let status = r#"Member: Running; results of its own requests: ["SUBMIT_RESULT code 0", "SUBMIT_RESULT code 8"]; Counts { }"#;
        let said = explain_results(status);
        assert!(
            said.contains(&format!("\"SUBMIT_RESULT code 8: {NOT_CAUGHT_UP}\"")),
            "{said}"
        );
        assert!(said.contains("\"SUBMIT_RESULT code 0\""), "{said}");
        assert!(NOT_CAUGHT_UP.contains("again in a few seconds"));
        assert_eq!(explain_results("no result"), "no result");
    }

    /// K5P draft 66 (job 72, item 11): k5-p's count of index draws that found every index
    /// in use is an alarm in plain words as soon as it is above zero, in status and in
    /// doctor (a failed check); at zero there is none, and doctor says so.
    #[test]
    fn a_broken_source_of_randomness_is_an_alarm() {
        assert_eq!(randomness_alarm(0), None);
        let a = randomness_alarm(2).expect("an alarm");
        assert!(
            a.starts_with("this machine's source of randomness looks broken"),
            "{a}"
        );
        assert!(a.contains("2 time(s)"), "{a}");
        let c = randomness_check(1);
        assert_eq!((c.name, c.state), ("randomness", "fail"));
        assert!(c.detail.contains("source of randomness looks broken"));
        let c = randomness_check(0);
        assert_eq!((c.name, c.state), ("randomness", "ok"));
    }

    /// A Mac whose property list is where launchd starts it at boot, with no roster yet
    /// (a reboot between the run sheet's B and D): doctor warns, naming the cause and the
    /// way out; with a roster, or with the property list only staged, nothing.
    #[test]
    fn doctor_warns_of_a_boot_start_before_the_network() {
        let c = boot_hold_check(true, false).expect("a warning");
        assert_eq!((c.name, c.state), ("boot", "warn"));
        assert!(
            c.detail
                .starts_with(&format!("{LAUNCHD_PLIST_PATH} is installed")),
            "{}",
            c.detail
        );
        assert!(
            c.detail.contains("before the network exists"),
            "{}",
            c.detail
        );
        assert!(
            c.detail
                .contains("launchctl bootout system/dev.k5net.daemon"),
            "{}",
            c.detail
        );
        assert!(boot_hold_check(true, true).is_none());
        assert!(boot_hold_check(false, false).is_none());
        assert!(boot_hold_check(false, true).is_none());
    }

    /// doctor's `tunnel` line warns while reads of the tunnel's device are failing (this
    /// machine's packets are not sent meanwhile; a macOS 26 utun read nothing), and says
    /// the failed reads and reopens since the start once they read again.
    #[test]
    fn a_tunnel_whose_device_fails_to_read_fails_doctor() {
        let reads = |failing, failed, reopens| TunReads {
            failing,
            failed,
            reopens,
        };
        let c = tunnel_check(30, 1, reads(0, 0, 0));
        assert_eq!((c.name, c.state), ("tunnel", "ok"));
        assert_eq!(c.detail, "up 30s, 1 lane(s)");
        let c = tunnel_check(30, 1, reads(2, 2, 0));
        assert_eq!((c.name, c.state), ("tunnel", "warn"));
        assert!(
            c.detail.contains("failing (2 in a row)") && c.detail.contains("tun-reopened"),
            "{}",
            c.detail
        );
        let c = tunnel_check(30, 1, reads(0, 3, 1));
        assert_eq!((c.name, c.state), ("tunnel", "ok"));
        assert!(
            c.detail.contains("failed 3 time(s)") && c.detail.contains("reopened 1 time(s)"),
            "{}",
            c.detail
        );
    }
}
