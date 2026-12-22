//! The app's socket: a second, narrow control socket for the person at this machine's
//! console, so that the k5net app reads the daemon's state, and switches this machine's
//! tunnel off and on, without a privileged helper or a password. Its JSON is a contract
//! the app depends on: `crates/k5-net-ctl/STATUS-JSON.md`.
//!
//! - **Who.** The socket is mode 0666, owned by root; its directory is root's and mode
//!   0755. Anyone on the machine may connect; at each connection the daemon reads the
//!   connecting process's user id from the kernel (`SO_PEERCRED`, `getpeereid`) and
//!   admits it only if it is the console user's **at that moment**, and answers anyone
//!   else "refused". The check is the gate: no group or file mode stands in for it, so the
//!   daemon holds no capability to change a file's group.
//! - **The console user.** Linux: the active session's user of seat0, as systemd-logind
//!   records it (`ACTIVE_UID=` in `/run/systemd/seats/seat0`, the file
//!   `sd_seat_get_active` reads). A machine with no seat0 (a server with nobody at it, a
//!   remote login) has no console user, and the socket admits nobody. macOS: the owner of
//!   `/dev/console`, which the login window gives to the user logged in at the screen
//!   (and back to root when nobody is); root is never a console user here. Fast user
//!   switching changes it, and the next connection is judged by the new one.
//! - **What it answers** (`k5net_ctl::local` frames, version 1 requests only): `status`
//!   and `doctor`, always as JSON, and `watch`, a stream of status documents (a line each
//!   time the state changes, and at least every [`WATCH_REFRESH`]); and `up` and `down`,
//!   exactly what the root socket's do. Nothing else: `connect`, `ping`, `trace`, every
//!   version 2 command (the control plane's) are refused, and so is `--all`.
//! - **The switch** (`up`, `down`). The console user's check is made again right before
//!   acting, with the daemon's lock held: whoever left the console while the request was
//!   being sent, or was waiting, is refused. `app-switch no` in the configuration refuses
//!   both (the status document's `can_switch` says which it is); at most one is acted on
//!   every [`SWITCH_EVERY`], more are refused "busy", so a stuck app can't flap the
//!   tunnel. "Off" is kept nowhere: a restart of the daemon or a reboot brings the tunnel
//!   up as ever. Each use is an `app-switch` line in the log.
//! - **What the switch gives away.** A process running as the console user can switch the
//!   tunnel off. It could already stop that user's work in other ways; it still reads no
//!   key and changes nothing of the network. Turning the tunnel off cuts everyone
//!   connected to this machine over k5net, so the app asks first.
//! - **At most [`MAX_APP_CONNECTIONS`]** at once, each on a thread of its own.
//!
//! The daemon serves it on a thread of its own ([`serve_user`]); if it can't be made, the
//! daemon logs why and runs without it. The network never depends on the app.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use k5net_ctl::json::Json;
use k5net_ctl::local::{self, Command, Kind, MAX_REQUEST_V2, Request, Response, VERSION2};
#[cfg(target_os = "linux")]
use k5net_io::linux::wait_readable;
#[cfg(target_os = "macos")]
use k5net_io::macos::wait_readable;
use k5net_path::{State, Via};

use crate::daemon::{Daemon, Device};
use crate::hex;
use crate::log;
use crate::node::run::NodeView;
use crate::node::suspensions::{Suspension, unix_now};
use crate::paths::socket_of;

/// The status document's contract name.
pub const CONTRACT_STATUS: &str = "k5net.app.status";
/// The doctor document's contract name.
pub const CONTRACT_DOCTOR: &str = "k5net.app.doctor";
/// The contract's version (`STATUS-JSON.md`). A field is never removed or retyped within
/// a version; a new one may be added, and the app ignores what it doesn't know.
pub const CONTRACT_VERSION: u64 = 1;
/// The most connections handled at once.
pub const MAX_APP_CONNECTIONS: usize = 4;
/// How often what each peer was last seen at is read.
pub const TICK: Duration = Duration::from_secs(1);
/// A `watch` sends a status document at least this often, changed or not.
pub const WATCH_REFRESH: Duration = Duration::from_secs(10);
/// How long a connection may take to send its request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// A peer the data loop hasn't heard from for this long is no longer "connected" even
/// with its session kept (paths draft: a path is checked within this).
pub const SILENT_MS: u64 = 120_000;
/// How long a standing want (K5P §9.1: something to send, no session) may go on before
/// the peer reads `cant_reach`: three attempts given up (`GIVE_UP_MS`, 5 s each, with the
/// back-off's 1 s and 2 s between them: 18 s), and a tick's slack. Before it the peer is
/// `connecting`; with no want it is `idle` (nothing has needed it).
pub const CANT_REACH_AFTER_MS: u64 = 20_000;

/// At most one `up` or `down` is acted on in this time, counted from the end of the last.
pub const SWITCH_EVERY: Duration = Duration::from_secs(2);

/// The text a request for a command this socket doesn't have gets.
pub const NOT_HERE: &str = "refused: the app's socket answers status, doctor, watch, up and down \
                            only; everything else is root's (sudo k5net ...)";
/// The text `up` and `down` get with `app-switch no`.
pub const SWITCH_OFF: &str = "refused: this machine's owner has turned the app's switch off \
                              (`app-switch no` in k5net.conf): only root switches the tunnel \
                              (sudo k5net up, sudo k5net down)";
/// The text `up` and `down` get within [`SWITCH_EVERY`] of the last one.
pub const SWITCH_BUSY: &str = "busy: the tunnel was switched a moment ago: try again in 2 seconds";

/// Who may use the socket, and how the console user is read. The seam for tests: the
/// real ones are [`UserAccess::system`].
#[derive(Clone, Copy)]
pub struct UserAccess {
    /// The user at the console now, if any.
    pub console_uid: fn() -> Option<u32>,
    /// The user id of a connection's peer, from the kernel.
    pub peer_uid: fn(&UnixStream) -> io::Result<u32>,
}

impl UserAccess {
    /// The system's: [`console_uid`], and the kernel's record of the peer.
    pub fn system() -> UserAccess {
        UserAccess {
            console_uid,
            peer_uid: |s| k5net_io::process::peer_uid(s),
        }
    }
}

/// The active user of seat0 in systemd-logind's record of the seat (`ACTIVE_UID=`).
/// `None` without the line, or for root.
pub fn seat_active_uid(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|l| l.strip_prefix("ACTIVE_UID="))
        .and_then(|v| v.trim().parse().ok())
        .filter(|u| *u != 0)
}

/// The console user, from the owner of `/dev/console` (macOS): root (the login window,
/// nobody logged in) is none.
pub fn console_owner(uid: u32) -> Option<u32> {
    (uid != 0).then_some(uid)
}

/// The user at the console now (module documentation).
#[cfg(target_os = "linux")]
pub fn console_uid() -> Option<u32> {
    std::fs::read_to_string("/run/systemd/seats/seat0")
        .ok()
        .and_then(|t| seat_active_uid(&t))
}

/// The user at the console now (module documentation).
#[cfg(target_os = "macos")]
pub fn console_uid() -> Option<u32> {
    std::fs::metadata("/dev/console")
        .ok()
        .and_then(|m| console_owner(m.uid()))
}

/// Makes the app's socket at `path`: its directory made if missing, refused if another
/// user owns it, and set to 0755; a stale socket of a daemon that is gone removed (a live
/// one refuses); the socket made 0666 (the console user's check is the gate).
pub fn bind_user_socket(path: &Path) -> io::Result<UnixListener> {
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
                "{} is owned by user {}, not by this process's user {me}: the app socket's \
                 directory must be the daemon's own",
                dir.display(),
                meta.uid()
            ),
        ));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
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
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    l.set_nonblocking(true)?;
    Ok(l)
}

/// What each peer was last seen at, and since when a want with no session has stood for
/// it, kept by the serving loop at every [`TICK`] so that "last seen" outlives a session
/// and both are known while nobody asks; and when the app last switched the tunnel.
#[derive(Default)]
struct Memory {
    /// Peer → the daemon's clock (ms) when a packet from it last authenticated, or its
    /// last handshake, whichever is later.
    seen: BTreeMap<[u8; 16], u64>,
    /// Peer → the data loop's clock (ms) when its standing want (K5P §9.1) was first seen
    /// with no session; gone when either ends ([`note_want`]).
    wanting: BTreeMap<[u8; 16], u64>,
    /// When the last `up` or `down` from this socket ended ([`SWITCH_EVERY`]).
    switched: Option<Instant>,
}

/// One tick's look at a peer's want: `wanting` (want and no session) starts the clock if
/// it isn't running, anything else stops it.
fn note_want(memory: &mut BTreeMap<[u8; 16], u64>, peer: [u8; 16], wanting: bool, now_ms: u64) {
    if wanting {
        memory.entry(peer).or_insert(now_ms);
    } else {
        memory.remove(&peer);
    }
}

/// Serves the app's socket until `stop` is set, then removes it and waits (at most 3 s)
/// for the connections being handled.
pub fn serve_user<D: Device>(
    daemon: Arc<Mutex<Daemon<D>>>,
    listener: UnixListener,
    socket: &Path,
    access: UserAccess,
    stop: &Arc<AtomicBool>,
) -> io::Result<()> {
    let memory = Arc::new(Mutex::new(Memory::default()));
    let active = Arc::new(AtomicUsize::new(0));
    let mut last_tick: Option<Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        if last_tick.is_none_or(|t| t.elapsed() >= TICK) {
            last_tick = Some(Instant::now());
            remember(&daemon, &memory);
        }
        if !wait_readable(&[listener.as_fd()], 100)? {
            continue;
        }
        let Ok((stream, _)) = listener.accept() else {
            continue;
        };
        if active.fetch_add(1, Ordering::AcqRel) >= MAX_APP_CONNECTIONS {
            active.fetch_sub(1, Ordering::AcqRel);
            let mut s = stream;
            let _ = s.set_nonblocking(false);
            let _ = local::write_frame(
                &mut s,
                &Response::new(Kind::Failed, "the daemon is busy: try again in a moment").encode(),
            );
            continue;
        }
        let (d, a, m, st) = (
            Arc::clone(&daemon),
            Arc::clone(&active),
            Arc::clone(&memory),
            Arc::clone(stop),
        );
        let spawned = std::thread::Builder::new()
            .name("k5net-app".into())
            .spawn(move || {
                handle_user(&d, stream, access, &m, &st);
                a.fetch_sub(1, Ordering::AcqRel);
            });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let t0 = Instant::now();
    while active.load(Ordering::Acquire) > 0 && t0.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(listener);
    let _ = std::fs::remove_file(socket);
    Ok(())
}

/// Notes, for every peer of the running data loop, the latest moment it was heard.
fn remember<D: Device>(daemon: &Mutex<Daemon<D>>, memory: &Mutex<Memory>) {
    let Some(live) = daemon.lock().unwrap_or_else(PoisonError::into_inner).live() else {
        return;
    };
    let now = live.now_ms();
    let o = &live.observer;
    let mut m = memory.lock().unwrap_or_else(PoisonError::into_inner);
    let peers = o.peers();
    m.wanting.retain(|id, _| peers.iter().any(|p| p.id == *id));
    for p in peers {
        note_want(&mut m.wanting, p.id, p.wants && p.session.is_none(), now);
        let alive = o
            .paths_of(&p.id, now)
            .iter()
            .filter_map(|v| v.alive_at)
            .max();
        if let Some(t) = alive.max(p.counts.last_handshake_ms) {
            let e = m.seen.entry(p.id).or_insert(t);
            *e = (*e).max(t);
        }
    }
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

/// Sends `text` as a response of `kind`, or a failure if it is longer than one response
/// may be (never cut: a cut document would not parse).
fn send_whole(s: &mut UnixStream, kind: Kind, text: String) -> io::Result<()> {
    if text.len() > local::MAX_RESPONSE - 2 {
        return send(
            s,
            Kind::Failed,
            format!(
                "the document is {} bytes, more than one answer carries ({}): too many peers \
                 for this version of the app's socket",
                text.len(),
                local::MAX_RESPONSE - 2
            ),
        );
    }
    send(s, kind, text)
}

/// The connection's user, if it is the console user's **now**; else the refusal's text.
/// It writes nothing to the caller, so it may be asked with the daemon's lock held.
fn admit(s: &UnixStream, access: UserAccess) -> Result<u32, String> {
    let console = (access.console_uid)();
    match (access.peer_uid)(s) {
        Ok(uid) if Some(uid) == console => Ok(uid),
        Ok(uid) => {
            log::warn(
                "app-socket-refused",
                &[
                    ("uid", &uid),
                    (
                        "console_uid",
                        &console.map_or("none".into(), |u| u.to_string()),
                    ),
                ],
            );
            Err("refused: the app's socket is for the user at this machine's console".into())
        }
        Err(e) => Err(format!("refused: the caller's user could not be read: {e}")),
    }
}

/// `up` or `down`, as the root socket does it, for the console user (module
/// documentation, "The switch").
fn switch<D: Device>(
    daemon: &Mutex<Daemon<D>>,
    s: &UnixStream,
    access: UserAccess,
    memory: &Mutex<Memory>,
    req: &Request,
) -> (Kind, String) {
    let to = req.command.name();
    let mut d = daemon.lock().unwrap_or_else(PoisonError::into_inner);
    // Again, and only now that nothing is left to wait for: the console may have changed
    // hands since the connection was admitted.
    let uid = match admit(s, access) {
        Ok(uid) => uid,
        Err(why) => return (Kind::Refused, why),
    };
    if !d.config().app_switch {
        log::debug("app-socket-refused", &[("command", &to)]);
        return (Kind::Refused, SWITCH_OFF.into());
    }
    let last = memory
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .switched;
    if last.is_some_and(|t| t.elapsed() < SWITCH_EVERY) {
        log::debug("app-socket-refused", &[("command", &to)]);
        return (Kind::Refused, SWITCH_BUSY.into());
    }
    let was_on = d.live().is_some();
    let on = req.command == Command::Up;
    let (kind, text) = if on {
        crate::control::up(&mut d, req)
    } else {
        crate::control::down(&mut d, req)
    };
    memory
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .switched = Some(Instant::now());
    let result = match kind {
        Kind::Done if was_on == on => "already",
        Kind::Done => "done",
        _ => "failed",
    };
    log::info(
        "app-switch",
        &[("to", &to), ("uid", &uid), ("result", &result)],
    );
    (kind, text)
}

/// One connection: the console user's check, one request, its answer (or a stream).
fn handle_user<D: Device>(
    daemon: &Mutex<Daemon<D>>,
    mut s: UnixStream,
    access: UserAccess,
    memory: &Mutex<Memory>,
    stop: &AtomicBool,
) {
    let _ = s.set_nonblocking(false);
    let _ = s.set_read_timeout(Some(REQUEST_TIMEOUT));
    let _ = s.set_write_timeout(Some(REQUEST_TIMEOUT));
    if let Err(why) = admit(&s, access) {
        let _ = refuse(&mut s, why);
        return;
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
    if body.first() == Some(&VERSION2) {
        let _ = send(&mut s, Kind::Refused, NOT_HERE);
        return;
    }
    let req = match Request::decode(&body) {
        Ok(r) => r,
        Err(e) => {
            let _ = send(&mut s, Kind::BadRequest, e.to_string());
            return;
        }
    };
    if req.all
        || !matches!(
            req.command,
            Command::Status | Command::Doctor | Command::Watch | Command::Up | Command::Down
        )
    {
        log::debug("app-socket-refused", &[("command", &req.command.name())]);
        let _ = send(&mut s, Kind::Refused, NOT_HERE);
        return;
    }
    log::debug("app-socket", &[("command", &req.command.name())]);
    match req.command {
        Command::Status => {
            let text = render_status(&gather(daemon, memory));
            let _ = send_whole(&mut s, Kind::Done, text);
        }
        Command::Doctor => {
            let (kind, text) = app_doctor(daemon);
            let _ = send_whole(&mut s, kind, text);
        }
        Command::Up | Command::Down => {
            let (kind, text) = switch(daemon, &s, access, memory, &req);
            let _ = send_whole(&mut s, kind, text);
        }
        _ => watch(daemon, &mut s, memory, stop),
    }
}

/// The doctor document: `doctor --json` and the node's view, as the root socket gives
/// them, under the contract's name and version.
fn app_doctor<D: Device>(daemon: &Mutex<Daemon<D>>) -> (Kind, String) {
    let req = Request {
        command: Command::Doctor,
        json: true,
        all: false,
        param: 0,
        arg: String::new(),
    };
    let (kind, text) = crate::control::doctor(daemon, &req);
    let text = crate::control::with_node(daemon, text, true);
    let body = text.strip_prefix('{').unwrap_or(&text);
    let sep = if body.starts_with('}') { "" } else { "," };
    (
        kind,
        format!(
            "{{\"contract\":{},\"version\":{CONTRACT_VERSION}{sep}{body}",
            k5net_ctl::json::string(CONTRACT_DOCTOR)
        ),
    )
}

/// `watch`: a status document now, then one each time [`fingerprint`] changes and at
/// least every [`WATCH_REFRESH`], as lines (kind 4), until the app closes the connection
/// or the daemon stops (then a final "done").
fn watch<D: Device>(
    daemon: &Mutex<Daemon<D>>,
    s: &mut UnixStream,
    memory: &Mutex<Memory>,
    stop: &AtomicBool,
) {
    let _ = s.set_read_timeout(None);
    let mut last: Option<(String, Instant)> = None;
    loop {
        if stop.load(Ordering::Relaxed) {
            let _ = send(s, Kind::Done, "the daemon is stopping");
            return;
        }
        let st = gather(daemon, memory);
        let f = fingerprint(&st);
        let due = match &last {
            None => true,
            Some((prev, at)) => *prev != f || at.elapsed() >= WATCH_REFRESH,
        };
        if due {
            if send_whole(s, Kind::Line, render_status(&st)).is_err() {
                return;
            }
            last = Some((f, Instant::now()));
        }
        // The app closing its end ends the stream: a read sees the end at once.
        let _ = s.set_nonblocking(true);
        let mut b = [0u8; 1];
        let closed = matches!(io::Read::read(s, &mut b), Ok(0));
        let _ = s.set_nonblocking(false);
        if closed {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

// ---------------------------------------------------------------------------------------
// The status document.

/// A value the daemon knows, or "unknown" (the contract's rule: never a made-up value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Known<T> {
    /// Known.
    Is(T),
    /// Not known to this daemon (yet).
    Unknown,
}

impl<T> From<Option<T>> for Known<T> {
    fn from(o: Option<T>) -> Known<T> {
        o.map_or(Known::Unknown, Known::Is)
    }
}

/// How the control plane stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlPlane {
    /// No control plane: a development build's static peers.
    None,
    /// Running, its saved state not restored yet (`Ready` has not come).
    Starting,
    /// Running.
    Running,
    /// Stopped by an alarm (A10): the tunnel is kept down.
    Stopped(String),
}

/// What the status document says of one machine of the network (a peer or a hub).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Machine {
    /// Its `peer_id`.
    pub peer_id: [u8; 16],
    /// Its name in the roster (control §3.3), from the policy's members; a hub has none
    /// (control §3.4).
    pub name: Known<String>,
    /// Its inner IPv4 address.
    pub address: Known<IpAddr>,
    /// Its role (control §3.3), or `None` for a hub.
    pub role: Known<u8>,
    /// Its state (`STATUS-JSON.md`).
    pub state: &'static str,
    /// Its current session's kind.
    pub session: &'static str,
    /// The kind of the path data to it last went on.
    pub path: &'static str,
    /// The hub a relayed path goes through: `Is(None)` when the path is not relayed.
    pub via_hub: Known<Option<[u8; 16]>>,
    /// The smoothed round trip of that path, ms.
    pub rtt_ms: Known<u64>,
    /// Seconds since a packet from it last authenticated (or its last handshake).
    pub last_seen_s: Known<u64>,
    /// Seconds since its last handshake.
    pub last_handshake_s: Known<u64>,
    /// K5P bytes sent to it and received from it since the tunnel came up.
    pub bytes: Known<(u64, u64)>,
    /// Its lease: data on direct paths, on relayed paths.
    pub lease: Known<(bool, bool)>,
}

/// Everything the status document says, gathered from the daemon (`gather`) and
/// written by [`render_status`]: the seam the contract's test pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppStatus {
    /// The daemon's version.
    pub daemon_version: &'static str,
    /// The control plane.
    pub control_plane: ControlPlane,
    /// This machine's `peer_id`.
    pub me: [u8; 16],
    /// Its name in the roster.
    pub name: Known<String>,
    /// Its inner IPv4 and IPv6 addresses (the configuration's).
    pub address: Known<IpAddr>,
    /// See `address`.
    pub address6: Known<IpAddr>,
    /// The tunnel is up.
    pub on: bool,
    /// Seconds since it came up.
    pub up_seconds: Known<u64>,
    /// This machine is suspended somewhere (cut off).
    pub cut_off: Known<bool>,
    /// The app may switch the tunnel here (`app-switch`).
    pub can_switch: bool,
    /// The roster epoch this machine holds.
    pub roster_epoch: Known<u64>,
    /// The alarms shown: the node's kept (the last ones) and the wrong pair-key tags'
    /// (K5P §8.6, one for each peer).
    pub alarms: Known<u64>,
    /// Every suspension in force at this machine, and this machine's wall clock (seconds
    /// since 1970) to say each one's age by.
    pub suspensions: Known<(Vec<Suspension>, u64)>,
    /// The hubs (`Unknown` without a control plane).
    pub hubs: Known<Vec<Machine>>,
    /// The other members.
    pub peers: Vec<Machine>,
}

fn role_name(r: u8) -> &'static str {
    match r {
        1 => "admin",
        2 => "server",
        3 => "mini",
        4 => "laptop",
        5 => "signer",
        _ => "unknown",
    }
}

/// A role whose machines come and go (design.md §0.2): silence reads "last seen".
fn roaming(role: u8) -> bool {
    matches!(role, 1 | 4)
}

/// What a peer's state is decided from (`STATUS-JSON.md`, "A peer's state").
#[derive(Clone, Copy, Debug, Default)]
pub struct PeerFacts {
    /// A suspension notice against it is in force.
    pub suspended: bool,
    /// It has a session.
    pub session: bool,
    /// A validated path is in use (or would be).
    pub path: bool,
    /// Heard from within [`SILENT_MS`].
    pub heard_lately: bool,
    /// A standing want stands for it (K5P §9.1).
    pub wants: bool,
    /// How long the want has stood with no session (ms), as the ticks saw it.
    pub wanting_ms: Option<u64>,
    /// Its roster role, if the control plane gave one.
    pub role: Option<u8>,
}

/// A peer's state, in the order `STATUS-JSON.md` decides it. `cant_reach` only for a
/// want that has stood with no session for [`CANT_REACH_AFTER_MS`]: attempts were made
/// and failed. A peer nothing needs (no session, no want) is `idle`, not unreachable.
pub fn peer_state(f: PeerFacts) -> &'static str {
    let quiet = |failing: bool| match f.role {
        Some(r) if roaming(r) => "last_seen",
        Some(_) if failing => "cant_reach",
        Some(_) => "idle",
        None => "not_connected",
    };
    if f.suspended {
        "suspended"
    } else if f.session && f.path && f.heard_lately {
        "connected"
    } else if f.session {
        "connecting"
    } else if f.wants {
        if f.wanting_ms.unwrap_or(0) >= CANT_REACH_AFTER_MS {
            quiet(true)
        } else {
            "connecting"
        }
    } else {
        quiet(false)
    }
}

/// True for an address on this machine's own network: private, link-local, loopback or
/// unique-local. A direct path to one is "same network".
pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_link_local() || a.is_loopback(),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_lan(IpAddr::V4(v4));
            }
            let s = a.segments()[0];
            a.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

/// Reads what the status document says from the daemon: its config, the node's view
/// and, while up, the data loop's.
fn gather<D: Device>(daemon: &Mutex<Daemon<D>>, memory: &Mutex<Memory>) -> AppStatus {
    let (me, cfg, live, view, now) = {
        let d = daemon.lock().unwrap_or_else(PoisonError::into_inner);
        (
            d.peer_id(),
            d.config().clone(),
            d.live(),
            d.node_view(),
            d.now_ms(),
        )
    };
    let (seen, wanting) = {
        let m = memory.lock().unwrap_or_else(PoisonError::into_inner);
        (m.seen.clone(), m.wanting.clone())
    };
    gather_from(me, &cfg, live.as_ref(), view.as_ref(), &seen, &wanting, now)
}

fn control_plane(view: Option<&NodeView>) -> ControlPlane {
    match view {
        None => ControlPlane::None,
        Some(v) => match &v.stopped {
            Some(a) => ControlPlane::Stopped(a.clone()),
            None if v.ready => ControlPlane::Running,
            None => ControlPlane::Starting,
        },
    }
}

fn gather_from(
    me: [u8; 16],
    cfg: &crate::config::Config,
    live: Option<&crate::daemon::Live>,
    view: Option<&NodeView>,
    seen: &BTreeMap<[u8; 16], u64>,
    wanting: &BTreeMap<[u8; 16], u64>,
    now_ms: u64,
) -> AppStatus {
    let secs = |at: u64| now_ms.saturating_sub(at) / 1000;
    let admitted = |id: &[u8; 16]| view.and_then(|v| v.admitted.get(id)).copied();
    let name_of = |id: &[u8; 16]| -> Known<String> {
        view.and_then(|v| v.member_names.get(id).cloned()).into()
    };
    let mut hubs = Vec::new();
    let mut peers = Vec::new();
    let mut listed: Vec<[u8; 16]> = Vec::new();
    if let Some(live) = live {
        let o = &live.observer;
        let lnow = live.now_ms();
        for p in o.peers() {
            listed.push(p.id);
            let a = admitted(&p.id);
            let paths = o.paths_of(&p.id, lnow);
            // The path data last went on; before any data, the best validated path
            // (the one it would take: the lowest rank, then the shortest round trip).
            let current = p
                .current
                .and_then(|c| {
                    paths
                        .iter()
                        .find(|v| v.id == c && v.state != State::Probing)
                })
                .or_else(|| {
                    paths
                        .iter()
                        .filter(|v| v.state == State::Validated)
                        .min_by_key(|v| (v.rank, v.srtt_ms.unwrap_or(u64::MAX)))
                });
            let (path, via_hub) = match current {
                None => ("none", Known::Is(None)),
                Some(v) => match v.via {
                    Via::Relayed(r) => ("relayed", o.relay_hub(r).map(Some).into()),
                    Via::Direct { remote, .. } => {
                        let real = o.real_addr(socket_of(remote));
                        let kind = if v.rank == 2 {
                            "direct_punched"
                        } else if is_lan(real.ip()) {
                            "direct_lan"
                        } else {
                            "direct_public"
                        };
                        (kind, Known::Is(None))
                    }
                },
            };
            let last_seen = seen
                .get(&p.id)
                .copied()
                .max(paths.iter().filter_map(|v| v.alive_at).max())
                .max(p.counts.last_handshake_ms);
            let heard_lately = last_seen.is_some_and(|t| lnow.saturating_sub(t) < SILENT_MS);
            let role = a.map(|a| a.role);
            let state = peer_state(PeerFacts {
                suspended: a.is_some_and(|a| a.suspended),
                session: p.session.is_some(),
                path: current.is_some(),
                heard_lately,
                wants: p.wants,
                wanting_ms: wanting.get(&p.id).map(|t| lnow.saturating_sub(*t)),
                role,
            });
            let address = p.inner.iter().find(|i| i.is_ipv4()).copied().or_else(|| {
                a.filter(|a| !a.hub && a.v4 != [0; 4])
                    .map(|a| IpAddr::from(a.v4))
            });
            let m = Machine {
                peer_id: p.id,
                name: name_of(&p.id),
                address: address.into(),
                role: role.into(),
                state,
                session: session_name(p.session),
                path,
                via_hub,
                rtt_ms: current.and_then(|v| v.srtt_ms).into(),
                last_seen_s: last_seen.map(|t| lnow.saturating_sub(t) / 1000).into(),
                last_handshake_s: p
                    .counts
                    .last_handshake_ms
                    .map(|t| lnow.saturating_sub(t) / 1000)
                    .into(),
                bytes: Known::Is((p.counts.tx_bytes, p.counts.rx_bytes)),
                lease: a.map(|a| (a.lease.direct, a.lease.relayed)).into(),
            };
            if a.is_some_and(|a| a.hub) {
                hubs.push(hub_machine(m, p.session.is_some(), p.wants));
            } else {
                peers.push(m);
            }
        }
    }
    // Admitted but not in the data loop (the tunnel is down): what the roster says, the
    // state unknown.
    if let Some(v) = view {
        for (id, a) in &v.admitted {
            if listed.contains(id) {
                continue;
            }
            let m = Machine {
                peer_id: *id,
                name: name_of(id),
                address: (!a.hub && a.v4 != [0; 4])
                    .then(|| IpAddr::from(a.v4))
                    .into(),
                role: Known::Is(a.role),
                state: if a.suspended { "suspended" } else { "unknown" },
                session: "none",
                path: "none",
                via_hub: Known::Is(None),
                rtt_ms: Known::Unknown,
                last_seen_s: seen.get(id).map(|t| secs(*t)).into(),
                last_handshake_s: Known::Unknown,
                bytes: Known::Unknown,
                lease: Known::Is((a.lease.direct, a.lease.relayed)),
            };
            if a.hub {
                hubs.push(Machine {
                    state: "unknown",
                    role: Known::Unknown,
                    ..m
                });
            } else {
                peers.push(m);
            }
        }
        // Suspended, and so forgotten by the data loop (a machine that is no hub admits a
        // suspended member no more): the roster lists it still.
        for s in &v.suspensions {
            if listed.contains(&s.peer) || v.admitted.contains_key(&s.peer) {
                continue;
            }
            let m = Machine {
                peer_id: s.peer,
                name: s.name.clone().into(),
                address: Known::Unknown,
                role: s.role.into(),
                state: if s.hub { "not_answering" } else { "suspended" },
                session: "none",
                path: "none",
                via_hub: Known::Is(None),
                rtt_ms: Known::Unknown,
                last_seen_s: seen.get(&s.peer).map(|t| secs(*t)).into(),
                last_handshake_s: Known::Unknown,
                bytes: Known::Unknown,
                lease: Known::Unknown,
            };
            if s.hub {
                hubs.push(m);
            } else {
                peers.push(m);
            }
        }
        // Forgotten since this start, and not admitted again.
        for id in &v.forgotten {
            if listed.contains(id)
                || v.admitted.contains_key(id)
                || v.suspensions.iter().any(|s| &s.peer == id)
            {
                continue;
            }
            peers.push(Machine {
                peer_id: *id,
                name: Known::Unknown,
                address: Known::Unknown,
                role: Known::Unknown,
                state: "removed",
                session: "none",
                path: "none",
                via_hub: Known::Is(None),
                rtt_ms: Known::Unknown,
                last_seen_s: seen.get(id).map(|t| secs(*t)).into(),
                last_handshake_s: Known::Unknown,
                bytes: Known::Unknown,
                lease: Known::Unknown,
            });
        }
    }
    peers.sort_by_key(|m| m.peer_id);
    hubs.sort_by_key(|m| m.peer_id);
    AppStatus {
        daemon_version: env!("CARGO_PKG_VERSION"),
        control_plane: control_plane(view),
        me,
        name: name_of(&me),
        address: cfg.ipv4().map(IpAddr::V4).into(),
        address6: cfg.ipv6().map(IpAddr::V6).into(),
        on: live.is_some(),
        up_seconds: live.map(|l| l.up_at.elapsed().as_secs()).into(),
        cut_off: view.map(|v| v.suspended).into(),
        can_switch: cfg.app_switch,
        roster_epoch: view.and_then(|v| v.roster_epoch).into(),
        // The control plane's alarms and K5P §8.6's (draft 104), the words of both being
        // the doctor document's `node.alarms`.
        alarms: view
            .map(|v| {
                v.alarms.len() as u64
                    + live.map_or(0, |l| l.observer.pair_key_alarms(l.now_ms()).len() as u64)
            })
            .into(),
        suspensions: view.map(|v| (v.suspensions.clone(), unix_now())).into(),
        hubs: if view.is_some() {
            Known::Is(hubs)
        } else {
            Known::Unknown
        },
        peers,
    }
}

/// A hub's entry: its state is whether it answers (a session), is being reached, or
/// not; it has no role, address or lease of its own in the document.
fn hub_machine(m: Machine, session: bool, wants: bool) -> Machine {
    Machine {
        state: if session {
            "answering"
        } else if wants {
            "connecting"
        } else {
            "not_answering"
        },
        role: Known::Unknown,
        address: Known::Unknown,
        lease: Known::Unknown,
        ..m
    }
}

fn session_name(k: Option<k5p::session::Kind>) -> &'static str {
    match k {
        Some(k5p::session::Kind::Normal) => "normal",
        Some(k5p::session::Kind::Restricted) => "restricted",
        Some(k5p::session::Kind::ControlOnly) => "control_only",
        Some(k5p::session::Kind::Join) => "join",
        None => "none",
    }
}

fn known_num(j: &mut Json, k: &Known<u64>) {
    match k {
        Known::Is(n) => j.num(*n),
        Known::Unknown => j.str("unknown"),
    };
}

fn known_bool(j: &mut Json, k: &Known<bool>) {
    match k {
        Known::Is(b) => j.bool(*b),
        Known::Unknown => j.str("unknown"),
    };
}

fn known_str(j: &mut Json, k: &Known<String>) {
    match k {
        Known::Is(s) => j.str(s),
        Known::Unknown => j.str("unknown"),
    };
}

fn known_ip(j: &mut Json, k: &Known<IpAddr>) {
    match k {
        Known::Is(a) => j.str(&a.to_string()),
        Known::Unknown => j.str("unknown"),
    };
}

fn unknown(j: &mut Json) {
    j.str("unknown");
}

fn machine(j: &mut Json, m: &Machine, hub: bool) {
    j.begin_object()
        .key("peer_id")
        .str(&hex::encode(&m.peer_id))
        .key("name");
    known_str(j, &m.name);
    if !hub {
        j.key("address");
        known_ip(j, &m.address);
        j.key("role").str(match m.role {
            Known::Is(r) => role_name(r),
            Known::Unknown => "unknown",
        });
    }
    j.key("state")
        .str(m.state)
        .key("session")
        .str(m.session)
        .key("path")
        .begin_object()
        .key("kind")
        .str(m.path)
        .key("via_hub");
    match m.via_hub {
        Known::Is(Some(h)) => j.str(&hex::encode(&h)),
        Known::Is(None) => j.null(),
        Known::Unknown => j.str("unknown"),
    };
    j.end_object().key("rtt_ms");
    known_num(j, &m.rtt_ms);
    j.key("last_seen_s");
    known_num(j, &m.last_seen_s);
    j.key("last_handshake_s");
    known_num(j, &m.last_handshake_s);
    j.key("tx_bytes");
    known_num(
        j,
        &match m.bytes {
            Known::Is((t, _)) => Known::Is(t),
            Known::Unknown => Known::Unknown,
        },
    );
    j.key("rx_bytes");
    known_num(
        j,
        &match m.bytes {
            Known::Is((_, r)) => Known::Is(r),
            Known::Unknown => Known::Unknown,
        },
    );
    if !hub {
        j.key("lease").begin_object().key("direct");
        known_bool(j, &m.lease.clone().map_first());
        j.key("relayed");
        known_bool(j, &m.lease.clone().map_second());
        j.key("ends_in_s");
        // The node doesn't say when a lease ends.
        unknown(j);
        j.end_object().key("version");
        // Peers' versions are not exchanged yet.
        unknown(j);
    }
    j.end_object();
}

impl Known<(bool, bool)> {
    fn map_first(self) -> Known<bool> {
        match self {
            Known::Is((a, _)) => Known::Is(a),
            Known::Unknown => Known::Unknown,
        }
    }

    fn map_second(self) -> Known<bool> {
        match self {
            Known::Is((_, b)) => Known::Is(b),
            Known::Unknown => Known::Unknown,
        }
    }
}

/// The status document (`STATUS-JSON.md`, version [`CONTRACT_VERSION`]).
pub fn render_status(s: &AppStatus) -> String {
    let mut j = Json::new();
    j.begin_object()
        .key("contract")
        .str(CONTRACT_STATUS)
        .key("version")
        .num(CONTRACT_VERSION)
        .key("daemon")
        .begin_object()
        .key("version")
        .str(s.daemon_version)
        .key("control_plane")
        .str(match &s.control_plane {
            ControlPlane::None => "none",
            ControlPlane::Starting => "starting",
            ControlPlane::Running => "running",
            ControlPlane::Stopped(_) => "stopped",
        })
        .key("stopped_alarm");
    match &s.control_plane {
        ControlPlane::Stopped(a) => j.str(a),
        _ => j.null(),
    };
    j.end_object()
        .key("this_machine")
        .begin_object()
        .key("peer_id")
        .str(&hex::encode(&s.me))
        .key("name");
    known_str(&mut j, &s.name);
    j.key("address");
    known_ip(&mut j, &s.address);
    j.key("address6");
    known_ip(&mut j, &s.address6);
    j.key("on").bool(s.on).key("up_seconds");
    known_num(&mut j, &s.up_seconds);
    j.key("cut_off");
    known_bool(&mut j, &s.cut_off);
    j.key("removed");
    unknown(&mut j);
    j.key("can_switch").bool(s.can_switch);
    j.end_object()
        .key("network")
        .begin_object()
        .key("roster_epoch");
    known_num(&mut j, &s.roster_epoch);
    for k in [
        "frozen",
        "reroot_conflict",
        "held_change_pending",
        "clock_suspect",
        "signer_heartbeat_age_s",
        "signer_on_hub",
    ] {
        j.key(k);
        unknown(&mut j);
    }
    j.key("alarms");
    known_num(&mut j, &s.alarms);
    j.key("suspensions");
    match &s.suspensions {
        Known::Is((list, now)) => {
            j.begin_array();
            for one in list {
                one.json(&mut j, *now);
            }
            j.end_array();
        }
        Known::Unknown => unknown(&mut j),
    }
    j.end_object().key("hubs");
    match &s.hubs {
        Known::Is(hubs) => {
            j.begin_array();
            for h in hubs {
                machine(&mut j, h, true);
            }
            j.end_array();
        }
        Known::Unknown => {
            unknown(&mut j);
        }
    }
    j.key("peers").begin_array();
    for p in &s.peers {
        machine(&mut j, p, false);
    }
    j.end_array().end_object();
    j.finish()
}

/// What a `watch` compares to decide that the state changed: every state, path kind,
/// hub and flag of the document, and none of its times, round trips or byte counts.
pub fn fingerprint(s: &AppStatus) -> String {
    use std::fmt::Write as _;
    let mut f = format!(
        "{:?}|{}|{:?}|{:?}|{:?}|",
        s.control_plane, s.on, s.cut_off, s.roster_epoch, s.name
    );
    if let Known::Is((list, _)) = &s.suspensions {
        for one in list {
            let _ = write!(f, "s{};", hex::encode(&one.notice));
        }
    }
    if let Known::Is(hubs) = &s.hubs {
        for h in hubs {
            let _ = write!(
                f,
                "h{}:{:?}:{}:{};",
                hex::encode(&h.peer_id),
                h.name,
                h.state,
                h.path
            );
        }
    }
    for p in &s.peers {
        let _ = write!(
            f,
            "p{}:{:?}:{}:{}:{:?}:{:?};",
            hex::encode(&p.peer_id),
            p.name,
            p.state,
            p.path,
            p.via_hub,
            p.lease
        );
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::suspensions::SignedBy;

    #[test]
    fn the_seat_s_active_user_is_read() {
        let t = "# This is private data. Do not parse.\nIS_SEAT0=1\nCAN_MULTI_SESSION=1\n\
                 ACTIVE=c2\nACTIVE_UID=1000\nSESSIONS=c2 c1\nUIDS=1000 120\n";
        assert_eq!(seat_active_uid(t), Some(1000));
        assert_eq!(seat_active_uid("IS_SEAT0=1\nSESSIONS=\n"), None);
        assert_eq!(
            seat_active_uid("ACTIVE_UID=0\n"),
            None,
            "root is no console user"
        );
        assert_eq!(seat_active_uid("ACTIVE_UID=x\n"), None);
        assert_eq!(console_owner(0), None);
        assert_eq!(console_owner(501), Some(501));
    }

    fn hub() -> Machine {
        Machine {
            peer_id: [2; 16],
            name: Known::Unknown,
            address: Known::Unknown,
            role: Known::Unknown,
            state: "answering",
            session: "normal",
            path: "direct_public",
            via_hub: Known::Is(None),
            rtt_ms: Known::Is(24),
            last_seen_s: Known::Is(0),
            last_handshake_s: Known::Is(61),
            bytes: Known::Is((1200, 3400)),
            lease: Known::Unknown,
        }
    }

    fn example() -> AppStatus {
        AppStatus {
            daemon_version: "0.0.0",
            control_plane: ControlPlane::Running,
            me: [1; 16],
            name: Known::Is("laptop-1".into()),
            address: Known::Is("198.18.0.1".parse().unwrap()),
            address6: Known::Is("2001:2:0:5::1".parse().unwrap()),
            on: true,
            up_seconds: Known::Is(42),
            cut_off: Known::Is(false),
            can_switch: true,
            roster_epoch: Known::Is(9),
            alarms: Known::Is(0),
            suspensions: Known::Is((
                vec![Suspension {
                    peer: [5; 16],
                    name: Some("laptop-2".into()),
                    role: Some(4),
                    hub: false,
                    notice: [6; 8],
                    signed_by: vec![SignedBy {
                        key: 1,
                        of: 2,
                        fingerprint: "aaaa-bbbb".into(),
                    }],
                    arrived: Some(1000),
                    given_hubs: 2,
                    given_others: 1,
                    others: vec![[7; 8]],
                }],
                1090,
            )),
            hubs: Known::Is(vec![hub()]),
            peers: vec![
                Machine {
                    peer_id: [3; 16],
                    name: Known::Is("mini-3".into()),
                    address: Known::Is("198.18.0.3".parse().unwrap()),
                    role: Known::Is(3),
                    state: "connected",
                    session: "normal",
                    path: "relayed",
                    via_hub: Known::Is(Some([2; 16])),
                    rtt_ms: Known::Is(41),
                    last_seen_s: Known::Is(1),
                    last_handshake_s: Known::Is(90),
                    bytes: Known::Is((5000, 7000)),
                    lease: Known::Is((true, true)),
                },
                Machine {
                    peer_id: [4; 16],
                    name: Known::Unknown,
                    address: Known::Unknown,
                    role: Known::Unknown,
                    state: "removed",
                    session: "none",
                    path: "none",
                    via_hub: Known::Unknown,
                    rtt_ms: Known::Unknown,
                    last_seen_s: Known::Unknown,
                    last_handshake_s: Known::Unknown,
                    bytes: Known::Unknown,
                    lease: Known::Unknown,
                },
            ],
        }
    }

    /// The contract (`crates/k5-net-ctl/STATUS-JSON.md`, version 1), every field pinned:
    /// its name, its place, its type, and "unknown" where the daemon doesn't know. A
    /// change here is a change of the contract: the version moves, and the app with it.
    #[test]
    fn the_status_document_is_the_contract() {
        let one = "01".repeat(16);
        let two = "02".repeat(16);
        let three = "03".repeat(16);
        let four = "04".repeat(16);
        let five = "05".repeat(16);
        let want = [
            r#"{"contract":"k5net.app.status","version":1,"#.to_string(),
            r#""daemon":{"version":"0.0.0","control_plane":"running","stopped_alarm":null},"#.into(),
            format!(r#""this_machine":{{"peer_id":"{one}","name":"laptop-1","address":"198.18.0.1","address6":"2001:2:0:5::1","on":true,"up_seconds":42,"cut_off":false,"removed":"unknown","can_switch":true}},"#),
            format!(r#""network":{{"roster_epoch":9,"frozen":"unknown","reroot_conflict":"unknown","held_change_pending":"unknown","clock_suspect":"unknown","signer_heartbeat_age_s":"unknown","signer_on_hub":"unknown","alarms":0,"suspensions":[{{"peer_id":"{five}","name":"laptop-2","role":"laptop","notice_id":"0606060606060606","signed_by":[{{"key":1,"of":2,"fingerprint":"aaaa-bbbb"}}],"arrived_s":90,"given_to":{{"hubs":2,"others":1}},"other_notices":["0707070707070707"]}}]}},"#),
            format!(r#""hubs":[{{"peer_id":"{two}","name":"unknown","state":"answering","session":"normal","path":{{"kind":"direct_public","via_hub":null}},"rtt_ms":24,"last_seen_s":0,"last_handshake_s":61,"tx_bytes":1200,"rx_bytes":3400}}],"#),
            format!(r#""peers":[{{"peer_id":"{three}","name":"mini-3","address":"198.18.0.3","role":"mini","state":"connected","session":"normal","path":{{"kind":"relayed","via_hub":"{two}"}},"rtt_ms":41,"last_seen_s":1,"last_handshake_s":90,"tx_bytes":5000,"rx_bytes":7000,"lease":{{"direct":true,"relayed":true,"ends_in_s":"unknown"}},"version":"unknown"}},"#),
            format!(r#"{{"peer_id":"{four}","name":"unknown","address":"unknown","role":"unknown","state":"removed","session":"none","path":{{"kind":"none","via_hub":"unknown"}},"rtt_ms":"unknown","last_seen_s":"unknown","last_handshake_s":"unknown","tx_bytes":"unknown","rx_bytes":"unknown","lease":{{"direct":"unknown","relayed":"unknown","ends_in_s":"unknown"}},"version":"unknown"}}]}}"#),
        ]
        .concat();
        assert_eq!(render_status(&example()), want);

        // No control plane, and a stopped one: the roster's fields say "unknown", the
        // hubs too; a stopped one carries its alarm.
        let mut s = example();
        s.control_plane = ControlPlane::None;
        s.hubs = Known::Unknown;
        s.cut_off = Known::Unknown;
        s.roster_epoch = Known::Unknown;
        s.alarms = Known::Unknown;
        s.suspensions = Known::Unknown;
        s.on = false;
        s.up_seconds = Known::Unknown;
        s.address6 = Known::Unknown;
        s.can_switch = false;
        s.name = Known::Unknown;
        s.peers.clear();
        let r = render_status(&s);
        for part in [
            r#""control_plane":"none","stopped_alarm":null}"#,
            r#""name":"unknown","address":"198.18.0.1","address6":"unknown","on":false,"up_seconds":"unknown","cut_off":"unknown","removed":"unknown","can_switch":false}"#,
            r#""network":{"roster_epoch":"unknown","#,
            r#""alarms":"unknown","suspensions":"unknown"},"hubs":"unknown","peers":[]}"#,
        ] {
            assert!(r.contains(part), "{part} in {r}");
        }
        s.control_plane = ControlPlane::Stopped("disk: \"top\" was unreadable".into());
        assert!(render_status(&s).contains(
            r#""control_plane":"stopped","stopped_alarm":"disk: \"top\" was unreadable"}"#
        ));
        s.control_plane = ControlPlane::Starting;
        assert!(render_status(&s).contains(r#""control_plane":"starting""#));
    }

    /// Every key the document has is written down in STATUS-JSON.md, and every state and
    /// path kind the daemon can send is in its tables.
    #[test]
    fn every_field_is_in_the_contract_file() {
        let doc = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../k5-net-ctl/STATUS-JSON.md"
        ));
        assert!(doc.starts_with(&format!(
            "# The app's status JSON: contract `{CONTRACT_STATUS}`, version {CONTRACT_VERSION}"
        )));
        let text = render_status(&example());
        let parts: Vec<&str> = text.split('"').collect();
        let mut keys = Vec::new();
        for (i, p) in parts.iter().enumerate() {
            if i % 2 == 1 && parts.get(i + 1).is_some_and(|n| n.starts_with(':')) {
                keys.push(*p);
            }
        }
        assert!(keys.len() > 40, "{keys:?}");
        for k in keys {
            assert!(
                doc.contains(&format!("`{k}`")) || doc.contains(&format!(".{k}`")),
                "`{k}` is not in STATUS-JSON.md"
            );
        }
        for v in [
            "removed",
            "suspended",
            "connected",
            "connecting",
            "last_seen",
            "cant_reach",
            "idle",
            "not_connected",
            "unknown",
            "lease_running_out",
            "old_version",
            "answering",
            "not_answering",
            "direct_lan",
            "direct_public",
            "direct_punched",
            "relayed",
            "none",
            "normal",
            "restricted",
            "control_only",
            "join",
            "admin",
            "server",
            "mini",
            "laptop",
            "signer",
            "starting",
            "running",
            "stopped",
            CONTRACT_DOCTOR,
        ] {
            assert!(
                doc.contains(&format!("`{v}`")) || doc.contains(&format!("\"{v}\"")),
                "{v}"
            );
        }
    }

    /// A watch sends a line when a state, a path kind, a hub or a flag changes, and not
    /// for times, round trips or byte counts.
    #[test]
    fn the_fingerprint_moves_with_states_not_times() {
        let a = example();
        let mut b = a.clone();
        b.up_seconds = Known::Is(43);
        if let Known::Is((_, now)) = &mut b.suspensions {
            *now += 60;
        }
        b.peers[0].rtt_ms = Known::Is(7);
        b.peers[0].last_seen_s = Known::Is(9);
        b.peers[0].bytes = Known::Is((1, 2));
        if let Known::Is(h) = &mut b.hubs {
            h[0].rtt_ms = Known::Unknown;
        }
        assert_eq!(fingerprint(&a), fingerprint(&b));
        let changes: [fn(&mut AppStatus); 14] = [
            |s: &mut AppStatus| s.suspensions = Known::Is((Vec::new(), 1090)),
            |s: &mut AppStatus| s.name = Known::Unknown,
            |s: &mut AppStatus| s.peers[0].name = Known::Is("mini-9".into()),
            |s: &mut AppStatus| s.peers[0].state = "idle",
            |s: &mut AppStatus| s.on = false,
            |s: &mut AppStatus| s.cut_off = Known::Is(true),
            |s: &mut AppStatus| s.roster_epoch = Known::Is(10),
            |s: &mut AppStatus| s.control_plane = ControlPlane::Starting,
            |s: &mut AppStatus| s.peers[0].state = "connecting",
            |s: &mut AppStatus| s.peers[0].path = "direct_lan",
            |s: &mut AppStatus| s.peers[0].via_hub = Known::Unknown,
            |s: &mut AppStatus| s.peers[0].lease = Known::Is((false, true)),
            |s: &mut AppStatus| {
                s.peers.pop();
            },
            |s: &mut AppStatus| {
                if let Known::Is(h) = &mut s.hubs {
                    h[0].state = "not_answering";
                }
            },
        ];
        for change in changes {
            let mut c = a.clone();
            change(&mut c);
            assert_ne!(fingerprint(&a), fingerprint(&c));
        }
    }

    /// A peer's state (`STATUS-JSON.md`): `cant_reach` only once a want has stood with no
    /// session for [`CANT_REACH_AFTER_MS`] (attempts made and failed); with nothing to
    /// send an always-on machine is `idle`, a roaming one `last_seen`.
    #[test]
    fn cant_reach_only_after_attempts_failed_and_idle_otherwise() {
        let mini = PeerFacts {
            role: Some(3),
            ..PeerFacts::default()
        };
        // No session, nothing to send: idle (the live network's quiet minis).
        assert_eq!(peer_state(mini), "idle");
        for role in [2, 3, 5] {
            assert_eq!(
                peer_state(PeerFacts {
                    role: Some(role),
                    ..mini
                }),
                "idle",
                "role {role}"
            );
        }
        // Roaming roles keep "last seen"; no control plane keeps "not connected".
        for role in [1, 4] {
            let f = PeerFacts {
                role: Some(role),
                ..mini
            };
            assert_eq!(peer_state(f), "last_seen", "role {role}");
            let failing = PeerFacts {
                wants: true,
                wanting_ms: Some(CANT_REACH_AFTER_MS),
                ..f
            };
            assert_eq!(peer_state(failing), "last_seen", "role {role}");
        }
        assert_eq!(peer_state(PeerFacts::default()), "not_connected");
        // A want: connecting until the attempts have had their time, then can't reach.
        let wanted = |ms: Option<u64>| PeerFacts {
            wants: true,
            wanting_ms: ms,
            ..mini
        };
        assert_eq!(peer_state(wanted(None)), "connecting");
        assert_eq!(peer_state(wanted(Some(0))), "connecting");
        assert_eq!(
            peer_state(wanted(Some(CANT_REACH_AFTER_MS - 1))),
            "connecting"
        );
        assert_eq!(peer_state(wanted(Some(CANT_REACH_AFTER_MS))), "cant_reach");
        assert_eq!(peer_state(wanted(Some(600_000))), "cant_reach");
        // A session: connected when its path is in use and it was heard lately,
        // connecting otherwise, whatever the want.
        let session = PeerFacts {
            session: true,
            ..wanted(Some(600_000))
        };
        assert_eq!(peer_state(session), "connecting");
        assert_eq!(
            peer_state(PeerFacts {
                path: true,
                heard_lately: true,
                ..session
            }),
            "connected"
        );
        // Suspended before everything.
        assert_eq!(
            peer_state(PeerFacts {
                suspended: true,
                ..session
            }),
            "suspended"
        );
        // The ticks' clock for a want: started once, kept, stopped by a session or the
        // want's end.
        let mut w = BTreeMap::new();
        note_want(&mut w, [3; 16], true, 1_000);
        note_want(&mut w, [3; 16], true, 5_000);
        assert_eq!(w.get(&[3; 16]), Some(&1_000));
        note_want(&mut w, [3; 16], false, 6_000);
        assert!(w.is_empty());
    }

    #[test]
    fn lan_addresses() {
        for (a, lan) in [
            ("192.168.1.4", true),
            ("10.1.2.3", true),
            ("172.16.0.9", true),
            ("169.254.3.3", true),
            ("127.0.0.1", true),
            ("198.18.0.4", false),
            ("203.0.113.9", false),
            ("100.64.0.1", false),
            ("fd12::1", true),
            ("fe80::1", true),
            ("::1", true),
            ("::ffff:192.168.0.1", true),
            ("2001:db8::1", false),
        ] {
            assert_eq!(is_lan(a.parse().unwrap()), lan, "{a}");
        }
    }
}
