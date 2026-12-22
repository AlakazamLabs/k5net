//! The app's socket (`appsock`) in-process, through its real Unix socket.
//!
//! 1. Two daemons over stand-in interfaces with real UDP on loopback (static peers, as
//!    `tests/daemon.rs`): A's app socket answers `status` (the contract document, with B
//!    connected on a direct path on the same network and its round trip), `doctor`, and
//!    `watch` (a line at once, and one when A's tunnel goes down); it refuses `ping`,
//!    `trace`, `connect`, `dev-pacing`, `--all` and every command in a version 2 request
//!    (the control plane's, and any other), and A's tunnel is still up after them; it refuses a user who is not the
//!    console user, and everyone with nobody at the console (the socket is mode 0666: that
//!    check is the gate), its directory 0755, and it is removed at the end. The root
//!    socket answers `watch` "bad request".
//! 2. A daemon with a scripted control plane: what the node admitted, forgot and said of
//!    this machine reaches the document (roles, addresses, hubs, a suspended peer, a
//!    removed one, the epoch, "cut off").
//! 3. The switch (`up`, `down`), one daemon each: the console user's works, is limited to
//!    one every 2 s and logged; another user's, and a user's who left the console between
//!    the connection and the act, is refused; `app-switch no` refuses both; and nothing of
//!    a `down` is kept: the program started again on the same files brings the tunnel up.
//!
//! The mesh is 198.18.0.0/16 and 2001:2:0:5::/64; the sockets are on 127.0.0.1, seen by
//! the path manager as 198.19.0.1 and 198.19.0.2.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::io::{self, IoSlice};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use k5net_ctl::local::{self, Body, Command, Kind, Request, Request2, Response, VERSION2};
use k5net_daemon::appsock::{self, UserAccess};
use k5net_daemon::config::Config;
use k5net_daemon::control::{self, Access};
use k5net_daemon::daemon::{Daemon, Device, Opened};
use k5net_daemon::keyfile::{self, NodeKey};
use k5net_daemon::node::{
    ControlNode, Effect, FreshBytes, Input, Key, Lease, Now, PeerRecord, PolicyMember,
};
use k5net_daemon::{hex, run};
use k5net_io::{GroConfig, PacketSink, PacketSource};
use k5p_crypto::{Provider, RustCrypto};

struct MemQueue(UnixDatagram);

impl PacketSource for MemQueue {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf)
    }
}

impl PacketSink for MemQueue {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let b: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        // Nobody reads the stand-in kernel's end: a full queue drops, as a kernel would.
        match self.0.send(&b) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(b.len()),
            r => r,
        }
    }
}

impl AsFd for MemQueue {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// A stand-in interface whose kernel ends are kept (and never read).
struct MemDevice {
    ends: Arc<Mutex<Vec<UnixDatagram>>>,
}

impl Device for MemDevice {
    type Queue = MemQueue;

    fn open(&mut self, _cfg: &Config, lanes: usize) -> io::Result<Opened<MemQueue>> {
        let mut queues = Vec::new();
        let mut ends = self.ends.lock().unwrap();
        ends.clear();
        for _ in 0..lanes {
            let (d, k) = UnixDatagram::pair()?;
            d.set_nonblocking(true)?;
            k.set_nonblocking(true)?;
            queues.push(MemQueue(d));
            ends.push(k);
        }
        Ok(Opened {
            queues,
            name: "mem0".into(),
            index: None,
            gro: GroConfig::OFF,
            offloads: "none (a stand-in)".into(),
        })
    }

    fn kernel(&self) -> bool {
        false
    }

    fn exists(&self, _name: &str) -> bool {
        false
    }
}

fn device() -> MemDevice {
    MemDevice {
        ends: Arc::new(Mutex::new(Vec::new())),
    }
}

fn scratch(name: &str) -> PathBuf {
    let mut n = [0u8; 6];
    k5net_daemon::random::os_random(&mut n).unwrap();
    let d = std::env::temp_dir().join(format!("k5app-{name}-{}", hex::encode(&n)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Machine {
    dir: PathBuf,
    key: NodeKey,
    port: u16,
    inner4: &'static str,
    inner6: &'static str,
    path_ip: &'static str,
}

impl Machine {
    fn new(name: &str, a: bool) -> Machine {
        let dir = scratch(name);
        let key = keyfile::load_or_create(&dir.join("state")).unwrap();
        Machine {
            dir,
            key,
            port: common::free_ports(1).port(),
            inner4: if a { "198.18.0.1" } else { "198.18.0.2" },
            inner6: if a { "2001:2:0:5::1" } else { "2001:2:0:5::2" },
            path_ip: if a { "198.19.0.1" } else { "198.19.0.2" },
        }
    }

    fn app_socket(&self) -> PathBuf {
        self.dir.join("app").join("k5net.sock")
    }

    fn config(&self, other: &Machine) -> Config {
        self.config_with(other, "")
    }

    /// [`Machine::config`] with more lines at its end.
    fn config_with(&self, other: &Machine, more: &str) -> Config {
        std::fs::write(
            self.dir.join("peers"),
            format!(
                "{} endpoint={}:{} inner={},{}\n",
                other.key.public_line(&RustCrypto),
                other.path_ip,
                other.port,
                other.inner4,
                other.inner6
            ),
        )
        .unwrap();
        let text = format!(
            "network-id {id}\naddress {a4}\naddress {a6}\nmesh 198.18.0.0/16\nmesh 2001:2:0:5::/64\n\
             listen 127.0.0.1:{port}\nmtu 1400\nstate-dir {state}\nsocket {sock}\n\
             user-socket {app}\nlog info\ndev-static-peers {peers}\n\
             dev-address-map 127.0.0.1:{port} {me}:{port}\n\
             dev-address-map 127.0.0.1:{oport} {them}:{oport}\n{more}",
            id = "07".repeat(32),
            a4 = self.inner4,
            a6 = self.inner6,
            port = self.port,
            state = self.dir.join("state").display(),
            sock = self.dir.join("run").join("k5net.sock").display(),
            app = self.app_socket().display(),
            peers = self.dir.join("peers").display(),
            me = self.path_ip,
            oport = other.port,
            them = other.path_ip,
        );
        let path = self.dir.join("k5net.conf");
        std::fs::write(&path, text).unwrap();
        run::read_config(&path).unwrap()
    }
}

/// This process's user: the console user, in the tests that admit.
fn me() -> Option<u32> {
    Some(k5net_io::process::euid())
}

fn console_is_me() -> UserAccess {
    UserAccess {
        console_uid: me,
        peer_uid: |s| k5net_io::process::peer_uid(s),
    }
}

struct App {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<io::Result<()>>>,
    socket: PathBuf,
}

impl App {
    fn start<D: Device>(daemon: &Arc<Mutex<Daemon<D>>>, socket: &Path, access: UserAccess) -> App {
        let listener = appsock::bind_user_socket(socket).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (d, st, p) = (Arc::clone(daemon), Arc::clone(&stop), socket.to_path_buf());
        let thread = std::thread::spawn(move || appsock::serve_user(d, listener, &p, access, &st));
        App {
            stop,
            thread: Some(thread),
            socket: socket.to_path_buf(),
        }
    }

    fn end(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap().unwrap();
        assert!(
            std::fs::symlink_metadata(&self.socket).is_err(),
            "the app socket is removed when its server stops"
        );
    }
}

fn request(command: Command, json: bool) -> Vec<u8> {
    let (param, arg) = match command {
        Command::Ping => (1, "x".to_string()),
        Command::Trace => (1, "x".to_string()),
        Command::Connect => (0, "x".to_string()),
        Command::DevPacing => (0, "off".to_string()),
        _ => (0, String::new()),
    };
    Request {
        command,
        json,
        all: false,
        param,
        arg,
    }
    .encode()
}

/// One request; the first response.
fn ask(socket: &Path, body: &[u8]) -> Response {
    let mut s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    local::write_frame(&mut s, body).unwrap();
    Response::decode(
        &local::read_frame(&mut s, local::MAX_RESPONSE)
            .unwrap()
            .unwrap(),
    )
    .unwrap()
}

fn status(socket: &Path) -> String {
    let r = ask(socket, &request(Command::Status, true));
    assert_eq!(r.kind, Kind::Done, "{}", r.text);
    assert!(
        r.text
            .starts_with(r#"{"contract":"k5net.app.status","version":1,"daemon":{"#),
        "{}",
        r.text
    );
    r.text
}

fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(
            t0.elapsed() < Duration::from_secs(secs),
            "{what}: not after {secs} s"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The peer entry of `id` in a status document, as text: from its `{"peer_id":"<id>"` to
/// the end of its `"version"` field (each peer entry ends with it).
fn peer_entry<'a>(doc: &'a str, id: &str) -> Option<&'a str> {
    let start = doc.find(&format!(r#"{{"peer_id":"{id}""#))?;
    let rest = &doc[start..];
    let end = rest.find(r#""version":"#)?;
    Some(&rest[..end])
}

#[test]
fn the_app_socket_answers_status_doctor_and_watch_and_refuses_the_rest() {
    let a = Machine::new("a", true);
    let b = Machine::new("b", false);
    let (ca, cb) = (a.config(&b), b.config(&a));
    let pa = run::read_peers(&ca).unwrap();
    let pb = run::read_peers(&cb).unwrap();
    let root_a = ca.socket.clone();
    let da = Arc::new(Mutex::new(Daemon::new(
        ca,
        keyfile::load_or_create(&a.dir.join("state")).unwrap(),
        pa,
        device(),
    )));
    let db = Arc::new(Mutex::new(Daemon::new(
        cb,
        keyfile::load_or_create(&b.dir.join("state")).unwrap(),
        pb,
        device(),
    )));
    // A's root socket too, for `watch` there.
    let root_listener = control::bind_socket(&root_a).unwrap();
    let root_stop = Arc::new(AtomicBool::new(false));
    let root_thread = {
        let (d, st, p) = (Arc::clone(&da), Arc::clone(&root_stop), root_a.clone());
        let access = Access {
            uid: k5net_io::process::euid(),
            peer_uid: |s| k5net_io::process::peer_uid(s),
        };
        std::thread::spawn(move || control::serve(d, root_listener, &p, access, None, &st))
    };
    let app = App::start(&da, &a.app_socket(), console_is_me());
    let sock = a.app_socket();

    // The socket's file: 0666 (anyone may connect; the console user's check admits);
    // its directory 0755.
    let m = std::fs::metadata(&sock).unwrap();
    assert_eq!(
        m.permissions().mode() & 0o777,
        0o666,
        "the app socket is 0666"
    );
    let dir = std::fs::metadata(sock.parent().unwrap()).unwrap();
    assert_eq!(
        dir.permissions().mode() & 0o777,
        0o755,
        "its directory is 0755"
    );

    // Down: the document says off, and B by its static entry.
    let b_id = hex::encode(&b.key.peer_id);
    let doc = status(&sock);
    assert!(
        doc.contains(r#""on":false,"up_seconds":"unknown""#),
        "{doc}"
    );
    assert!(
        doc.contains(r#""control_plane":"none","stopped_alarm":null"#),
        "{doc}"
    );
    assert!(doc.contains(r#""hubs":"unknown","peers":[]"#), "{doc}");
    assert!(
        doc.contains(&format!(
            r#""peer_id":"{}","name":"unknown","address":"198.18.0.1","address6":"2001:2:0:5::1""#,
            hex::encode(&a.key.peer_id)
        )),
        "{doc}"
    );

    // Up, both: B connected, directly, on the same network (loopback), with its round
    // trip once measured.
    da.lock().unwrap().up().unwrap();
    db.lock().unwrap().up().unwrap();
    let t0 = Instant::now();
    let last = loop {
        let doc = status(&sock);
        let done = peer_entry(&doc, &b_id).is_some_and(|e| {
            e.contains(r#""state":"connected","session":"normal","path":{"kind":"direct_lan","via_hub":null},"rtt_ms":"#)
                && !e.contains(r#""rtt_ms":"unknown""#)
        });
        if done {
            break doc;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "B connected in A's document, with a round trip: not after 30 s; the last:\n{doc}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let e = peer_entry(&last, &b_id).unwrap();
    for part in [
        r#""name":"unknown","address":"198.18.0.2","role":"unknown""#,
        r#""last_handshake_s":"#,
        r#""lease":{"direct":"unknown","relayed":"unknown","ends_in_s":"unknown"}"#,
    ] {
        assert!(e.contains(part), "{part} in {e}");
    }
    assert!(last.contains(r#""on":true,"up_seconds":"#), "{last}");
    // `--json` or not, the answer is JSON.
    let r = ask(&sock, &request(Command::Status, false));
    assert!(r.text.starts_with(r#"{"contract":"k5net.app.status""#));

    // Doctor: the checks, under the contract's name.
    let r = ask(&sock, &request(Command::Doctor, true));
    assert_eq!(r.kind, Kind::Done, "{}", r.text);
    assert!(
        r.text
            .starts_with(r#"{"contract":"k5net.app.doctor","version":1,"ok":true,"checks":[{"check":"daemon","state":"ok""#),
        "{}",
        r.text
    );
    assert!(
        r.text.contains(r#"{"check":"tunnel","state":"ok""#),
        "{}",
        r.text
    );

    // Everything else is refused, and changes nothing.
    for c in [
        Command::Ping,
        Command::Trace,
        Command::Connect,
        Command::DevPacing,
    ] {
        let r = ask(&sock, &request(c, true));
        assert_eq!(r.kind, Kind::Refused, "{c:?}: {}", r.text);
        assert_eq!(r.text, appsock::NOT_HERE, "{c:?}");
    }
    for command in [Command::Status, Command::Down] {
        let all = Request {
            command,
            json: true,
            all: true,
            param: 0,
            arg: String::new(),
        };
        let r = ask(&sock, &all.encode());
        assert_eq!(
            (r.kind, r.text.as_str()),
            (Kind::Refused, appsock::NOT_HERE),
            "{command:?} --all"
        );
    }
    // Every command there is, in a version 2 request: the control plane's, and `up` and
    // `down` too, which this socket takes in version 1 only.
    let every: Vec<Command> = (0..=u8::MAX).filter_map(Command::from_byte).collect();
    assert_eq!(every.iter().filter(|c| c.v2_only()).count(), 12);
    for c in every {
        let v2 = Request2 {
            command: c,
            json: true,
            all: false,
            param: 0,
            arg: String::new(),
            confirm: None,
            body: Body::None,
        }
        .encode();
        assert_eq!(v2[0], VERSION2);
        let r = ask(&sock, &v2);
        assert_eq!(
            (r.kind, r.text.as_str()),
            (Kind::Refused, appsock::NOT_HERE),
            "{c:?}"
        );
    }
    let r = ask(&sock, &[9u8, 3, 1, 0, 0, 0, 0]);
    assert_eq!(r.kind, Kind::BadRequest, "{}", r.text);
    assert!(
        da.lock().unwrap().live().is_some(),
        "A's tunnel is up after every refused command"
    );
    // The root socket doesn't stream.
    let mut s = UnixStream::connect(&root_a).unwrap();
    local::write_frame(&mut s, &request(Command::Watch, true)).unwrap();
    let r = Response::decode(
        &local::read_frame(&mut s, local::MAX_RESPONSE)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(r.kind, Kind::BadRequest, "{}", r.text);
    assert!(r.text.contains("app's socket only"), "{}", r.text);

    // Watch: a document at once; another when A's tunnel goes down.
    let mut w = UnixStream::connect(&sock).unwrap();
    w.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    local::write_frame(&mut w, &request(Command::Watch, true)).unwrap();
    let mut next = || {
        Response::decode(
            &local::read_frame(&mut w, local::MAX_RESPONSE)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    };
    let first = next();
    assert_eq!(first.kind, Kind::Line);
    assert!(first.text.contains(r#""on":true"#), "{}", first.text);
    let t0 = Instant::now();
    da.lock().unwrap().down().unwrap();
    let mut got_down = false;
    while t0.elapsed() < Duration::from_secs(5) {
        let r = next();
        assert_eq!(r.kind, Kind::Line, "{}", r.text);
        if r.text.contains(r#""on":false"#) {
            got_down = true;
            break;
        }
    }
    assert!(got_down, "a line with the tunnel down within 5 s");
    drop(w);

    // Another console user, and nobody at the console: refused.
    let other_sock = a.dir.join("app2").join("k5net.sock");
    let other = App::start(
        &da,
        &other_sock,
        UserAccess {
            console_uid: || Some(k5net_io::process::euid().wrapping_add(1)),
            ..console_is_me()
        },
    );
    let r = ask(&other_sock, &request(Command::Status, true));
    assert_eq!(r.kind, Kind::Refused, "{}", r.text);
    assert!(
        r.text.contains("for the user at this machine's console"),
        "{}",
        r.text
    );
    other.end();
    let none_sock = a.dir.join("app3").join("k5net.sock");
    let none = App::start(
        &da,
        &none_sock,
        UserAccess {
            console_uid: || None,
            ..console_is_me()
        },
    );
    let r = ask(&none_sock, &request(Command::Status, true));
    assert_eq!(r.kind, Kind::Refused, "{}", r.text);
    none.end();

    app.end();
    root_stop.store(true, Ordering::Relaxed);
    root_thread.join().unwrap().unwrap();
    db.lock().unwrap().down().unwrap();
    let _ = std::fs::remove_dir_all(&a.dir);
    let _ = std::fs::remove_dir_all(&b.dir);
}

// ---------------------------------------------------------------------------------------
// The switch.

/// One machine with its daemon over a stand-in interface (its peer is never there).
struct Switched {
    a: Machine,
    b: Machine,
    daemon: Arc<Mutex<Daemon<MemDevice>>>,
}

impl Switched {
    fn new(name: &str, more: &str) -> Switched {
        let (a, b) = (Machine::new(name, true), Machine::new("away", false));
        let cfg = a.config_with(&b, more);
        let peers = run::read_peers(&cfg).unwrap();
        let key = keyfile::load_or_create(&a.dir.join("state")).unwrap();
        let daemon = Arc::new(Mutex::new(Daemon::new(cfg, key, peers, device())));
        Switched { a, b, daemon }
    }

    fn on(&self) -> bool {
        self.daemon.lock().unwrap().live().is_some()
    }

    /// The tunnel set by hand, not through the socket.
    fn set(&self, on: bool) {
        let mut d = self.daemon.lock().unwrap();
        if on {
            d.up().unwrap();
        } else {
            d.down();
        }
    }

    fn end(self) {
        self.set(false);
        let _ = std::fs::remove_dir_all(&self.a.dir);
        let _ = std::fs::remove_dir_all(&self.b.dir);
    }
}

/// `up` and `down` with `--json`, byte for byte as STATUS-JSON.md gives them to the app.
const UP: [u8; 7] = [1, 1, 1, 0, 0, 0, 0];
const DOWN: [u8; 7] = [1, 2, 1, 0, 0, 0, 0];
const NOT_THE_CONSOLE: &str = "refused: the app's socket is for the user at this machine's console";

fn answer(socket: &Path, body: &[u8]) -> (Kind, String) {
    let r = ask(socket, body);
    (r.kind, r.text)
}

/// Every regular file under `dir`, with its bytes.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let t = e.file_type().unwrap();
        if t.is_dir() {
            out.extend(files(&e.path()));
        } else if t.is_file() {
            out.push((e.path(), std::fs::read(e.path()).unwrap()));
        }
    }
    out.sort();
    out
}

/// The console user turns the tunnel on and off, as root would; asking for what is so
/// already changes nothing; a second switch within 2 s is refused and does nothing; each
/// one acted on is a line of the log, with who and what came of it.
#[test]
fn the_console_user_switches_the_tunnel_one_at_a_time_and_each_is_logged() {
    // A user id of this test's own, so that its log lines are told from other tests'.
    const WHO: u32 = 4242;
    k5net_daemon::log::capture(true);
    let m = Switched::new("sw", "");
    let sock = m.a.app_socket();
    let app = App::start(
        &m.daemon,
        &sock,
        UserAccess {
            console_uid: || Some(WHO),
            peer_uid: |_| Ok(WHO),
        },
    );
    assert!(status(&sock).contains(r#""can_switch":true}"#));
    let pause = || std::thread::sleep(appsock::SWITCH_EVERY + Duration::from_millis(100));

    let (k, t) = answer(&sock, &UP);
    assert_eq!(k, Kind::Done, "{t}");
    assert!(
        t.starts_with(r#"{"ok":true,"changed":true,"interface":"mem0","lanes":1,"routes":["#),
        "{t}"
    );
    assert!(m.on());
    // At once: busy, and nothing done.
    let busy = (Kind::Refused, appsock::SWITCH_BUSY.to_string());
    assert!(busy.1.starts_with("busy"));
    assert_eq!(answer(&sock, &DOWN), busy);
    assert_eq!(answer(&sock, &UP), busy);
    assert!(m.on(), "a switch refused as busy did nothing");
    assert!(
        status(&sock).contains(r#""on":true"#),
        "the limit is the switch's alone"
    );
    pause();
    // Up while up.
    let (k, t) = answer(&sock, &UP);
    assert_eq!(k, Kind::Done, "{t}");
    assert!(t.starts_with(r#"{"ok":true,"changed":false,"#), "{t}");
    // Asking for what is so already counts too: a loop of them is a stuck app's.
    assert_eq!(answer(&sock, &DOWN), busy);
    pause();
    let (k, t) = answer(&sock, &DOWN);
    assert_eq!(k, Kind::Done, "{t}");
    assert!(
        t.starts_with(r#"{"ok":true,"changed":true,"interface":"mem0","lanes_stopped":1,"#)
            && t.ends_with(r#""left":[]}"#),
        "{t}"
    );
    assert!(!m.on());
    pause();
    // Down while down, in JSON and in words.
    assert_eq!(
        answer(&sock, &DOWN),
        (Kind::Done, r#"{"ok":true,"changed":false}"#.to_string())
    );
    pause();
    assert_eq!(
        answer(&sock, &request(Command::Down, false)),
        (Kind::Done, "already down".to_string())
    );
    assert!(!m.on());

    let lines: Vec<String> = k5net_daemon::log::take()
        .into_iter()
        .filter(|l| l.contains(" event=app-switch ") && l.contains(&format!(" uid={WHO} ")))
        .map(|l| l.split_once(' ').unwrap().1.to_string())
        .collect();
    let line = |to: &str, result: &str| {
        format!("level=info event=app-switch to={to} uid={WHO} result={result}")
    };
    assert_eq!(
        lines,
        [
            line("up", "done"),
            line("up", "already"),
            line("down", "done"),
            line("down", "already"),
            line("down", "already"),
        ]
    );
    app.end();
    m.end();
}

/// Another user than the console's, and anyone with nobody at the console, switches
/// nothing, either way, and is told what every other request of theirs is told.
#[test]
fn nobody_but_the_console_user_switches_the_tunnel() {
    let m = Switched::new("so", "");
    let others: [fn() -> Option<u32>; 2] =
        [|| Some(k5net_io::process::euid().wrapping_add(1)), || None];
    for (i, console_uid) in others.into_iter().enumerate() {
        let sock = m.a.dir.join(format!("app{i}")).join("k5net.sock");
        let app = App::start(
            &m.daemon,
            &sock,
            UserAccess {
                console_uid,
                ..console_is_me()
            },
        );
        let refused = (Kind::Refused, NOT_THE_CONSOLE.to_string());
        assert_eq!(answer(&sock, &request(Command::Status, true)), refused);
        m.set(true);
        assert_eq!(answer(&sock, &DOWN), refused);
        assert!(m.on(), "still up after a refused down");
        m.set(false);
        assert_eq!(answer(&sock, &UP), refused);
        assert!(!m.on(), "still down after a refused up");
        app.end();
    }
    m.end();
}

/// The console changes hands after the connection was admitted, and even after the
/// request came, while it waits for the daemon: the check made right before acting
/// refuses it.
#[test]
fn a_user_who_left_the_console_before_the_act_switches_nothing() {
    static CONSOLE: AtomicU32 = AtomicU32::new(0);
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    let me = k5net_io::process::euid();
    let m = Switched::new("sg", "");
    let sock = m.a.app_socket();
    let app = App::start(
        &m.daemon,
        &sock,
        UserAccess {
            console_uid: || {
                let u = CONSOLE.load(Ordering::SeqCst);
                ASKED.fetch_add(1, Ordering::SeqCst);
                Some(u)
            },
            ..console_is_me()
        },
    );
    for (on, body) in [(true, DOWN), (false, UP)] {
        m.set(on);
        CONSOLE.store(me, Ordering::SeqCst);
        ASKED.store(0, Ordering::SeqCst);
        let mut s = UnixStream::connect(&sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        wait_for("the connection's own check", 10, || {
            ASKED.load(Ordering::SeqCst) == 1
        });
        // The daemon is busy; the request comes, and waits for it.
        let busy = m.daemon.lock().unwrap();
        local::write_frame(&mut s, &body).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        CONSOLE.store(me.wrapping_add(1), Ordering::SeqCst);
        drop(busy);
        let r = Response::decode(
            &local::read_frame(&mut s, local::MAX_RESPONSE)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            (r.kind, r.text.as_str()),
            (Kind::Refused, NOT_THE_CONSOLE),
            "on: {on}"
        );
        assert_eq!(m.on(), on, "the tunnel is as it was");
        assert_eq!(ASKED.load(Ordering::SeqCst), 2, "asked at both moments");
    }
    app.end();
    m.end();
}

/// `app-switch no`: both are refused, with the reason, and change nothing; the document
/// says so, and everything else is answered as ever.
#[test]
fn app_switch_no_leaves_the_switch_to_root() {
    let m = Switched::new("sn", "app-switch no\n");
    let sock = m.a.app_socket();
    let app = App::start(&m.daemon, &sock, console_is_me());
    let refused = (Kind::Refused, appsock::SWITCH_OFF.to_string());
    assert!(refused.1.contains("`app-switch no`"));
    assert_eq!(answer(&sock, &UP), refused);
    assert!(!m.on());
    m.set(true);
    assert_eq!(answer(&sock, &DOWN), refused);
    assert!(m.on());
    let doc = status(&sock);
    assert!(
        doc.contains(r#""on":true"#) && doc.contains(r#""can_switch":false}"#),
        "{doc}"
    );
    app.end();
    m.end();
}

/// "Off" is kept nowhere: `down` from the app leaves every file as it was, and the
/// program itself, started again on the same configuration and state, brings the tunnel
/// up (`tunnel off`, the signer's: no interface, so the test needs no root).
#[test]
fn a_restart_after_the_apps_down_comes_up() {
    let m = Switched::new("sr", "role signer\ntunnel off\n");
    let sock = m.a.app_socket();
    let app = App::start(&m.daemon, &sock, console_is_me());
    m.set(true);
    let before = files(&m.a.dir);
    assert!(before.len() >= 3, "the configuration, the peers, the key");
    let (k, t) = answer(&sock, &DOWN);
    assert_eq!(k, Kind::Done, "{t}");
    assert!(t.starts_with(r#"{"ok":true,"changed":true,"#), "{t}");
    assert!(!m.on());
    assert_eq!(files(&m.a.dir), before, "`down` left every file as it was");
    app.end();

    let log = m.b.dir.join("log");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_k5net"))
        .args(["run", "--config"])
        .arg(m.a.dir.join("k5net.conf"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let t0 = Instant::now();
    let up = loop {
        let text = std::fs::read_to_string(&log).unwrap();
        let ended = child.try_wait().unwrap();
        if text.contains(" event=tunnel-up ") {
            break Ok(());
        }
        if ended.is_some() || t0.elapsed() > Duration::from_secs(20) {
            break Err(format!("ended: {ended:?}; its log:\n{text}"));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = child.kill();
    let _ = child.wait();
    up.expect("the tunnel comes up at the start after the app turned it off");
    m.end();
}

// ---------------------------------------------------------------------------------------
// A scripted control plane.

type Script = Box<dyn FnMut(&Input<'_>) -> Vec<Effect> + Send>;

struct ScriptNode {
    script: Script,
}

impl ControlNode for ScriptNode {
    fn handle<P: Provider>(&mut self, _p: &P, _now: Now, input: Input<'_>) -> Vec<Effect> {
        (self.script)(&input)
    }
    fn next_deadline(&self) -> Option<u64> {
        None
    }
    fn sign<P: Provider>(
        &mut self,
        _p: &P,
        _now: Now,
        _key: Key<'_>,
        _fresh: &mut dyn FreshBytes,
    ) -> Vec<Effect> {
        Vec::new()
    }
}

/// A member of the policy, with its roster name (zero-padded, control §3.3).
fn member(peer: [u8; 16], name: &str, role: u8, v4: [u8; 4]) -> PolicyMember {
    let mut n = [0u8; 32];
    n[..name.len()].copy_from_slice(name.as_bytes());
    PolicyMember {
        peer,
        name: n,
        role,
        v4,
        v6: [0; 16],
        suspended: false,
    }
}

fn record(hub: bool, role: u8, v4: [u8; 4], fill: u8) -> PeerRecord {
    PeerRecord {
        hub,
        role,
        static_key: [fill; 32],
        kem_key: vec![fill; k5p_crypto::KEM_EK_LEN].into_boxed_slice(),
        suites: 1,
        v4,
        v6: [0; 16],
        hub_addr: None,
    }
}

#[test]
fn what_the_control_plane_says_reaches_the_document() {
    let m = Machine::new("cp", true);
    let other = Machine::new("cq", false);
    let cfg = m.config(&other);
    let key = keyfile::load_or_create(&cfg.state_dir).unwrap();
    let me_id = key.peer_id;
    let (hub, server, laptop, gone) = ([0x21u8; 16], [0x22u8; 16], [0x23u8; 16], [0x24u8; 16]);
    let lease = Lease {
        direct: true,
        relayed: false,
    };
    let script: Script = Box::new(move |i| match *i {
        Input::Start { .. } => vec![
            Effect::Roster {
                epoch: 9,
                head8: [1; 8],
            },
            Effect::Admit {
                peer: hub,
                record: record(true, 0, [0; 4], 0x51),
                suspended: false,
                data: lease,
            },
            Effect::Admit {
                peer: server,
                record: record(false, 2, [198, 18, 0, 7], 0x52),
                suspended: false,
                data: lease,
            },
            Effect::Admit {
                peer: laptop,
                record: record(false, 4, [198, 18, 0, 8], 0x53),
                suspended: true,
                data: lease,
            },
            Effect::Admit {
                peer: gone,
                record: record(false, 3, [198, 18, 0, 9], 0x54),
                suspended: false,
                data: lease,
            },
            Effect::Forget { peer: gone },
            // The roster's names reach the document from the policy's members: this
            // machine's and each member's; a hub has none (control §3.4), and a name
            // control §3.3 doesn't allow is left out.
            Effect::Policy {
                rules: Vec::new(),
                members: vec![
                    member(me_id, "laptop-1", 4, [198, 18, 0, 1]),
                    member(server, "server-7", 2, [198, 18, 0, 7]),
                    member(laptop, "Laptop_8", 4, [198, 18, 0, 8]),
                ],
            },
            Effect::Suspended(true),
            Effect::Ready {
                network_id: [7; 32],
            },
        ],
        _ => Vec::new(),
    });
    let daemon = Arc::new(Mutex::new(
        Daemon::with_control(
            cfg,
            key,
            me_id,
            Vec::new(),
            device(),
            ScriptNode { script },
            false,
        )
        .unwrap(),
    ));
    let sock = m.app_socket();
    let app = App::start(&daemon, &sock, console_is_me());
    let mut doc = String::new();
    wait_for("the node's view in the document", 10, || {
        doc = status(&sock);
        doc.contains(r#""control_plane":"running""#)
    });
    for part in [
        format!(
            r#""this_machine":{{"peer_id":"{}","name":"laptop-1","#,
            hex::encode(&me_id)
        ),
        r#""on":false,"up_seconds":"unknown","cut_off":true,"removed":"unknown","can_switch":true}"#.to_string(),
        r#""network":{"roster_epoch":9,"#.to_string(),
        format!(
            r#""hubs":[{{"peer_id":"{}","name":"unknown","state":"unknown","session":"none","path":{{"kind":"none","via_hub":null}}"#,
            hex::encode(&hub)
        ),
        format!(
            r#"{{"peer_id":"{}","name":"server-7","address":"198.18.0.7","role":"server","state":"unknown","session":"none""#,
            hex::encode(&server)
        ),
        format!(
            r#"{{"peer_id":"{}","name":"unknown","address":"198.18.0.8","role":"laptop","state":"suspended","#,
            hex::encode(&laptop)
        ),
        format!(
            r#"{{"peer_id":"{}","name":"unknown","address":"unknown","role":"unknown","state":"removed","#,
            hex::encode(&gone)
        ),
        r#""lease":{"direct":true,"relayed":false,"ends_in_s":"unknown"}"#.to_string(),
    ] {
        assert!(doc.contains(&part), "{part}\nin {doc}");
    }
    app.end();
    let _ = std::fs::remove_dir_all(&m.dir);
    let _ = std::fs::remove_dir_all(&other.dir);
}
