//! The daemon in-process: two machines, each a `Daemon` over a stand-in interface whose
//! queues are datagram sockets in memory, with real UDP between them on loopback, each
//! serving its real control socket. Every command goes through the socket by the
//! command line's own code (`k5net_ctl::cli::run`): `up`, `status`, `ping`, `doctor`,
//! `trace`, `down`, `up` again; the metrics endpoint is read over HTTP; one daemon is
//! stopped by `SIGTERM` (to this process: the daemon's own signal pipe) and the other by
//! its stop flag, and each must have stopped its lanes and removed its socket.
//!
//! Behind each stand-in interface is a stand-in kernel on a thread: it answers ICMP echo
//! requests (as a kernel would) and keeps every other packet for the test to look at.
//! `ping`'s requests must never reach it: the peer's daemon answers them.
//!
//! The mesh is 198.18.0.0/16 and 2001:2:0:5::/64; the sockets are on 127.0.0.1, seen by
//! the path manager as 198.19.0.1 and 198.19.0.2 (an address map), outside the mesh: an
//! address in the mesh's own ranges is never a path (`spec/k5p-paths-v1.md` §7.1).
//!
//! Logging is on at `debug` and captured for the whole run; at the end every captured
//! line, every answer and the metrics text are searched for each machine's key material
//! the test can reach. None may be found. The captured lines are searched too for what
//! `docs/logging.md` says no line holds: an inner address, a byte of the payloads that
//! crossed (both ways), or the address of a stranger whose handshake A refused.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::io::{self, IoSlice, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use k5net_daemon::config::Config;
use k5net_daemon::control::{self, Access, Ended};
use k5net_daemon::daemon::{Daemon, Device, DownReport, Opened};
use k5net_daemon::keyfile::{self, NodeKey};
use k5net_daemon::{hex, log, run, tap};
use k5net_io::{GroConfig, PacketSink, PacketSource, VNET_HDR_LEN};
use k5p::endpoint::{Config as EndpointConfig, Endpoint, Identity, Member, Output, To};
use k5p::exchange::KeyStore;
use k5p::responder::OpenGate;
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

/// A queue of the stand-in interface: the daemon's end of a datagram socket pair.
struct MemQueue(UnixDatagram);

impl PacketSource for MemQueue {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf)
    }
}

impl PacketSink for MemQueue {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let b: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        self.0.send(&b)
    }
}

impl AsFd for MemQueue {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// The stand-in interface: each `open` makes one socket pair per lane and hands the
/// kernel's ends to the stand-in kernel.
struct MemDevice {
    kernel_ends: Arc<Mutex<Vec<UnixDatagram>>>,
    opened: Arc<AtomicU64>,
}

impl Device for MemDevice {
    type Queue = MemQueue;

    fn open(&mut self, _cfg: &Config, lanes: usize) -> io::Result<Opened<MemQueue>> {
        let mut queues = Vec::new();
        let mut ends = self.kernel_ends.lock().unwrap();
        ends.clear();
        for _ in 0..lanes {
            let (d, k) = UnixDatagram::pair()?;
            d.set_nonblocking(true)?;
            k.set_nonblocking(true)?;
            queues.push(MemQueue(d));
            ends.push(k);
        }
        self.opened.fetch_add(1, Ordering::Relaxed);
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

/// The stand-in kernel: answers echo requests, keeps the rest, and sends what the test
/// hands it.
struct Kernel {
    ends: Arc<Mutex<Vec<UnixDatagram>>>,
    got: Arc<Mutex<Vec<Vec<u8>>>>,
    echoes: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Kernel {
    fn start(ends: Arc<Mutex<Vec<UnixDatagram>>>) -> Kernel {
        let got = Arc::new(Mutex::new(Vec::new()));
        let echoes = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (e2, g2, x2, s2) = (ends.clone(), got.clone(), echoes.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let mut buf = vec![0u8; 70000];
            while !s2.load(Ordering::Relaxed) {
                let mut any = false;
                {
                    let ends = e2.lock().unwrap();
                    for k in ends.iter() {
                        while let Ok(n) = k.recv(&mut buf) {
                            any = true;
                            let pkt = &buf[VNET_HDR_LEN..n];
                            if let Some(reply) = tap::answer(pkt) {
                                let mut w = vec![0u8; VNET_HDR_LEN];
                                w.extend_from_slice(&reply);
                                let _ = k.send(&w);
                                x2.fetch_add(1, Ordering::Relaxed);
                            } else {
                                g2.lock().unwrap().push(pkt.to_vec());
                            }
                        }
                    }
                }
                if !any {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        });
        Kernel {
            ends,
            got,
            echoes,
            stop,
            thread: Some(thread),
        }
    }

    /// Sends an IP packet into the tunnel, as this machine's kernel would.
    fn send(&self, pkt: &[u8]) {
        let mut w = vec![0u8; VNET_HDR_LEN];
        w.extend_from_slice(pkt);
        let ends = self.ends.lock().unwrap();
        ends[0].send(&w).unwrap();
    }
}

impl Drop for Kernel {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

/// A UDP packet with good checksums, from `src` to `dst`.
fn udp_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    use k5net_io::csum;
    let len = 28 + payload.len();
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    let c = csum::finish(csum::add(0, &p[..20]));
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&5001u16.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    let s = csum::add(csum::pseudo(&src, &dst, 17, 8 + payload.len()), &p[20..]);
    let c = csum::finish(s);
    p[26..28].copy_from_slice(&c.to_be_bytes());
    p
}

fn scratch(name: &str) -> PathBuf {
    let mut n = [0u8; 6];
    k5net_daemon::random::os_random(&mut n).unwrap();
    let d = std::env::temp_dir().join(format!("k5d-{name}-{}", hex::encode(&n)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A port for a daemon's `listen`. The daemon binds it only at `up`, long after it is
/// picked, and binds it again at each later `up`, so it must be a port no other socket in
/// this process can be handed meanwhile. A port taken from a bind to port 0 and let go
/// is not: every data loop of the tests running at once binds its wake socket to
/// 127.0.0.1:0 (and each `free_udp` of theirs probes the same way), and the kernel may hand
/// any of them the port just let go (seen on macOS: `up` failed with "Address already in
/// use"). So it comes from [`common::free_ports`]: below every system's ephemeral range,
/// where no bind to port 0 lands, and a block of its own for each call in this process.
fn free_udp() -> u16 {
    common::free_ports(1).port()
}

/// A port for the metrics server, picked as [`free_udp`] picks (a client's connect takes
/// an ephemeral source port, which can never be this one), and free for TCP now.
fn free_tcp() -> u16 {
    for _ in 0..200 {
        let p = common::free_ports(1).port();
        if TcpListener::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
    panic!("no free TCP port on loopback below the ephemeral range");
}

/// One machine's files: its key (made here, as its first start would), its config and
/// its peer file.
struct Machine {
    dir: PathBuf,
    key: NodeKey,
    port: u16,
    metrics: u16,
    inner4: &'static str,
    inner6: &'static str,
    path_ip: &'static str,
    /// Lines added to its configuration file.
    extra: String,
    /// The KEM key the other machine's peer file names for it, if not its own: a holder
    /// of its X25519 key alone, as the other sees it (K5P §8.6).
    kem_as_seen: Option<[u8; k5p_crypto::KEM_EK_LEN]>,
}

impl Machine {
    fn new(name: &str, a: bool) -> Machine {
        let dir = scratch(name);
        let key = keyfile::load_or_create(&dir.join("state")).unwrap();
        Machine {
            dir,
            key,
            port: free_udp(),
            metrics: free_tcp(),
            inner4: if a { "198.18.0.1" } else { "198.18.0.2" },
            inner6: if a { "2001:2:0:5::1" } else { "2001:2:0:5::2" },
            path_ip: if a { "198.19.0.1" } else { "198.19.0.2" },
            extra: String::new(),
            kem_as_seen: None,
        }
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("run").join("k5net.sock")
    }

    fn peer_line(&self) -> String {
        let mut public = self.key.public_line(&RustCrypto);
        if let Some(ek) = &self.kem_as_seen {
            let own = hex::encode(&self.key.kem(&RustCrypto).ek);
            assert!(public.contains(&own), "{public}");
            public = public.replace(&own, &hex::encode(ek));
        }
        format!(
            "{} endpoint={}:{} inner={},{}\n",
            public, self.path_ip, self.port, self.inner4, self.inner6
        )
    }

    /// Writes the config and peer file for talking to `other`, and reads them back as
    /// the daemon does.
    fn config(&self, other: &Machine) -> Config {
        std::fs::write(self.dir.join("peers"), other.peer_line()).unwrap();
        let text = format!(
            "# {name}\nnetwork-id {id}\naddress {a4}\naddress {a6}\nmesh 198.18.0.0/16\nmesh 2001:2:0:5::/64\n\
             listen 127.0.0.1:{port}\nmtu 1400\nstate-dir {state}\nsocket {sock}\n\
             metrics 127.0.0.1:{metrics}\nlog debug\ndev-static-peers {peers}\n\
             dev-address-map 127.0.0.1:{port} {me}:{port}\n\
             dev-address-map 127.0.0.1:{oport} {them}:{oport}\n{extra}",
            name = self.inner4,
            id = "07".repeat(32),
            a4 = self.inner4,
            a6 = self.inner6,
            port = self.port,
            state = self.dir.join("state").display(),
            sock = self.socket().display(),
            metrics = self.metrics,
            peers = self.dir.join("peers").display(),
            me = self.path_ip,
            oport = other.port,
            them = other.path_ip,
            extra = self.extra,
        );
        let path = self.dir.join("k5net.conf");
        std::fs::write(&path, text).unwrap();
        run::read_config(&path).unwrap()
    }
}

type Served = io::Result<(Ended, Option<DownReport>)>;

/// A running daemon: its serving thread and its stand-in kernel.
struct Running {
    serve: Option<JoinHandle<Served>>,
    kernel: Kernel,
    stop: Arc<AtomicBool>,
    socket: PathBuf,
    opened: Arc<AtomicU64>,
    _metrics: k5net_daemon::http::MetricsServer,
}

fn start(m: &Machine, other: &Machine, sigterm: bool) -> Running {
    let cfg = m.config(other);
    let peers = run::read_peers(&cfg).unwrap();
    let key = keyfile::load_or_create(&cfg.state_dir).unwrap();
    let ends = Arc::new(Mutex::new(Vec::new()));
    let opened = Arc::new(AtomicU64::new(0));
    let device = MemDevice {
        kernel_ends: ends.clone(),
        opened: opened.clone(),
    };
    let socket = cfg.socket.clone();
    let metrics = cfg.metrics.unwrap();
    let daemon = Arc::new(Mutex::new(Daemon::new(cfg, key, peers, device)));
    let listener = control::bind_socket(&socket).unwrap();
    let mode = std::fs::metadata(&socket).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        mode.permissions().mode() & 0o777,
        0o600,
        "the socket is 0600"
    );
    assert_eq!(
        std::fs::metadata(socket.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700,
        "its directory is 0700"
    );
    let shared = daemon.lock().unwrap().shared();
    let metrics = run::metrics_server(metrics, shared).unwrap();
    daemon.lock().unwrap().up().unwrap();
    let kernel = Kernel::start(ends);
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, sock2) = (stop.clone(), socket.clone());
    let access = Access {
        uid: k5net_io::process::euid(),
        peer_uid: |s| k5net_io::process::peer_uid(s),
    };
    let serve = std::thread::spawn(move || {
        if sigterm {
            let mut sig = k5net_io::process::Signals::install(&[
                k5net_io::process::SIGTERM,
                k5net_io::process::SIGINT,
            ])
            .unwrap();
            control::serve(daemon, listener, &sock2, access, Some(&mut sig), &s2)
        } else {
            control::serve(daemon, listener, &sock2, access, None, &s2)
        }
    });
    Running {
        serve: Some(serve),
        kernel,
        stop,
        socket,
        opened,
        _metrics: metrics,
    }
}

/// The payload sent both ways for the log search: no line may hold it.
const PAYLOAD: &[u8] = b"k5net-log-audit-payload-7f3a";

/// A stranger's INIT to `a`: a key `a` does not know, on `a`'s network, that knows `a`.
fn stranger_init(a: &Machine) -> Vec<Vec<u8>> {
    let p = RustCrypto;
    let me = Identity {
        peer_id: [0x5c; 16],
        network_id: [0x07; 32],
        static_secret: Zeroizing::new([0x5a; 32]),
        kem: p.kem_keygen(&[0x5b; 64]),
        hub: false,
    };
    let mut entropy = k5net_daemon::random::Drawn(k5net_daemon::random::OsRandom);
    let mut ep = Endpoint::new(&p, me, EndpointConfig::default(), OpenGate, &mut entropy, 0);
    ep.set_member(
        Member::new(
            a.key.peer_id,
            a.key.static_public(&p),
            Box::new(a.key.kem(&p).ek),
        ),
        KeyStore::default(),
    );
    let mut out = Output::default();
    ep.connect(&p, &a.key.peer_id, 0, &mut entropy, &mut out)
        .expect("the stranger's handshake starts");
    let sent: Vec<Vec<u8>> = out
        .send
        .into_iter()
        .filter(|d| d.to == To::Peer(a.key.peer_id))
        .map(|d| d.bytes)
        .collect();
    assert!(!sent.is_empty(), "the stranger's INIT");
    sent
}

/// Everything the commands printed, for the key-material search.
static PRINTED: Mutex<String> = Mutex::new(String::new());

/// Runs a command line against a socket: (exit code, stdout, stderr).
fn ctl(socket: &Path, line: &str) -> (i32, String, String) {
    let mut args = vec!["--socket".to_string(), socket.display().to_string()];
    args.extend(line.split_whitespace().map(String::from));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = k5net_ctl::cli::run(&args, &mut out, &mut err);
    let (o, e) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    );
    let mut p = PRINTED.lock().unwrap();
    p.push_str(&o);
    p.push_str(&e);
    (code, o, e)
}

fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let t0 = Instant::now();
    while !f() {
        assert!(
            t0.elapsed() < Duration::from_secs(secs),
            "{what}: not after {secs} s"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn http_get(port: u16, path: &str) -> String {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(c, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let mut s = String::new();
    c.read_to_string(&mut s).unwrap();
    PRINTED.lock().unwrap().push_str(&s);
    s
}

fn normal(socket: &Path) -> bool {
    let (code, out, _) = ctl(socket, "status --json");
    code == 0 && out.contains(r#""session":"normal""#) && out.contains(r#""state":"validated""#)
}

/// Each secret as the forms it could be printed in.
fn forms(secret: &[u8]) -> Vec<String> {
    let h = hex::encode(secret);
    vec![h.clone(), h.to_uppercase(), h[..32].to_string()]
}

#[test]
fn two_daemons_through_the_control_socket() {
    log::set_level(k5net_daemon::config::Level::Debug);
    log::capture(true);
    let a = Machine::new("a", true);
    let b = Machine::new("b", false);
    let mut ra = start(&a, &b, true);
    let mut rb = start(&b, &a, false);
    let b_id = hex::encode(&b.key.peer_id);
    let b_short = &b_id[..8];

    // Up at start: both reach a normal session and a path in use.
    wait_for("A's normal session", 30, || normal(&ra.socket));
    wait_for("B's normal session", 30, || normal(&rb.socket));
    let (code, out, _) = ctl(&ra.socket, "up");
    assert_eq!(code, 0);
    assert!(out.contains("already up on mem0"), "{out}");

    // The pair keys are kept beside the static key: each key file, version 2,
    // holds the other's current pair key once the first exchange committed.
    let a_id = hex::encode(&a.key.peer_id);
    for (m, other) in [(&a, &b_id), (&b, &a_id)] {
        wait_for("the pair key in the key file", 10, || {
            std::fs::read_to_string(keyfile::path(&m.dir.join("state"))).is_ok_and(|t| {
                t.starts_with("k5net-key 3\n") && t.contains(&format!("pair {other} current "))
            })
        });
    }

    // A handshake started by hand (K5P §9.1, draft 40): counted in status. It is refused
    // while a handshake with the peer is under way (the one §8.5 asks for when the first
    // exchange commits may still be), so it is asked again until one starts.
    let t0 = Instant::now();
    loop {
        let (code, out, err) = ctl(&ra.socket, &format!("connect {b_short}"));
        if code == 0 {
            assert!(out.contains("started"), "{out}");
            break;
        }
        assert!(
            code == 1 && err.contains("already under way"),
            "connect: {code} {out} {err}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "a handshake was under way for 10 s"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let (code, out, _) = ctl(&ra.socket, &format!("connect {b_short} --json"));
    assert!(
        (code == 0 && out.contains(r#""ok":true"#))
            || (code == 1 && out.contains("already under way")),
        "{code} {out}"
    );
    wait_for("A's normal session after the start by hand", 30, || {
        normal(&ra.socket)
    });
    let (code, out, _) = ctl(&ra.socket, "status --json");
    assert_eq!(code, 0);
    assert!(
        out.contains(r#""hand_given_starts":1"#) || out.contains(r#""hand_given_starts":2"#),
        "{out}"
    );
    // K5P draft 66 (job 72, item 11): k5-p's count of index draws that found every
    // index in use is in status, and with none, no alarm; doctor says the same.
    assert!(out.contains(r#""randomness_broken":0"#), "{out}");
    assert!(!out.contains("randomness_alarm"), "{out}");
    // K5P §8.6: a pair whose tags verify shows no pair-key alarm.
    assert!(out.contains(r#""pair_key_alarms":[]"#), "{out}");
    let (_, doc, _) = ctl(&ra.socket, "doctor");
    assert!(
        doc.contains("no handshake found every index it drew already in use"),
        "{doc}"
    );

    // Data crosses: A's kernel sends a UDP packet to B's address.
    let pkt = udp_packet([198, 18, 0, 1], [198, 18, 0, 2], b"over the tunnel");
    ra.kernel.send(&pkt);
    let t0 = Instant::now();
    while !rb.kernel.got.lock().unwrap().iter().any(|p| p == &pkt) {
        if t0.elapsed() > Duration::from_secs(10) {
            let (_, sa, _) = ctl(&ra.socket, "status --all --json");
            let (_, sb, _) = ctl(&rb.socket, "status --all --json");
            let got = rb.kernel.got.lock().unwrap().len();
            let lines = log::take();
            panic!(
                "the packet never reached B's kernel ({got} other packets did)\nA: {sa}\nB: {sb}\nA metrics: {}\nlog: {}",
                http_get(a.metrics, "/metrics"),
                lines.join("\n")
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // The marked payload, both ways: no line may hold it (docs/logging.md).
    for (from, to, src, dst) in [
        (&ra, &rb, [198, 18, 0, 1], [198, 18, 0, 2]),
        (&rb, &ra, [198, 18, 0, 2], [198, 18, 0, 1]),
    ] {
        let pkt = udp_packet(src, dst, PAYLOAD);
        from.kernel.send(&pkt);
        wait_for("the marked payload", 10, || {
            to.kernel.got.lock().unwrap().iter().any(|p| p == &pkt)
        });
    }

    // A stranger's handshake: a key that is not A's peer sends A an INIT. A refuses it
    // (counted as dropped, never answered); no line may hold the stranger's address.
    let dropped = || {
        let m = http_get(a.metrics, "/metrics");
        m.lines()
            .find_map(|l| l.strip_prefix("k5net_dropped_datagrams_total "))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or_else(|| panic!("no k5net_dropped_datagrams_total: {m}"))
    };
    let before = dropped();
    let stranger = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let stranger_at = stranger.local_addr().unwrap();
    for init in stranger_init(&a) {
        stranger.send_to(&init, ("127.0.0.1", a.port)).unwrap();
    }
    wait_for("A to drop the stranger's INIT", 10, || dropped() > before);
    stranger
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut buf = [0u8; 2048];
    assert!(
        stranger.recv_from(&mut buf).is_err(),
        "A answered a stranger's INIT"
    );

    // Status, human and JSON.
    let (code, out, _) = ctl(&ra.socket, "status");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(&format!("peer {b_id}")), "{out}");
    assert!(
        out.contains("session normal") && out.contains("path in use"),
        "{out}"
    );
    // What is true of the peer's roster now: a static peer, no control plane; and what
    // is not reported yet named as such. No line waits for a "phase 3".
    assert!(
        out.contains("roster: a static peer: this daemon has no control plane"),
        "{out}"
    );
    assert!(
        out.contains("not reported yet: version, pending signer replacement"),
        "{out}"
    );
    assert!(!out.contains("phase 3"), "{out}");
    assert!(
        out.contains("(paces on the evidence)"),
        "the pacer's mode, the default: {out}"
    );
    let (code, out, _) = ctl(&ra.socket, "status --all --json");
    assert_eq!(code, 0);
    assert!(
        out.contains(r#""roster":{"admitted":false,"static":true}"#)
            && out.contains(r#""not_reported":["version","pending signer replacement"]"#)
            && !out.contains("phase_3"),
        "{out}"
    );
    assert!(
        out.starts_with(r#"{"ok":true,"up":true"#) && out.contains(r#""counters":"#),
        "{out}"
    );
    assert!(
        out.contains(r#""enabled":true"#) && out.contains(r#""log":["#),
        "the pacer's detail, pacing on by default: {out}"
    );

    // The pacer's setting, for measurement (this build has the development feature): every
    // lane takes it within 100 ms; a bad setting is refused; doctor shows the mode.
    let (code, out, _) = ctl(&ra.socket, "doctor");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("paces on the evidence"), "{out}");
    let (code, out, _) = ctl(&ra.socket, "dev-pacing off --json");
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out.trim(),
        r#"{"ok":true,"enabled":false,"bucket_us":4000}"#
    );
    let t0 = Instant::now();
    loop {
        let (_, out, _) = ctl(&ra.socket, "status --all --json");
        if out.contains(r#""enabled":false"#) {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(5), "never taken: {out}");
        std::thread::sleep(Duration::from_millis(20));
    }
    let (_, out, _) = ctl(&ra.socket, "status");
    assert!(
        out.contains("(evidence logged, nothing held back)"),
        "{out}"
    );
    let (code, out, _) = ctl(&ra.socket, "dev-pacing on:4 --json");
    assert_eq!(code, 0, "{out}");
    assert_eq!(out.trim(), r#"{"ok":true,"enabled":true,"bucket_us":4000}"#);
    let t0 = Instant::now();
    loop {
        let (_, out, _) = ctl(&ra.socket, "status --all --json");
        if out.contains(r#""enabled":true"#) {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(5), "never taken: {out}");
        std::thread::sleep(Duration::from_millis(20));
    }
    let (_, out, _) = ctl(&ra.socket, "status");
    assert!(out.contains("(paces on the evidence)"), "{out}");
    let (_, out, _) = ctl(&ra.socket, "doctor");
    assert!(
        out.contains("paces on the evidence (bucket 4000 us)"),
        "{out}"
    );
    let (code, _, err) = ctl(&ra.socket, "dev-pacing on:99");
    assert_eq!(code, 1);
    assert!(err.contains("1 to 50 ms"), "{err}");
    let (code, _, _) = ctl(&ra.socket, "dev-pacing off");
    assert_eq!(code, 0);

    // Ping over the tunnel: B's kernel answers each echo.
    let (code, out, err) = ctl(&ra.socket, &format!("ping {b_short} --count 3"));
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(
        out.matches(" ms (on the path in use, answered by the peer's daemon)")
            .count(),
        3,
        "{out}"
    );
    assert!(out.contains("each path, by its own probes"), "{out}");
    assert_eq!(
        rb.kernel.echoes.load(Ordering::Relaxed),
        0,
        "B's daemon answered, not its kernel"
    );
    let (code, out, _) = ctl(&ra.socket, "ping 2001:2:0:5::2 --count 2 --json");
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains(r#""rtt_ms":"#) && !out.contains(r#""rtt_ms":null"#),
        "{out}"
    );
    let (code, _, err) = ctl(&ra.socket, "ping 198.18.0.77");
    assert_eq!(code, 1);
    assert!(err.contains("no peer has the address 198.18.0.77"), "{err}");

    // Doctor: no failing check on a stand-in interface.
    let (code, out, _) = ctl(&ra.socket, "doctor");
    assert_eq!(code, 0, "{out}");
    for want in [
        "daemon",
        "key file",
        "unit",
        "tunnel",
        "interface",
        "metrics",
        "names block",
        "roster",
        "pacing",
        // Static peers have no rules: not enforced, said so (a warning, not a failure).
        "access rules",
    ] {
        assert!(out.contains(want), "doctor lacks {want}: {out}");
    }
    assert!(!out.contains("phase 3"), "{out}");
    assert!(
        out.contains("a development build with static peers: no roster"),
        "{out}"
    );
    let (code, out, _) = ctl(&ra.socket, "doctor --json");
    assert_eq!(code, 0);
    assert!(out.starts_with(r#"{"ok":true,"checks":["#), "{out}");

    // Trace: while A's kernel keeps sending, the trace shows transport packets, never
    // their content.
    let flood_stop = Arc::new(AtomicBool::new(false));
    let fs2 = flood_stop.clone();
    let ends = ra.kernel.ends.clone();
    let flood = std::thread::spawn(move || {
        let pkt = udp_packet([198, 18, 0, 1], [198, 18, 0, 2], &[0x5a; 100]);
        let mut w = vec![0u8; VNET_HDR_LEN];
        w.extend_from_slice(&pkt);
        while !fs2.load(Ordering::Relaxed) {
            let _ = ends.lock().unwrap()[0].send(&w);
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let (code, out, _) = ctl(&ra.socket, &format!("trace {b_short} --seconds 2"));
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("out lane0 transport") && out.contains("class=ip"),
        "{out}"
    );
    assert!(out.contains("queue="), "{out}");
    assert!(
        out.lines().last().unwrap().contains("packet(s) shown"),
        "{out}"
    );
    let (code, out, _) = ctl(&ra.socket, &format!("trace {b_short} --seconds 1 --json"));
    assert_eq!(code, 0);
    assert!(out.contains(r#""type":"transport""#), "{out}");
    flood_stop.store(true, Ordering::Relaxed);
    flood.join().unwrap();

    // Metrics over HTTP, localhost.
    let m = http_get(a.metrics, "/metrics");
    assert!(m.starts_with("HTTP/1.1 200 OK"), "{m}");
    assert!(m.contains("\nk5net_up 1\n"), "{m}");
    assert!(
        m.contains(&format!("k5net_peer_tx_bytes_total{{peer=\"{b_id}\"}}")),
        "{m}"
    );
    assert!(m.contains("k5net_path_srtt_seconds{"), "{m}");
    assert!(http_get(a.metrics, "/").starts_with("HTTP/1.1 404"));

    // Down, then up again.
    let (code, out, _) = ctl(&ra.socket, "down");
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("down: 1 lane(s) stopped"), "{out}");
    let (code, out, _) = ctl(&ra.socket, "status");
    assert_eq!(code, 0);
    assert!(out.starts_with("down."), "{out}");
    assert!(http_get(a.metrics, "/metrics").contains("\nk5net_up 0\n"));
    let (code, _, err) = ctl(&ra.socket, &format!("ping {b_short}"));
    assert_eq!(code, 1);
    assert!(err.contains("the tunnel is down: run `k5net up`"), "{err}");
    let (code, out, _) = ctl(&ra.socket, "down --json");
    assert_eq!((code, out.trim()), (0, r#"{"ok":true,"changed":false}"#));
    // A comes back up while B still holds the old session: A kept its pair keys,
    // so its first handshake names the stored key and is normal at once,
    // rather than restricted until B's old session ends (REJECT_AFTER, K5P §8.4).
    let (code, out, _) = ctl(&ra.socket, "up");
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("up: mem0 with 1 lane(s)"), "{out}");
    assert_eq!(
        ra.opened.load(Ordering::Relaxed),
        2,
        "the interface opened again"
    );
    wait_for("A's normal session again", 30, || normal(&ra.socket));
    wait_for("B's normal session again", 30, || normal(&rb.socket));

    // `add` is not the socket's: refused there, naming the k5net program's issuer's tool.
    // And the tool itself, on this machine of static peers with no control plane: it
    // needs a network, and says so; nothing is written.
    let (code, _, err) = ctl(&ra.socket, "add box");
    assert_eq!(code, 2);
    assert!(err.contains("k5net add <name> --token"), "{err}");
    let conf = a.dir.join("k5net.conf").display().to_string();
    let token = a.dir.join("no-token").display().to_string();
    let network = a.dir.join("network.conf").display().to_string();
    let words = [
        "add",
        "box",
        "--token",
        &token,
        "--network",
        &network,
        "--config",
        &conf,
        "--out",
    ];
    let mut args: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
    args.push(a.dir.display().to_string());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = k5net_daemon::tools::main(&args, &mut out, &mut err).expect("a tool");
    let err = String::from_utf8(err).unwrap();
    assert_eq!(code, 1, "{err}");
    assert!(
        err.contains("is in no network yet") && err.contains("needs one"),
        "{err}"
    );
    assert!(out.is_empty(), "nothing shown");
    assert!(!a.dir.join("box.code").exists(), "nothing written");
    // `join` is built (job 62): a daemon of static peers has no control plane, and says
    // so; nothing is joined. The line goes in a file only its owner can read.
    let line = "k5n1:0123456789ABCDEFGHJK@198.18.0.9:5000/aaaa/bbbb";
    let line_file = std::env::temp_dir().join(format!("k5net-join-line-{}", std::process::id()));
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::remove_file(&line_file);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&line_file)
            .unwrap();
        f.write_all(line.as_bytes()).unwrap();
    }
    let (code, _, err) = ctl(&ra.socket, &format!("join {}", line_file.display()));
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("has no control plane"), "{err}");
    let _ = std::fs::remove_file(&line_file);
    // The line itself as an argument is refused before anything is sent.
    let (code, _, err) = ctl(&ra.socket, &format!("join {line}"));
    assert_eq!(code, 2, "{err}");
    assert!(err.contains(k5net_ctl::cli::JOIN_LINE_REFUSED), "{err}");

    // SIGTERM to this process: A's daemon (the one with the signal pipe) stops.
    let st = std::process::Command::new("kill")
        .args(["-TERM", &std::process::id().to_string()])
        .status()
        .unwrap();
    assert!(st.success());
    let (ended, report) = ra.serve.take().unwrap().join().unwrap().unwrap();
    assert_eq!(ended, Ended::Signal(k5net_io::process::SIGTERM));
    let report = report.expect("it was up");
    assert_eq!(report.lanes, 1);
    assert!(report.left.is_empty(), "{report:?}");
    assert!(!ra.socket.exists(), "the socket is removed");
    let (code, _, err) = ctl(&ra.socket, "status");
    assert_eq!(code, 4);
    assert!(err.contains("no daemon is listening"), "{err}");

    // B by its stop flag.
    rb.stop.store(true, Ordering::Relaxed);
    let (ended, report) = rb.serve.take().unwrap().join().unwrap().unwrap();
    assert_eq!(ended, Ended::Stopped);
    assert!(report.unwrap().left.is_empty());
    assert!(!rb.socket.exists());

    // No key material anywhere: the captured log, every answer, the metrics.
    let lines = log::take();
    log::capture(false);
    assert!(
        lines.iter().any(|l| l.contains("event=tunnel-up")),
        "logging was on"
    );
    assert!(lines.iter().any(|l| l.contains("level=debug")), "at debug");
    let mut all = lines.join("\n");
    all.push_str(&PRINTED.lock().unwrap());
    let p = RustCrypto;
    let mut secrets: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, m, other) in [("a", &a, &b), ("b", &b, &a)] {
        secrets.push((
            format!("{name} static secret"),
            m.key.static_secret.to_vec(),
        ));
        secrets.push((format!("{name} ML-KEM seed"), m.key.kem_seed.to_vec()));
        secrets.push((
            format!("{name} ML-KEM decapsulation key"),
            m.key.kem(&p).dk[..64].to_vec(),
        ));
        let dh = p
            .dh(&m.key.static_secret, &other.key.static_public(&p))
            .unwrap();
        secrets.push((format!("{name} static-static X25519 secret"), dh.to_vec()));
        let file = std::fs::read(keyfile::path(&m.dir.join("state"))).unwrap();
        let text = String::from_utf8(file).unwrap();
        for l in text.lines().skip(2) {
            secrets.push((format!("{name} key file line"), l.as_bytes().to_vec()));
        }
    }
    let mut searched = 0;
    for (what, s) in &secrets {
        if what.ends_with("key file line") {
            assert!(!all.contains(&*String::from_utf8_lossy(s)), "{what} found");
            searched += 1;
            continue;
        }
        for f in forms(s) {
            assert!(!all.contains(&f), "{what} found in the logs or answers");
            searched += 1;
        }
        assert!(
            !all.as_bytes().windows(s.len()).any(|w| w == &s[..]),
            "{what} found raw"
        );
    }
    eprintln!(
        "key-material search: {} secrets in {searched} forms, {} log lines and {} bytes searched, none found",
        secrets.len(),
        lines.len(),
        all.len()
    );

    // No inner address, no payload byte, no stranger's address in any line (the answers
    // are not searched: `status` shows the peers' addresses to root on purpose).
    let log_text = lines.join("\n");
    let mut forbidden: Vec<(String, String)> = Vec::new();
    for m in [&a, &b] {
        let v4: std::net::Ipv4Addr = m.inner4.parse().unwrap();
        let v6: std::net::Ipv6Addr = m.inner6.parse().unwrap();
        forbidden.push(("an inner address".into(), v4.to_string()));
        forbidden.push(("an inner address".into(), v6.to_string()));
        forbidden.push(("an inner address".into(), format!("{:?}", v4.octets())));
        forbidden.push(("an inner address".into(), hex::encode(&v4.octets())));
        forbidden.push(("an inner address".into(), hex::encode(&v6.octets())));
    }
    forbidden.push((
        "the payload".into(),
        String::from_utf8_lossy(PAYLOAD).into(),
    ));
    forbidden.push(("the payload".into(), hex::encode(PAYLOAD)));
    forbidden.push(("the payload".into(), format!("{:?}", &PAYLOAD[..8])));
    forbidden.push(("the first payload".into(), "over the tunnel".into()));
    forbidden.push(("the stranger's address".into(), stranger_at.to_string()));
    for (what, f) in &forbidden {
        if let Some(l) = lines.iter().find(|l| l.contains(f.as_str())) {
            panic!("{what} ({f}) in the log: {l}");
        }
    }
    assert!(
        !log_text
            .as_bytes()
            .windows(PAYLOAD.len())
            .any(|w| w == PAYLOAD),
        "the payload raw"
    );
    eprintln!(
        "log search: {} forms of the inner addresses, the payloads and the stranger's address, \
         in {} lines; none found",
        forbidden.len(),
        lines.len()
    );
    for m in [&a, &b] {
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}

/// A connection whose peer is not the allowed user is refused, with what to do. The
/// seam reads a faked user id (1000) for the peer, as compute jobs can't change user.
#[test]
fn a_non_root_peer_is_refused() {
    let m = Machine::new("c", true);
    let other = Machine::new("d", false);
    let cfg = m.config(&other);
    let socket = cfg.socket.clone();
    let key = keyfile::load_or_create(&cfg.state_dir).unwrap();
    let device = MemDevice {
        kernel_ends: Arc::new(Mutex::new(Vec::new())),
        opened: Arc::new(AtomicU64::new(0)),
    };
    let daemon = Arc::new(Mutex::new(Daemon::new(cfg, key, Vec::new(), device)));
    let listener = control::bind_socket(&socket).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, sock2) = (stop.clone(), socket.clone());
    let access = Access {
        uid: 0,
        peer_uid: |_| Ok(1000),
    };
    let t = std::thread::spawn(move || control::serve(daemon, listener, &sock2, access, None, &s2));
    for line in ["status", "up", "down --json"] {
        let (code, out, err) = ctl(&socket, line);
        assert_eq!(code, 3, "{line}: {out}{err}");
        assert!(
            format!("{out}{err}")
                .contains("refused: the control socket is root's. Run this as root"),
            "{line}: {out}{err}"
        );
    }
    // The real seam reads this process's own user for a socket pair: not 1000, unless
    // the test runs as user 1000, which is then what both say.
    let (x, _y) = UnixStream::pair().unwrap();
    assert_eq!(
        k5net_io::process::peer_uid(&x).unwrap(),
        k5net_io::process::euid()
    );
    // A second daemon on the same socket is refused while the first answers.
    let e = control::bind_socket(&socket).err().unwrap();
    assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
    stop.store(true, Ordering::Relaxed);
    let (ended, report) = t.join().unwrap().unwrap();
    assert_eq!((ended, report), (Ended::Stopped, None));
    // A malformed frame and a request of another version get "bad request".
    let _ = std::fs::remove_dir_all(&m.dir);
    let _ = std::fs::remove_dir_all(&other.dir);
}

/// The refusal reaches the caller whatever the timing (under a gate's load a
/// non-root caller sometimes got "Broken pipe" in place of the refusal). Deterministic
/// first: a caller that writes its request only after the daemon has answered and would
/// have closed (300 ms) still writes it whole and reads the refusal; then a stress of 210
/// `k5net-ctl` calls from 3 threads at once, each of which must print the refusal and
/// exit 3.
#[test]
fn a_non_root_peer_always_reads_its_refusal() {
    let m = Machine::new("e", true);
    let other = Machine::new("f", false);
    let cfg = m.config(&other);
    let socket = cfg.socket.clone();
    let key = keyfile::load_or_create(&cfg.state_dir).unwrap();
    let device = MemDevice {
        kernel_ends: Arc::new(Mutex::new(Vec::new())),
        opened: Arc::new(AtomicU64::new(0)),
    };
    let daemon = Arc::new(Mutex::new(Daemon::new(cfg, key, Vec::new(), device)));
    let listener = control::bind_socket(&socket).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, sock2) = (stop.clone(), socket.clone());
    let access = Access {
        uid: 0,
        peer_uid: |_| Ok(1000),
    };
    let t = std::thread::spawn(move || control::serve(daemon, listener, &sock2, access, None, &s2));
    let refusal = "refused: the control socket is root's. Run this as root";

    // A late writer: the daemon answered at once; the request comes 300 ms later.
    let req = k5net_ctl::local::Request {
        command: k5net_ctl::local::Command::Status,
        json: false,
        all: false,
        param: 0,
        arg: String::new(),
    }
    .encode();
    for _ in 0..3 {
        let mut c = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        k5net_ctl::local::write_frame(&mut c, &req)
            .expect("the request is written whole after the refusal (no EPIPE)");
        let body = k5net_ctl::local::read_frame(&mut c, k5net_ctl::local::MAX_RESPONSE)
            .expect("a frame")
            .expect("the refusal, not the end of the stream");
        let r = k5net_ctl::local::Response::decode(&body).expect("a response");
        assert_eq!(r.kind, k5net_ctl::local::Kind::Refused);
        assert!(r.text.contains(refusal), "{}", r.text);
    }

    // The stress: 3 callers at once (the daemon serves 8 connections at a time; more
    // would meet "busy"), 70 calls each.
    let failures: Vec<String> = (0..3)
        .map(|_| {
            let socket = socket.clone();
            std::thread::spawn(move || {
                let mut bad = Vec::new();
                for i in 0..70 {
                    let line = ["status", "up", "down --json", "doctor"][i % 4];
                    let mut args = vec!["--socket".to_string(), socket.display().to_string()];
                    args.extend(line.split_whitespace().map(String::from));
                    let (mut out, mut err) = (Vec::new(), Vec::new());
                    let code = k5net_ctl::cli::run(&args, &mut out, &mut err);
                    let text = format!(
                        "{}{}",
                        String::from_utf8_lossy(&out),
                        String::from_utf8_lossy(&err)
                    );
                    if code != 3 || !text.contains(refusal) {
                        bad.push(format!("{line}: exit {code}: {text}"));
                    }
                }
                bad
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    assert!(
        failures.is_empty(),
        "{} of 210: {failures:#?}",
        failures.len()
    );
    stop.store(true, Ordering::Relaxed);
    let (ended, report) = t.join().unwrap().unwrap();
    assert_eq!((ended, report), (Ended::Stopped, None));
    let _ = std::fs::remove_dir_all(&m.dir);
    let _ = std::fs::remove_dir_all(&other.dir);
}

/// The control socket's directory must be this user's own.
#[test]
fn a_socket_directory_of_another_user_is_refused() {
    if k5net_io::process::euid() == 0 {
        // As root every directory may be chowned; /tmp itself is root's then, so take a
        // directory root doesn't own.
        let d = scratch("own");
        std::os::unix::fs::chown(&d, Some(1), None).unwrap();
        let e = control::bind_socket(&d.join("s")).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        let _ = std::fs::remove_dir_all(&d);
    } else {
        // `/` is root's.
        let e = control::bind_socket(Path::new("/k5net-test.sock"))
            .err()
            .unwrap();
        assert!(e.kind() == io::ErrorKind::PermissionDenied, "{e:?}");
    }
}

/// What a request of another version and a malformed frame get.
#[test]
fn malformed_requests_get_bad_request() {
    let m = Machine::new("e", true);
    let other = Machine::new("f", false);
    let cfg = m.config(&other);
    let socket = cfg.socket.clone();
    let key = keyfile::load_or_create(&cfg.state_dir).unwrap();
    let device = MemDevice {
        kernel_ends: Arc::new(Mutex::new(Vec::new())),
        opened: Arc::new(AtomicU64::new(0)),
    };
    let daemon = Arc::new(Mutex::new(Daemon::new(cfg, key, Vec::new(), device)));
    let listener = control::bind_socket(&socket).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, sock2) = (stop.clone(), socket.clone());
    let access = Access {
        uid: k5net_io::process::euid(),
        peer_uid: |s| k5net_io::process::peer_uid(s),
    };
    let t = std::thread::spawn(move || control::serve(daemon, listener, &sock2, access, None, &s2));
    use k5net_ctl::local::{self, Kind, Response};
    for body in [
        vec![9u8, 3, 0, 0, 0, 0, 0],
        vec![1u8, 3, 0x80, 0, 0, 0, 0],
        vec![1u8],
    ] {
        let mut s = UnixStream::connect(&socket).unwrap();
        local::write_frame(&mut s, &body).unwrap();
        let r = Response::decode(
            &local::read_frame(&mut s, local::MAX_RESPONSE)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(r.kind, Kind::BadRequest, "{body:?}: {r:?}");
    }
    // A frame longer than a request may be (version 2's bound: 256 KiB of body and its
    // header), refused before it is read.
    let mut s = UnixStream::connect(&socket).unwrap();
    s.write_all(&(local::MAX_REQUEST_V2 as u32 + 1).to_be_bytes())
        .unwrap();
    let r = Response::decode(
        &local::read_frame(&mut s, local::MAX_RESPONSE)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(r.kind, Kind::BadRequest);
    // Status of a daemon that is down is not a failure.
    let (code, out, _) = ctl(&socket, "status --json");
    assert_eq!(code, 0);
    assert!(out.contains(r#""up":false"#), "{out}");
    let (code, out, _) = ctl(&socket, "doctor");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("warn  tunnel"), "{out}");
    stop.store(true, Ordering::Relaxed);
    t.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&m.dir);
    let _ = std::fs::remove_dir_all(&other.dir);
}

// ---------------------------------------------------------------------------------------
// The control plane: a fake node on the daemon's control thread, reached through the
// socket's version 2 (and version 1, unchanged).

mod control_plane {
    use super::*;
    use k5net_ctl::local::{
        self, Body, Command as Cmd, Confirm, Kind, MAX_BODY, MAX_FILE, Request2, Response,
    };
    use k5net_daemon::keyfile::PairKeys;
    use k5net_daemon::node::run::describe_input;
    use k5net_daemon::node::{
        Alarm, Answer, Command, ControlNode, DiskAction, DiskFinding, Effect, FileId, FreshBytes,
        Input, Key, Lease, Now, PeerRecord, WriteId,
    };
    use k5p_crypto::Zeroizing;

    type Script = Box<dyn FnMut(&Input<'_>) -> Vec<Effect> + Send>;

    struct ScriptNode {
        log: Arc<Mutex<Vec<String>>>,
        script: Script,
    }

    impl ControlNode for ScriptNode {
        fn handle<P: Provider>(&mut self, _p: &P, _now: Now, input: Input<'_>) -> Vec<Effect> {
            self.log
                .lock()
                .unwrap()
                .push(describe_input(&input, false, None));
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

    struct WithNode {
        daemon: Arc<Mutex<Daemon<MemDevice>>>,
        socket: PathBuf,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<super::Served>>,
        log: Arc<Mutex<Vec<String>>>,
    }

    fn serve(m: &Machine, other: &Machine, script: Script) -> WithNode {
        let cfg = m.config(other);
        let socket = cfg.socket.clone();
        let key = keyfile::load_or_create(&cfg.state_dir).unwrap();
        let me = key.peer_id;
        let device = MemDevice {
            kernel_ends: Arc::new(Mutex::new(Vec::new())),
            opened: Arc::new(AtomicU64::new(0)),
        };
        let log: Arc<Mutex<Vec<String>>> = Arc::default();
        let node = ScriptNode {
            log: Arc::clone(&log),
            script,
        };
        let daemon = Arc::new(Mutex::new(
            Daemon::with_control(cfg, key, me, Vec::new(), device, node, false).unwrap(),
        ));
        let listener = control::bind_socket(&socket).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (d2, s2, sock2) = (Arc::clone(&daemon), stop.clone(), socket.clone());
        let access = Access {
            uid: k5net_io::process::euid(),
            peer_uid: |s| k5net_io::process::peer_uid(s),
        };
        let thread =
            std::thread::spawn(move || control::serve(d2, listener, &sock2, access, None, &s2));
        WithNode {
            daemon,
            socket,
            stop,
            thread: Some(thread),
            log,
        }
    }

    impl WithNode {
        fn end(mut self) -> (Ended, Option<DownReport>) {
            self.stop.store(true, Ordering::Relaxed);
            self.thread.take().unwrap().join().unwrap().unwrap()
        }
    }

    fn raw(socket: &Path, body: &[u8]) -> Response {
        let mut s = UnixStream::connect(socket).unwrap();
        local::write_frame(&mut s, body).unwrap();
        Response::decode(
            &local::read_frame(&mut s, local::MAX_RESPONSE)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    }

    fn req2(command: Cmd, param: u16, confirm: Option<Confirm>, body: Body) -> Request2 {
        Request2 {
            command,
            json: false,
            all: false,
            param,
            arg: String::new(),
            confirm,
            body,
        }
    }

    /// Version 2: a body at 256 KiB reaches the node and one over is refused; a file at
    /// the bound (16 MiB of entry in its container) is read and one byte more refused; a
    /// stale confirmation is the node's refusal, carried; an export's file is written
    /// new and never over another; version 1's commands keep working, with the node's
    /// view in their status.
    #[test]
    fn version_2_commands_reach_the_node_and_version_1_still_works() {
        let m = Machine::new("v2a", true);
        let other = Machine::new("v2b", false);
        let sv = serve(
            &m,
            &other,
            Box::new(|i| match *i {
                Input::Command {
                    id,
                    cmd: Command::TimeSettle { confirm },
                } => {
                    let answer = match confirm {
                        None => Answer::Done("heartbeat issued 7; est would come down 3 s".into()),
                        Some(7) => Answer::Done("settled".into()),
                        Some(n) => {
                            Answer::Refused(format!("{n} is no longer the heartbeat shown (7 is)"))
                        }
                    };
                    vec![Effect::Answer { id, answer }]
                }
                Input::Command {
                    id,
                    cmd: Command::Publish { ctype, body },
                } => vec![Effect::Answer {
                    id,
                    answer: Answer::Done(format!("ctype {ctype} {} bytes", body.len())),
                }],
                Input::Imported { id, messages } => vec![Effect::Answer {
                    id,
                    answer: Answer::Done(format!(
                        "imported {} messages, {} bytes",
                        messages.len(),
                        messages.iter().map(|m| m.body.len()).sum::<usize>()
                    )),
                }],
                Input::Command {
                    id,
                    cmd: Command::Export { kind, id: oid },
                } => vec![Effect::Answer {
                    id,
                    answer: Answer::File {
                        bytes: vec![0xEE; 300_000],
                        text: format!("{kind:?} {}", hex::encode(oid)),
                    },
                }],
                Input::Command {
                    id,
                    cmd: Command::Status,
                } => vec![Effect::Answer {
                    id,
                    answer: Answer::Done("node ok".into()),
                }],
                _ => Vec::new(),
            }),
        );
        let sock = sv.socket.clone();
        // 256 KiB inline: taken whole; one byte more: refused before the node sees it.
        let r = raw(
            &sock,
            &req2(Cmd::Publish, 3, None, Body::Bytes(vec![0x42; MAX_BODY])).encode(),
        );
        assert_eq!(
            (r.kind, r.text.as_str()),
            (Kind::Done, "ctype 3 262144 bytes")
        );
        let r = raw(
            &sock,
            &req2(Cmd::Publish, 3, None, Body::Bytes(vec![0x42; MAX_BODY + 1])).encode(),
        );
        assert_eq!(r.kind, Kind::BadRequest, "{r:?}");
        // A file at the bound (a 16 MiB entry's `ENTRY_BIG` and its 512 parts, each of
        // two segments: what MAX_FILE is sized for), and one byte over. The socket thread
        // joins the messages (`k5control::file::read`): the node is handed 513 messages.
        let mut messages = vec![k5control::file::Message {
            ctype: k5control::file::ENTRY_BIG,
            body: vec![0x11; 36],
        }];
        for _ in 0..512 {
            messages.push(k5control::file::Message {
                ctype: k5control::file::ENTRY_PART,
                body: vec![0x11; 37 + 32_768],
            });
        }
        let file = k5control::file::write(&messages).unwrap();
        assert_eq!(file.len(), MAX_FILE, "the file at the bound");
        let at = m.dir.join("at-the-bound");
        std::fs::write(&at, &file).unwrap();
        let (code, out, err) = ctl(&sock, &format!("import {}", at.display()));
        assert_eq!(code, 0, "{out}{err}");
        assert_eq!(
            out.trim(),
            format!("imported 513 messages, {} bytes", 36 + 512 * (37 + 32_768))
        );
        // A file that is not a container of control messages: refused on the socket
        // thread, before the node sees it.
        let bad = m.dir.join("not-a-container");
        std::fs::write(&bad, vec![0x11; 100]).unwrap();
        let r = raw(
            &sock,
            &req2(Cmd::Import, 0, None, Body::Path(bad.display().to_string())).encode(),
        );
        assert_eq!(r.kind, Kind::Failed, "{r:?}");
        assert!(
            r.text.contains("not a file of control messages"),
            "{}",
            r.text
        );
        let over = m.dir.join("over-the-bound");
        std::fs::write(&over, vec![0x11; MAX_FILE + 1]).unwrap();
        let r = raw(
            &sock,
            &req2(Cmd::Import, 0, None, Body::Path(over.display().to_string())).encode(),
        );
        assert_eq!(r.kind, Kind::Failed, "{r:?}");
        assert!(
            r.text.contains(&format!("at most {MAX_FILE}")),
            "{}",
            r.text
        );
        // Two steps: what was shown, then a confirmation of it; a stale one is refused.
        let (code, out, _) = ctl(&sock, "time settle");
        assert_eq!(
            (code, out.trim()),
            (0, "heartbeat issued 7; est would come down 3 s")
        );
        let (code, _, err) = ctl(&sock, "time settle --confirm 6");
        assert_eq!(code, 1);
        assert!(err.contains("6 is no longer the heartbeat shown"), "{err}");
        let (code, out, _) = ctl(&sock, "time settle --confirm 7");
        assert_eq!((code, out.trim()), (0, "settled"));
        // Export: a new file of mode 0600; never over one that is there.
        let to = m.dir.join("exported");
        let (code, out, err) = ctl(&sock, &format!("export entry 00ff {}", to.display()));
        assert_eq!(code, 0, "{out}{err}");
        assert!(out.contains("Entry 00ff; written to"), "{out}");
        assert_eq!(std::fs::read(&to).unwrap(), vec![0xEE; 300_000]);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&to).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let (code, _, err) = ctl(&sock, &format!("export entry 00ff {}", to.display()));
        assert_eq!(code, 1);
        assert!(err.contains("the file is made new"), "{err}");
        // Version 1, unchanged, with the node's view in status.
        let (code, out, _) = ctl(&sock, "status --json");
        assert_eq!(code, 0, "{out}");
        assert!(
            out.contains(r#""up":false"#) && out.contains(r#""node":{"ready":false"#),
            "{out}"
        );
        let (code, out, _) = ctl(&sock, "node-status");
        assert_eq!((code, out.trim()), (0, "node ok"));
        let log = sv.log.lock().unwrap().clone();
        assert!(
            log.iter().any(|l| l.starts_with("imported id=")
                && l.contains("messages=513 ctype=0x26 body=")
                && l.contains("ctype=0x27 body=<32805 bytes")),
            "{log:?}"
        );
        assert_eq!(
            log.iter().filter(|l| l.starts_with("imported id=")).count(),
            1,
            "the file that did not read never reached the node"
        );
        let _ = sv.end();
        let _ = std::fs::remove_dir_all(&m.dir);
        let _ = std::fs::remove_dir_all(&other.dir);
    }

    /// A node that stops (A10): the tunnel is taken down and kept down, and every
    /// command, `doctor` too, is answered with the alarm; the daemon stays up.
    #[test]
    fn a_stopped_node_keeps_the_tunnel_down_and_answers_with_its_alarm() {
        let m = Machine::new("stopa", true);
        let other = Machine::new("stopb", false);
        let sv = serve(
            &m,
            &other,
            Box::new(|i| match *i {
                Input::Command {
                    id,
                    cmd: Command::Status,
                } => vec![
                    Effect::Answer {
                        id,
                        answer: Answer::Done("about to stop".into()),
                    },
                    Effect::Alarm(Alarm::Disk {
                        file: FileId::State,
                        was: DiskFinding::Corrupt,
                        did: DiskAction::Stopped,
                    }),
                ],
                _ => Vec::new(),
            }),
        );
        let sock = sv.socket.clone();
        let (code, out, err) = ctl(&sock, "up");
        assert_eq!(code, 0, "{out}{err}");
        let (code, out, _) = ctl(&sock, "node-status");
        assert_eq!((code, out.trim()), (0, "about to stop"));
        wait_for("the tunnel taken down", 10, || {
            sv.daemon.lock().unwrap().live().is_none()
        });
        for line in [
            "up",
            "status",
            "node-status",
            "time settle",
            "down",
            "ping ab12",
        ] {
            let (code, out, err) = ctl(&sock, line);
            assert_eq!(code, 1, "{line}: {out}{err}");
            assert!(
                err.contains("stopped: the control plane raised \"disk: the file state was Corrupt; Stopped\""),
                "{line}: {err}"
            );
        }
        let (code, out, _) = ctl(&sock, "status --json");
        assert_eq!(code, 1);
        assert!(out.contains(r#""stopped":"disk: the file state"#), "{out}");
        let (code, _, err) = ctl(&sock, "doctor");
        assert_eq!(code, 1);
        assert!(
            err.contains("stopped:") && err.contains("warn  tunnel"),
            "{err}"
        );
        let e = sv.daemon.lock().unwrap().up().unwrap_err();
        assert!(e.contains("the control plane has stopped"), "{e}");
        let (ended, report) = sv.end();
        assert_eq!((ended, report), (Ended::Stopped, None));
        let _ = std::fs::remove_dir_all(&m.dir);
        let _ = std::fs::remove_dir_all(&other.dir);
    }

    /// Interface v2.16 through a daemon: the node says this machine's own record lists
    /// suite 1 alone (`OwnSuites(1)`) and admits a peer whose record lists suite 2
    /// alone. The two list no suite in common (K5P §4.1): `status` says so for that
    /// peer, in text and in JSON, and the endpoint lists what the node said, on each
    /// new endpoint (the mirror).
    #[test]
    fn a_peer_with_no_suite_in_common_is_shown_by_status() {
        let m = Machine::new("sua", true);
        let other = Machine::new("sub", false);
        let x = [0x33u8; 16];
        let record = PeerRecord {
            hub: false,
            role: 2,
            static_key: [0x43; 32],
            kem_key: vec![0x44; k5p_crypto::KEM_EK_LEN].into_boxed_slice(),
            suites: 2,
            v4: [198, 18, 0, 9],
            v6: [0; 16],
            hub_addr: None,
        };
        let sv = serve(
            &m,
            &other,
            Box::new(move |i| match *i {
                Input::Start { .. } => vec![
                    Effect::OwnSuites(1),
                    Effect::Admit {
                        peer: x,
                        record: record.clone(),
                        suspended: false,
                        data: Lease {
                            direct: true,
                            relayed: true,
                        },
                    },
                    Effect::Ready {
                        network_id: [7; 32],
                    },
                ],
                _ => Vec::new(),
            }),
        );
        wait_for("Ready", 10, || {
            sv.daemon.lock().unwrap().node_view().unwrap().ready
        });
        for round in 0..2 {
            sv.daemon.lock().unwrap().up().unwrap();
            let live = sv.daemon.lock().unwrap().live().unwrap();
            wait_for("the roster peer in the data loop", 10, || {
                live.observer.has_peer(&x)
            });
            assert_eq!(live.observer.suites().byte(), 1, "round {round}");
            assert_eq!(live.observer.suite_with(&x), Some(None), "round {round}");
            let (code, out, err) = ctl(&sv.socket, "status");
            assert_eq!(code, 0, "{out}{err}");
            assert!(
                out.contains(k5net_daemon::control::NO_SUITE_IN_COMMON),
                "round {round}: {out}"
            );
            let (code, out, err) = ctl(&sv.socket, "status --json");
            assert_eq!(code, 0, "{out}{err}");
            assert!(out.contains("\"suite_in_common\":false"), "{out}");
            let r = sv.daemon.lock().unwrap().down().unwrap();
            assert!(r.left.is_empty(), "round {round}: {:?}", r.left);
        }
        let (ended, _) = sv.end();
        assert_eq!(ended, Ended::Stopped);
        let _ = std::fs::remove_dir_all(&m.dir);
        let _ = std::fs::remove_dir_all(&other.dir);
    }

    /// Relay §6: a hub's numbers are configuration, and the daemon gives them to its
    /// hub. A hub's configuration file sets all five; the hub its data loop runs has each,
    /// on every `up`.
    #[test]
    fn a_hubs_relay_settings_reach_its_hub() {
        let mut m = Machine::new("rha", true);
        m.extra = "role hub\nrelay-rate 40\nrelay-depth 100000\nrelay-sets-per-peer 3\n\
                   relay-sets 7\nlink-rate 50\n"
            .to_string();
        let other = Machine::new("rhb", false);
        let sv = serve(
            &m,
            &other,
            Box::new(move |i| match *i {
                Input::Start { .. } => vec![Effect::Ready {
                    network_id: [7; 32],
                }],
                _ => Vec::new(),
            }),
        );
        wait_for("Ready", 10, || {
            sv.daemon.lock().unwrap().node_view().unwrap().ready
        });
        let want = k5net_relay::hub::Config {
            rate: 40_000_000 / 8,
            depth: 100_000,
            per_peer: 3,
            total: 7,
            link_rate: 50_000_000,
        };
        for round in 0..2 {
            sv.daemon.lock().unwrap().up().unwrap();
            let live = sv.daemon.lock().unwrap().live().unwrap();
            let v = live.observer.relay_hub_view().expect("a hub's relay");
            assert_eq!(v.config, want, "round {round}");
            let r = sv.daemon.lock().unwrap().down().unwrap();
            assert!(r.left.is_empty(), "round {round}: {:?}", r.left);
        }
        let (ended, _) = sv.end();
        assert_eq!(ended, Ended::Stopped);
        let _ = std::fs::remove_dir_all(&m.dir);
        let _ = std::fs::remove_dir_all(&other.dir);
    }

    /// `up` and `down` go through the control thread: each new endpoint is given the
    /// node's mirror (a roster peer added from its `Admit`), a `down` lets the endpoint
    /// go so the next `up` binds again, the key file is pruned at `Ready` to the admitted
    /// peers, and a stop gives the node its `Shutdown` and waits for what it writes.
    #[test]
    fn up_and_down_go_through_the_control_thread() {
        let m = Machine::new("cpa", true);
        let other = Machine::new("cpb", false);
        let (x, y) = ([0x31u8; 16], [0x32u8; 16]);
        let state = m.dir.join("state");
        let mut key = keyfile::load_or_create(&state).unwrap();
        for p in [x, y] {
            key.set_pair(
                p,
                PairKeys {
                    current: Some(Zeroizing::new([p[0]; 32])),
                    previous: None,
                },
            );
        }
        keyfile::save(&state, &key).unwrap();
        let record = PeerRecord {
            hub: false,
            role: 2,
            static_key: [0x41; 32],
            kem_key: vec![0x42; k5p_crypto::KEM_EK_LEN].into_boxed_slice(),
            suites: 1,
            v4: [198, 18, 0, 7],
            v6: [0; 16],
            hub_addr: None,
        };
        let sv = serve(
            &m,
            &other,
            Box::new(move |i| match *i {
                Input::Start { .. } => vec![
                    Effect::Admit {
                        peer: x,
                        record: record.clone(),
                        suspended: false,
                        data: Lease {
                            direct: true,
                            relayed: true,
                        },
                    },
                    Effect::Ready {
                        network_id: [7; 32],
                    },
                ],
                Input::Shutdown => vec![Effect::Write {
                    what: WriteId(1),
                    file: FileId::Top,
                    bytes: b"saved at shutdown".to_vec(),
                }],
                _ => Vec::new(),
            }),
        );
        wait_for("Ready", 10, || {
            sv.daemon.lock().unwrap().node_view().unwrap().ready
        });
        let pairs: Vec<[u8; 16]> = keyfile::load(&keyfile::path(&state))
            .unwrap()
            .pairs
            .keys()
            .copied()
            .collect();
        assert_eq!(
            pairs,
            vec![x],
            "the key file keeps the admitted peer's pair keys only"
        );
        for round in 0..2 {
            sv.daemon.lock().unwrap().up().unwrap();
            let live = sv.daemon.lock().unwrap().live().unwrap();
            wait_for("the roster peer in the data loop", 10, || {
                live.observer.has_peer(&x)
            });
            assert_eq!(live.observer.node_counts().admitted_new, 1, "round {round}");
            assert_eq!(live.observer.node_counts().admit_refused, 0);
            let r = sv.daemon.lock().unwrap().down().unwrap();
            assert!(r.left.is_empty(), "round {round}: {:?}", r.left);
        }
        let log = sv.log.clone();
        let (ended, report) = sv.end();
        assert_eq!((ended, report), (Ended::Stopped, None));
        assert!(log.lock().unwrap().iter().any(|l| l == "shutdown"));
        assert_eq!(
            std::fs::read(state.join("top")).unwrap(),
            b"saved at shutdown"
        );
        let _ = std::fs::remove_dir_all(&m.dir);
        let _ = std::fs::remove_dir_all(&other.dir);
    }
}

/// The `pair_key_alarms` array of a `status --json` answer, as text (its objects hold no
/// array).
fn pair_key_alarms(status_json: &str) -> String {
    let at = status_json
        .find(r#""pair_key_alarms":["#)
        .unwrap_or_else(|| panic!("no pair_key_alarms: {status_json}"));
    let rest = &status_json[at + r#""pair_key_alarms":["#.len()..];
    rest[..rest.find(']').expect("the array's end")].to_string()
}

/// The number after `"key":` in `text`.
fn num_after(text: &str, key: &str) -> u64 {
    let k = format!("\"{key}\":");
    let at = text
        .find(&k)
        .unwrap_or_else(|| panic!("no {key} in {text}"))
        + k.len();
    text[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap_or_else(|_| panic!("{key} in {text}"))
}

/// K5P §8.6 (draft 104, vector N102's whole-daemon side): a wrong pair-key tag puts an
/// alarm in status, JSON and text, and in the metrics. B's peer file names A with A's own
/// X25519 key and another machine's KEM key: B holds A's `S` and not its `ekS`. The
/// handshake authenticates `S` (§2) and completes restricted; the pair-key exchange's
/// `tag_O` then does not verify at the refresher R, the machine with the smaller
/// `peer_id` (§8.2), which raises the alarm naming the other, O, counted against the
/// address O's handshakes came from: the source k5-p received them from, 127.0.0.1 on
/// loopback (the address map is the path manager's alone, and the port is no part of the
/// address). Handshakes
/// are started by hand at R until four wrong tags have been counted: one alarm, not
/// four, with the count 4, and the address muted (the fourth within 60 s, §8.6). O shows
/// none.
#[test]
fn a_wrong_pair_key_tag_shows_in_status() {
    let mut a = Machine::new("tag-alarm-a", true);
    let b = Machine::new("tag-alarm-b", false);
    let other = NodeKey::generate().unwrap();
    a.kem_as_seen = Some(other.kem(&RustCrypto).ek);
    let ra = start(&a, &b, false);
    let rb = start(&b, &a, false);
    let a_is_r = a.key.peer_id < b.key.peer_id;
    let (r_run, r_m, o_run, o_m) = if a_is_r {
        (&ra, &a, &rb, &b)
    } else {
        (&rb, &b, &ra, &a)
    };
    let o_id = hex::encode(&o_m.key.peer_id);
    // Where O's datagrams come from, as k5-p sees it.
    let o_at = "127.0.0.1";
    let o_short = &o_id[..8];

    // Handshakes by hand at R until four wrong tags are counted (a start is refused while
    // one is under way, or once the address is muted: it is asked again).
    let t0 = Instant::now();
    let mut first_seen: Option<Instant> = None;
    let json = loop {
        let (code, out, _) = ctl(&r_run.socket, "status --json");
        assert_eq!(code, 0, "{out}");
        let alarms = pair_key_alarms(&out);
        if !alarms.is_empty() {
            first_seen.get_or_insert_with(Instant::now);
            if num_after(&alarms, "count") >= 4 {
                break out;
            }
        }
        assert!(
            t0.elapsed() < Duration::from_secs(90),
            "four wrong tags not counted in 90 s (R is {}): {out}",
            if a_is_r { "A" } else { "B" }
        );
        let _ = ctl(&r_run.socket, &format!("connect {o_short}"));
        std::thread::sleep(Duration::from_millis(200));
    };
    let four_in = first_seen.expect("seen").elapsed();
    assert!(
        four_in < Duration::from_secs(50),
        "the four wrong tags took {four_in:?}: more than a minute may have passed since the first"
    );

    // JSON: one alarm for O, its count, the address, muted.
    let alarms = pair_key_alarms(&json);
    assert_eq!(alarms.matches(r#""peer":"#).count(), 1, "one alarm: {json}");
    assert!(
        alarms.starts_with(&format!(r#"{{"peer":"{o_id}","count":4,"last_ms_ago":"#)),
        "{json}"
    );
    assert!(
        alarms.ends_with(&format!(r#","address":"{o_at}","muted":true}}"#)),
        "{json}"
    );

    // Text: one alarm line, naming the same.
    let (code, text, _) = ctl(&r_run.socket, "status");
    assert_eq!(code, 0, "{text}");
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.trim_start().starts_with("alarm: a wrong pair-key tag"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].starts_with(&format!(
            "alarm: a wrong pair-key tag with peer {o_id}: 4 since this alarm was raised, the last "
        )) && lines[0].contains(&format!(
            "counted against {o_at}, whose pair-key frames are being ignored (K5P §8.6)"
        )),
        "{text}"
    );

    // The metrics.
    let m = http_get(r_m.metrics, "/metrics");
    for want in [
        "k5net_pair_key_wrong_tags_total 4".to_string(),
        "k5net_pair_key_alarms 1".to_string(),
        format!("k5net_pair_key_alarm{{peer=\"{o_id}\",address=\"{o_at}\",muted=\"yes\"}} 4"),
    ] {
        assert!(m.lines().any(|l| l == want), "{want} in {m}");
    }

    // O: its tag checks are never reached (R sends no PK3 after a wrong tag), so none.
    let (_, out, _) = ctl(&o_run.socket, "status --json");
    assert_eq!(pair_key_alarms(&out), "", "{out}");
    let (_, text, _) = ctl(&o_run.socket, "status");
    assert!(!text.contains("pair-key tag"), "{text}");

    for mut r in [ra, rb] {
        r.stop.store(true, Ordering::Relaxed);
        let _ = r.serve.take().unwrap().join();
    }
    for m in [&a, &b] {
        let _ = std::fs::remove_dir_all(&m.dir);
    }
}
