//! The host's forwarding switches while the tunnel is up (`spec/k5net-policy-v1.md` §3.3):
//! `up` reads them (`tests/host_forwarding.rs`), and the daemon reads them again every
//! 30 s while the tunnel is up (`Daemon::forwarding_tick`, from the control socket's
//! loop). A switch that turns on, on a host without `allow-forwarding-host yes`, is an
//! alarm and a failure in `doctor`; on a host that allows it, the allowed alarm and a
//! warning; switches that can no longer be read, an alarm and a failure. The alarm is in
//! `status` too, and clears when the switch goes back off. Each change is one log line,
//! never one per look. The tunnel stays up in every case: §3.1 drops every packet not
//! addressed to this machine itself.
//!
//! The switches are a stand-in interface's, changed between looks: no test changes, or
//! could change, a real host's setting. One test, in a process of its own: the log is
//! captured for the whole process, and its lines are counted.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::io::{self, IoSlice};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use k5net_ctl::local::{self, Command, Kind, Request, Response};
use k5net_daemon::config::{self, Config};
use k5net_daemon::control::{self, Access};
use k5net_daemon::daemon::{Daemon, Device, FORWARDING_EVERY_MS, HostForwarding, Opened};
use k5net_daemon::{keyfile, log};
use k5net_io::forwarding::Forwarding;
use k5net_io::{GroConfig, PacketSink, PacketSource};

struct Queue(UnixDatagram);

impl PacketSource for Queue {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf)
    }
}

impl PacketSink for Queue {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let b: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        self.0.send(&b)
    }
}

impl AsFd for Queue {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// What the stand-in host's switches read as now: changed by the test between looks.
type Switches = Arc<Mutex<Result<Forwarding, io::ErrorKind>>>;

/// A stand-in interface whose host's switches the test sets, counting each read.
struct Host {
    switches: Switches,
    reads: Arc<AtomicUsize>,
    /// The kernel's ends of the queues, kept open while the tunnel is up.
    ends: Vec<UnixDatagram>,
}

impl Device for Host {
    type Queue = Queue;

    fn open(&mut self, _cfg: &Config, lanes: usize) -> io::Result<Opened<Queue>> {
        let mut queues = Vec::new();
        for _ in 0..lanes {
            let (d, k) = UnixDatagram::pair()?;
            d.set_nonblocking(true)?;
            queues.push(Queue(d));
            self.ends.push(k);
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

    fn forwarding(&self) -> io::Result<Option<Forwarding>> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let s = *self.switches.lock().unwrap();
        s.map(Some).map_err(io::Error::from)
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "k5net-forwarding-live-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A daemon over a stand-in host whose switches start `OFF`; `allow` sets
/// `allow-forwarding-host`. The switches and the count of reads, to change and read.
fn daemon(name: &str, allow: bool) -> (Daemon<Host>, Switches, Arc<AtomicUsize>) {
    let dir = scratch(name);
    let text = format!(
        "network-id {}\naddress 198.18.0.1\nmesh 198.18.0.0/16\nlisten {}\n\
         state-dir {}\nsocket {}\nallow-forwarding-host {}\n",
        "07".repeat(32),
        common::free_ports(1),
        dir.join("state").display(),
        dir.join("run").join("k5net.sock").display(),
        if allow { "yes" } else { "no" },
    );
    let cfg = config::parse(&text).unwrap();
    let key = keyfile::load_or_create(&cfg.state_dir).unwrap();
    let switches: Switches = Arc::new(Mutex::new(Ok(OFF)));
    let reads = Arc::new(AtomicUsize::new(0));
    let d = Daemon::new(
        cfg,
        key,
        Vec::new(),
        Host {
            switches: Arc::clone(&switches),
            reads: Arc::clone(&reads),
            ends: Vec::new(),
        },
    );
    (d, switches, reads)
}

/// A command through the control socket's own handler (a socket pair, the caller's user
/// admitted as the socket's): its answer, and the daemon back.
fn ask(d: Daemon<Host>, command: Command) -> (Kind, String, Daemon<Host>) {
    ask_as(d, command, false)
}

/// [`ask`], its answer in JSON if `json`.
fn ask_as(d: Daemon<Host>, command: Command, json: bool) -> (Kind, String, Daemon<Host>) {
    let m = Mutex::new(d);
    let (mut client, server) = UnixStream::pair().unwrap();
    let req = Request {
        command,
        json,
        all: false,
        param: 0,
        arg: String::new(),
    };
    local::write_frame(&mut client, &req.encode()).unwrap();
    let access = Access {
        uid: k5net_io::process::euid(),
        peer_uid: |s| k5net_io::process::peer_uid(s),
    };
    control::handle(&m, server, access, &AtomicBool::new(false));
    let body = local::read_frame(&mut client, local::MAX_RESPONSE)
        .unwrap()
        .expect("an answer");
    let r = Response::decode(&body).expect("a response");
    (r.kind, r.text, m.into_inner().unwrap())
}

/// `status --json`'s `forwarding_alarm`: checked to be the alarm `want` (the daemon's
/// own, `Daemon::forwarding_alarm`), or absent with none. The daemon back.
fn status_json_says(d: Daemon<Host>, want: Option<&str>) -> Daemon<Host> {
    let (kind, text, d) = ask_as(d, Command::Status, true);
    assert_eq!(kind, Kind::Done, "{text}");
    assert!(
        text.starts_with('{') && text.contains("\"up\":true"),
        "{text}"
    );
    let key = "\"forwarding_alarm\":";
    match want {
        Some(a) => {
            let said = format!("{key}{}", k5net_ctl::json::string(a));
            assert_eq!(text.matches(&said).count(), 1, "the alarm, once: {text}");
        }
        None => assert!(!text.contains(key), "no alarm, no key: {text}"),
    }
    d
}

/// `doctor`'s line named `forwarding`.
fn forwarding_line(text: &str) -> String {
    text.lines()
        .find(|l| l.split_whitespace().nth(1) == Some("forwarding"))
        .unwrap_or_else(|| panic!("no forwarding line: {text}"))
        .to_string()
}

/// The forwarding events among the log lines taken since the last call: `level event`.
fn events() -> Vec<String> {
    log::take()
        .iter()
        .filter_map(|l| {
            let level = l
                .split_whitespace()
                .find_map(|w| w.strip_prefix("level="))?;
            let event = l
                .split_whitespace()
                .find_map(|w| w.strip_prefix("event="))?;
            (event.starts_with("host-forward")).then(|| format!("{level} {event}"))
        })
        .collect()
}

const OFF: Forwarding = Forwarding {
    v4: false,
    v6: false,
};
const V4: Forwarding = Forwarding {
    v4: true,
    v6: false,
};
const BOTH: Forwarding = Forwarding { v4: true, v6: true };

/// One look now: the switches set to `to`, then the tick at the next look's time. The
/// tunnel is still up after it, whatever it found.
fn look(d: &mut Daemon<Host>, s: &Switches, to: Result<Forwarding, io::ErrorKind>, at: &mut u64) {
    *s.lock().unwrap() = to;
    *at += FORWARDING_EVERY_MS;
    assert!(d.forwarding_tick(*at), "a look was due at {at}");
    assert!(
        d.live().is_some(),
        "the tunnel stays up (§3.1 drops the traffic)"
    );
}

#[test]
fn the_switches_are_read_again_while_the_tunnel_is_up() {
    log::capture(true);
    let _ = log::take();

    // ---- Not allowed (the default).
    let (mut d, s, reads) = daemon("not-allowed", false);
    assert_eq!(d.up(), Ok(true));
    assert_eq!(*d.forwarding(), HostForwarding::Off);
    assert_eq!(reads.load(Ordering::Relaxed), 1, "read once at up");

    // The timer: nothing before 30 s; a look at 30 s; the next 30 s after that.
    let mut at = d.now_ms();
    assert!(!d.forwarding_tick(at));
    assert!(!d.forwarding_tick(at + FORWARDING_EVERY_MS - 1_000));
    assert_eq!(reads.load(Ordering::Relaxed), 1, "no look before 30 s");
    assert!(d.forwarding_tick(at + FORWARDING_EVERY_MS + 1));
    assert_eq!(reads.load(Ordering::Relaxed), 2);
    assert!(!d.forwarding_tick(at + 2 * FORWARDING_EVERY_MS));
    at += FORWARDING_EVERY_MS + 1;
    assert_eq!(
        events(),
        Vec::<String>::new(),
        "off, and still off: no line"
    );

    // IPv4 forwarding switched on after `up`: the alarm, a failure in doctor and in status.
    look(&mut d, &s, Ok(V4), &mut at);
    let a = match d.forwarding() {
        HostForwarding::NotAllowed(a) => a.clone(),
        other => panic!("not the not-allowed alarm: {other:?}"),
    };
    assert!(a.contains("policy §3.3"), "{a}");
    assert!(a.contains("allow-forwarding-host yes"), "{a}");
    assert!(a.contains("policy §3.1"), "{a}");
    assert_eq!(d.forwarding_alarm(), Some(a.as_str()));
    assert_eq!(events(), ["warn host-forwards-not-allowed"]);
    let (kind, text, back) = ask(d, Command::Doctor);
    d = back;
    assert_eq!(kind, Kind::Failed, "{text}");
    let line = forwarding_line(&text);
    assert!(line.starts_with("fail") && line.contains(&a), "{line}");
    let (_, text, back) = ask(d, Command::Status);
    d = back;
    assert!(text.contains(&format!("alarm: {a}")), "{text}");
    d = status_json_says(d, Some(&a));
    // Still on, and then both on: a line for the change of switches, none for a look
    // that finds the same.
    look(&mut d, &s, Ok(V4), &mut at);
    assert_eq!(events(), Vec::<String>::new(), "the same: no line");
    look(&mut d, &s, Ok(BOTH), &mut at);
    assert!(matches!(d.forwarding(), HostForwarding::NotAllowed(_)));
    assert_eq!(events(), ["warn host-forwards-not-allowed"]);

    // Back off: the alarm clears, one line; doctor ok, status without it.
    look(&mut d, &s, Ok(OFF), &mut at);
    assert_eq!(*d.forwarding(), HostForwarding::Off);
    assert_eq!(d.forwarding_alarm(), None);
    assert_eq!(events(), ["info host-forwarding-off"]);
    let (kind, text, back) = ask(d, Command::Doctor);
    d = back;
    assert_eq!(kind, Kind::Done, "{text}");
    assert!(forwarding_line(&text).starts_with("ok"), "{text}");
    let (_, text, back) = ask(d, Command::Status);
    d = back;
    assert!(!text.contains("forwards IP packets"), "{text}");
    d = status_json_says(d, None);

    // Unreadable: the alarm, a failure; another error still unreadable: no new line.
    look(&mut d, &s, Err(io::ErrorKind::PermissionDenied), &mut at);
    let a = match d.forwarding() {
        HostForwarding::Unreadable(a) => a.clone(),
        other => panic!("not the unreadable alarm: {other:?}"),
    };
    assert!(
        a.contains("reading the host's IP forwarding switches"),
        "{a}"
    );
    assert_eq!(events(), ["warn host-forwarding-unreadable"]);
    look(&mut d, &s, Err(io::ErrorKind::NotFound), &mut at);
    assert!(matches!(d.forwarding(), HostForwarding::Unreadable(_)));
    assert_eq!(events(), Vec::<String>::new(), "still unreadable: no line");
    let (kind, text, back) = ask(d, Command::Doctor);
    d = back;
    assert_eq!(kind, Kind::Failed, "{text}");
    assert!(forwarding_line(&text).starts_with("fail"), "{text}");
    let now = d
        .forwarding_alarm()
        .expect("the unreadable alarm")
        .to_string();
    d = status_json_says(d, Some(&now));
    look(&mut d, &s, Ok(OFF), &mut at);
    assert_eq!(d.forwarding_alarm(), None);
    assert_eq!(events(), ["info host-forwarding-off"]);

    // Down: no look while the tunnel is down.
    assert!(d.down().is_some());
    let n = reads.load(Ordering::Relaxed);
    assert!(!d.forwarding_tick(at + 10 * FORWARDING_EVERY_MS));
    assert_eq!(reads.load(Ordering::Relaxed), n, "no look while down");

    // ---- Allowed (`allow-forwarding-host yes`): off at up, then on: the allowed alarm,
    // a warning; then off: cleared.
    let (mut d, s, _) = daemon("allowed", true);
    assert_eq!(d.up(), Ok(true));
    let mut at = d.now_ms();
    look(&mut d, &s, Ok(V4), &mut at);
    let a = match d.forwarding() {
        HostForwarding::Allowed(a) => a.clone(),
        other => panic!("not the allowed alarm: {other:?}"),
    };
    assert!(a.contains("Allowed by `allow-forwarding-host yes`"), "{a}");
    assert_eq!(events(), ["warn host-forwards"]);
    let (kind, text, back) = ask(d, Command::Doctor);
    d = back;
    assert_eq!(kind, Kind::Done, "a warning fails nothing: {text}");
    let line = forwarding_line(&text);
    assert!(line.starts_with("warn") && line.contains(&a), "{line}");
    let (_, text, back) = ask(d, Command::Status);
    d = back;
    assert!(text.contains(&format!("alarm: {a}")), "{text}");
    d = status_json_says(d, Some(&a));
    look(&mut d, &s, Ok(V4), &mut at);
    assert_eq!(events(), Vec::<String>::new(), "the same: no line");
    // Unreadable on an allowed host is a failure too (`up` refuses it, allowed or not).
    look(&mut d, &s, Err(io::ErrorKind::PermissionDenied), &mut at);
    assert!(matches!(d.forwarding(), HostForwarding::Unreadable(_)));
    assert_eq!(events(), ["warn host-forwarding-unreadable"]);
    look(&mut d, &s, Ok(OFF), &mut at);
    assert_eq!(d.forwarding_alarm(), None);
    assert_eq!(events(), ["info host-forwarding-off"]);
    d = status_json_says(d, None);
    assert!(d.down().is_some());
    log::capture(false);
}
