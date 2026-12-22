//! The host must forward nothing from the tunnel (`spec/k5net-policy-v1.md` §3.3, with
//! the authors' ruling P5): at `up` the daemon reads the host's IP forwarding switches; a host
//! that forwards is refused unless the configuration says `allow-forwarding-host yes`,
//! and then the tunnel comes up with an alarm; switches that can't be read refuse `up`.
//!
//! The switches here are a stand-in interface's, made to order: no test changes, or
//! could change, a real host's setting. The real reads (procfs on Linux, two `sysctl`s on
//! macOS) are `k5-net-io`'s tests (`forwarding.rs`), read-only; the daemon's real
//! interface reads them through `Device::forwarding`.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::io::{self, IoSlice};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;

use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

use k5net_ctl::local::{self, Command, Kind, Request, Response};
use k5net_daemon::config::{self, Config};
use k5net_daemon::control::{self, Access};
use k5net_daemon::daemon::{Daemon, Device, Opened};
use k5net_daemon::keyfile;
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

/// A stand-in interface whose host has these forwarding switches (or can't read them).
struct Host {
    switches: Result<Forwarding, io::ErrorKind>,
    /// The kernel's ends of the queues, kept open while the tunnel is up.
    ends: Vec<UnixDatagram>,
    opened: usize,
}

impl Device for Host {
    type Queue = Queue;

    fn open(&mut self, _cfg: &Config, lanes: usize) -> io::Result<Opened<Queue>> {
        self.opened += 1;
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
        self.switches.map(Some).map_err(io::Error::from)
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "k5net-host-forwarding-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A daemon over a stand-in host with `switches`; `allow` sets `allow-forwarding-host`.
fn daemon(name: &str, switches: Result<Forwarding, io::ErrorKind>, allow: bool) -> Daemon<Host> {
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
    Daemon::new(
        cfg,
        key,
        Vec::new(),
        Host {
            switches,
            ends: Vec::new(),
            opened: 0,
        },
    )
}

/// `k5net doctor`, through the control socket's own handler (a socket pair, the caller's
/// user admitted as the socket's): its answer, and the daemon back.
fn doctor(d: Daemon<Host>) -> (Kind, String, Daemon<Host>) {
    let m = Mutex::new(d);
    let (mut client, server) = UnixStream::pair().unwrap();
    let req = Request {
        command: Command::Doctor,
        json: false,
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

/// The `doctor` line named `forwarding`.
fn forwarding_line(text: &str) -> Option<String> {
    text.lines()
        .find(|l| l.split_whitespace().nth(1) == Some("forwarding"))
        .map(str::to_string)
}

const OFF: Forwarding = Forwarding {
    v4: false,
    v6: false,
};

/// Forwarding off: the tunnel comes up, with no alarm; `doctor` says the host forwards
/// nothing (read at `up`, and every 30 s since: `tests/host_forwarding_live.rs`).
#[test]
fn a_host_that_forwards_nothing_comes_up() {
    let mut d = daemon("off", Ok(OFF), false);
    assert_eq!(d.up(), Ok(true));
    assert_eq!(d.forwarding_alarm(), None);
    let (_, text, mut d) = doctor(d);
    let line = forwarding_line(&text).unwrap_or_else(|| panic!("no forwarding line: {text}"));
    assert!(
        line.starts_with("ok") && line.contains("forwards no IP packets"),
        "{line}"
    );
    assert!(d.down().is_some());
}

/// IPv4, IPv6 or both switched on, `allow-forwarding-host no` (the default): `up` is
/// refused, and the refusal names the switch and what to do.
#[test]
fn a_host_that_forwards_is_refused() {
    let linux = cfg!(target_os = "linux");
    let (n4, n6) = if linux {
        ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding")
    } else {
        ("net.inet.ip.forwarding", "net.inet6.ip6.forwarding")
    };
    for (v4, v6) in [(true, false), (false, true), (true, true)] {
        let mut d = daemon("on", Ok(Forwarding { v4, v6 }), false);
        let e = d.up().unwrap_err();
        assert!(e.contains("policy §3.3"), "{e}");
        assert!(e.contains("allow-forwarding-host yes"), "{e}");
        assert_eq!(e.contains(n4), v4, "{e}");
        assert_eq!(e.contains(n6), v6, "{e}");
        assert!(d.live().is_none(), "the tunnel stays down");
        assert_eq!(d.forwarding_alarm(), None);
        assert!(d.down().is_none());
    }
}

/// Forwarding on, `allow-forwarding-host yes`: the tunnel comes up, with the alarm.
#[test]
fn a_forwarding_host_allowed_comes_up_with_an_alarm() {
    let on = Forwarding {
        v4: true,
        v6: false,
    };
    let mut d = daemon("allowed", Ok(on), true);
    assert_eq!(d.up(), Ok(true));
    let a = d.forwarding_alarm().expect("an alarm").to_string();
    assert!(
        a.contains("forwards IP packets") && a.contains("policy §3.3"),
        "{a}"
    );
    // `doctor` shows the alarm (job 45's gap 2): a warning, the alarm's own words.
    let (kind, text, mut d) = doctor(d);
    assert_eq!(kind, Kind::Done, "a warning fails nothing: {text}");
    let line = forwarding_line(&text).unwrap_or_else(|| panic!("no forwarding line: {text}"));
    assert!(line.starts_with("warn") && line.contains(&a), "{line}");
    assert!(d.down().is_some());
    // Off again at the next `up`: no alarm then.
    let mut d = daemon("allowed-off", Ok(OFF), true);
    assert_eq!(d.up(), Ok(true));
    assert_eq!(d.forwarding_alarm(), None);
    assert!(d.down().is_some());
}

/// Switches that can't be read (§3.3's "can't"): `up` is refused, allowed or not.
#[test]
fn switches_that_cant_be_read_refuse_up() {
    for allow in [false, true] {
        let mut d = daemon("unread", Err(io::ErrorKind::PermissionDenied), allow);
        let e = d.up().unwrap_err();
        assert!(
            e.contains("reading the host's IP forwarding switches"),
            "{e}"
        );
        assert!(d.live().is_none());
    }
}
