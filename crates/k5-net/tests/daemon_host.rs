//! The daemon on a lent machine, as root: two daemons started by the real `k5net` binary
//! from configuration files, driven by the real `k5net-ctl`, stopped by `SIGTERM`, and
//! everything they made checked gone. Built only with the `host-tests` feature; run from
//! a host package, whose
//! RUN.md says how. It is a program of its own (no test harness).
//!
//! **Linux** (inside `unshare --net`, which `run.sh` starts; it refuses to run in the
//! host's own namespace): two child namespaces joined by one veth link, each with a
//! daemon on a TUN of its own.
//!
//! ```text
//!   [ns a]  k5va 198.19.10.1/24, 2001:2:0:10::1/64  ──  k5vb 198.19.10.2/24  [ns b]
//!   TUN k5d0  198.18.0.1, 2001:2:0:5::1                   TUN k5d0  198.18.0.2, 2001:2:0:5::2
//!   the daemon routes 198.18.0.0/16 and 2001:2:0:5::/64 through its TUN
//! ```
//!
//! Checked: both sessions come up; `status`, `ping` (five echoes over the tunnel),
//! `doctor` (interface, both routes, no route clash) and `trace` through the real control
//! socket, each with `--json`; the kernel's own `ping` of the other's tunnel address,
//! IPv4 and IPv6 (real packets through both TUNs); the metrics endpoint read over HTTP
//! inside the namespace; a configuration with a non-loopback metrics address refused;
//! the comparison: a UDP echo's p99 under 8 bulk TCP streams through the tunnel
//! and over the bare veth link, printed as `tunnel p99 X ms vs bare p99 Y ms`; `SIGTERM`
//! to each daemon, which must exit 0 having removed its TUN, both routes and its socket;
//! no key material in either daemon's log or in anything printed; and `systemd-analyze
//! verify` of the shipped unit (a copy pointing at this package's binary; nothing is
//! installed).
//!
//! **macOS** (root): two daemons on this machine, each over its own utun, their UDP on
//! loopback (each sees the other at an address of its own, by `dev-address-map`), each
//! routing a mesh of its own (198.18.0.0/24 and 2001:2:0:5::/64 for a, 198.18.1.0/24 and
//! 2001:2:0:6::/64 for b, so the two never clash). Checked: the sessions, `status`,
//! `ping`, `doctor` and `trace` with `--json`, the metrics endpoint, the non-loopback
//! refusal, `SIGTERM` with the utuns and their routes gone after (the interface list
//! after equals the one before), the key-material search, and `plutil -lint` of the
//! shipped plist. It refuses to run if any interface already has an address in
//! 198.18.0.0/15 or 2001:2::/48.
//!
//! Every check prints `PASS` or `FAIL` with what it saw; the last line is
//! `daemon-host: PASSED` or `daemon-host: FAILED`, and the exit code follows it. Numbers
//! are indicative only: one machine, no tuning.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("http-get") => helper_http_get(&args[1..]),
        Some("echo-serve") => helper_echo_serve(&args[1..]),
        Some("tcp-sink") => helper_tcp_sink(&args[1..]),
        Some("bulk-latency") => helper_bulk_latency(&args[1..]),
        // The test harness's own flags (from `cargo test`) are ignored.
        _ => {
            let ok = orchestrate();
            println!("daemon-host: {}", if ok { "PASSED" } else { "FAILED" });
            if ok { 0 } else { 1 }
        }
    };
    std::process::exit(code);
}

// ---- helpers, run inside a namespace by the orchestrator ------------------------------

/// `http-get <ip:port> <path>`: one GET, the whole answer to standard output.
fn helper_http_get(a: &[String]) -> i32 {
    let addr: SocketAddr = a[0].parse().expect("ip:port");
    let mut c = match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("connect {addr}: {e}");
            return 1;
        }
    };
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(c, "GET {} HTTP/1.1\r\nHost: localhost\r\n\r\n", a[1]).unwrap();
    let mut s = String::new();
    let _ = c.read_to_string(&mut s);
    print!("{s}");
    i32::from(!s.starts_with("HTTP/1.1 200"))
}

/// `echo-serve <port>`: a UDP echo on every address, until killed.
fn helper_echo_serve(a: &[String]) -> i32 {
    let port: u16 = a[0].parse().unwrap();
    let s = UdpSocket::bind(("::", port)).expect("bind the echo");
    let mut buf = [0u8; 2048];
    while let Ok((n, from)) = s.recv_from(&mut buf) {
        let _ = s.send_to(&buf[..n], from);
    }
    0
}

/// `tcp-sink <port>`: takes every connection and reads it to the end, until killed.
fn helper_tcp_sink(a: &[String]) -> i32 {
    let port: u16 = a[0].parse().unwrap();
    let l = TcpListener::bind(("::", port)).expect("bind the sink");
    for s in l.incoming() {
        let Ok(mut s) = s else { continue };
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 1 << 20];
            while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
        });
    }
    0
}

/// `bulk-latency <ip> <tcp port> <udp port> <streams> <secs>`: bulk TCP over `streams`
/// connections for `secs` seconds, and from its second second for `secs - 2` seconds a
/// 64-byte UDP datagram every 10 ms to the echo; prints the echo's p50, p99 and max and
/// the bulk rate.
fn helper_bulk_latency(a: &[String]) -> i32 {
    let ip: std::net::IpAddr = a[0].parse().unwrap();
    let tcp = SocketAddr::new(ip, a[1].parse().unwrap());
    let udp = SocketAddr::new(ip, a[2].parse().unwrap());
    let streams: usize = a[3].parse().unwrap();
    let secs: u64 = a[4].parse().unwrap();
    let sent = Arc::new(AtomicU64::new(0));
    let t0 = Instant::now();
    let bulk: Vec<_> = (0..streams)
        .map(|_| {
            let sent = sent.clone();
            std::thread::spawn(move || {
                let Ok(mut s) = TcpStream::connect_timeout(&tcp, Duration::from_secs(5)) else {
                    return;
                };
                let buf = vec![0x5au8; 1 << 18];
                while t0.elapsed() < Duration::from_secs(secs) {
                    if s.write_all(&buf).is_err() {
                        break;
                    }
                    sent.fetch_add(buf.len() as u64, Ordering::Relaxed);
                }
            })
        })
        .collect();
    std::thread::sleep(Duration::from_secs(1));
    let lat = latency(udp, secs.saturating_sub(2).max(1));
    for t in bulk {
        let _ = t.join();
    }
    let gbps = sent.load(Ordering::Relaxed) as f64 * 8.0 / t0.elapsed().as_secs_f64() / 1e9;
    println!("{lat} bulk_gbps={gbps:.2} streams={streams}");
    0
}

/// A 64-byte UDP datagram every 10 ms for `secs`; the round trips of those that came
/// back: p50, p99, max (ms).
fn latency(to: SocketAddr, secs: u64) -> String {
    let s = UdpSocket::bind(if to.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(2))).unwrap();
    let t0 = Instant::now();
    let total = secs * 100;
    let mut sent_at = vec![0u64; total as usize];
    let mut rtts: Vec<u64> = Vec::new();
    let mut buf = [0u8; 64];
    let mut next = 0u64;
    while t0.elapsed() < Duration::from_millis(secs * 1000 + 500) {
        let now = t0.elapsed().as_micros() as u64;
        if next < total && now >= next * 10_000 {
            buf[..8].copy_from_slice(&next.to_be_bytes());
            sent_at[next as usize] = now;
            let _ = s.send_to(&buf, to);
            next += 1;
        }
        if let Ok(n) = s.recv(&mut buf)
            && n >= 8
        {
            let q = u64::from_be_bytes(buf[..8].try_into().unwrap());
            if q < next {
                rtts.push(t0.elapsed().as_micros() as u64 - sent_at[q as usize]);
            }
        }
    }
    rtts.sort_unstable();
    let pick = |p: f64| {
        rtts.get(((rtts.len() as f64 * p) as usize).min(rtts.len().saturating_sub(1)))
            .map_or(0.0, |v| *v as f64 / 1000.0)
    };
    format!(
        "echoed={} of {total} p50_ms={:.3} p99_ms={:.3} max_ms={:.3}",
        rtts.len(),
        pick(0.50),
        pick(0.99),
        rtts.last().map_or(0.0, |v| *v as f64 / 1000.0)
    )
}

fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split_whitespace().find_map(|w| w.strip_prefix(name))
}

// ---- the orchestrator -------------------------------------------------------------------

struct Run {
    ok: bool,
    /// Everything printed by the daemons' commands, for the key-material search.
    printed: String,
    bin: PathBuf,
}

impl Run {
    fn check(&mut self, name: &str, ok: bool, detail: &str) {
        println!(
            "{} {name}: {}",
            if ok { "PASS" } else { "FAIL" },
            detail.trim_end()
        );
        self.ok &= ok;
    }

    /// `k5net-ctl --socket <sock> <line>`: (exit code, stdout + stderr).
    fn ctl(&mut self, sock: &Path, line: &str) -> (i32, String) {
        let out = Command::new(self.bin.join("k5net-ctl"))
            .arg("--socket")
            .arg(sock)
            .args(line.split_whitespace())
            .output()
            .expect("k5net-ctl");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        self.printed.push_str(&text);
        (out.status.code().unwrap_or(-1), text)
    }

    fn wait_normal(&mut self, name: &str, sock: &Path) -> bool {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(30) {
            let (code, out) = self.ctl(sock, "status --json");
            if code == 0
                && out.contains(r#""session":"normal""#)
                && out.contains(r#""state":"validated""#)
            {
                println!(
                    "PASS {name}: a normal session and a validated path after {:.1} s",
                    t0.elapsed().as_secs_f64()
                );
                return true;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let (_, out) = self.ctl(sock, "status --all");
        self.check(
            name,
            false,
            &format!("no normal session after 30 s:\n{out}"),
        );
        false
    }
}

fn sh(cmd: &str, args: &[&str]) -> (bool, String) {
    match Command::new(cmd).args(args).output() {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        ),
        Err(e) => (false, format!("{cmd}: {e}")),
    }
}

fn must(cmd: &str, args: &[&str]) -> String {
    let (ok, out) = sh(cmd, args);
    assert!(ok, "{cmd} {args:?}: {out}");
    out
}

fn on_path(tool: &str) -> bool {
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .any(|d| Path::new(d).join(tool).exists())
}

fn scratch() -> PathBuf {
    let mut n = [0u8; 6];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut n)
        .unwrap();
    let hex: String = n.iter().map(|b| format!("{b:02x}")).collect();
    let d = std::env::temp_dir().join(format!("k5-daemon-host-{hex}"));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// One machine's files.
struct Node {
    name: &'static str,
    dir: PathBuf,
    conf: PathBuf,
    sock: PathBuf,
    log: PathBuf,
}

impl Node {
    fn new(root: &Path, name: &'static str) -> Node {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Node {
            name,
            conf: dir.join("k5net.conf"),
            sock: dir.join("run").join("k5net.sock"),
            log: dir.join("daemon.log"),
            dir,
        }
    }

    fn write_config(&self, body: &str) {
        let text = format!(
            "# k5net daemon host test, node {}\nnetwork-id {}\nstate-dir {}\nsocket {}\n\
             log debug\ndev-static-peers {}\n{body}",
            self.name,
            "07".repeat(32),
            self.dir.join("state").display(),
            self.sock.display(),
            self.dir.join("peers").display(),
        );
        std::fs::write(&self.conf, text).unwrap();
    }

    /// The node's public line, from `k5net key` (which makes its key on this machine).
    fn key(&self, bin: &Path) -> String {
        let out = Command::new(bin.join("k5net"))
            .args(["key", "--config"])
            .arg(&self.conf)
            .output()
            .expect("k5net key");
        assert!(
            out.status.success(),
            "k5net key: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// The key file's two secret lines' values, in hex, as the search looks for them.
    fn secrets(&self) -> Vec<String> {
        let text = std::fs::read_to_string(self.dir.join("state").join("key")).unwrap();
        let mut v = Vec::new();
        for l in text.lines().skip(2) {
            let hex = l.split_whitespace().nth(1).unwrap().to_string();
            v.push(hex[..32].to_string());
            v.push(hex.to_uppercase()[..32].to_string());
            v.push(hex);
        }
        v
    }
}

/// Starts a daemon, its log to a file: through `prefix` (nsenter on Linux).
fn start(prefix: &[String], bin: &Path, n: &Node) -> Child {
    let log = std::fs::File::create(&n.log).unwrap();
    let mut cmd = if prefix.is_empty() {
        Command::new(bin.join("k5net"))
    } else {
        let mut c = Command::new(&prefix[0]);
        c.args(&prefix[1..]).arg(bin.join("k5net"));
        c
    };
    cmd.args(["run", "--config"])
        .arg(&n.conf)
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .expect("start the daemon")
}

/// Sends SIGTERM and waits (at most 20 s): the exit code.
fn stop(c: &mut Child) -> Option<i32> {
    let _ = Command::new("kill")
        .args(["-TERM", &c.id().to_string()])
        .status();
    let t0 = Instant::now();
    loop {
        if let Ok(Some(st)) = c.try_wait() {
            return st.code();
        }
        if t0.elapsed() > Duration::from_secs(20) {
            let _ = c.kill();
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The checks both platforms share: status, ping, doctor, trace, metrics, the refusal of
/// a non-loopback metrics address.
fn common_checks(
    r: &mut Run,
    a: &Node,
    b_id: &str,
    metrics: &dyn Fn() -> (bool, String),
    routes: bool,
) {
    let short = &b_id[..8];
    let (code, out) = r.ctl(&a.sock, "status");
    r.check(
        "status",
        code == 0 && out.contains("session normal") && out.contains(&format!("peer {b_id}")),
        &out,
    );
    let (code, out) = r.ctl(&a.sock, "status --all --json");
    r.check(
        "status --json",
        code == 0 && out.starts_with(r#"{"ok":true,"up":true"#),
        &out,
    );
    let (code, out) = r.ctl(&a.sock, &format!("ping {short} --count 5"));
    let echoes = out.matches(" ms (on the path in use").count();
    r.check("ping over the tunnel", code == 0 && echoes == 5, &out);
    let (code, out) = r.ctl(&a.sock, &format!("ping {short} --count 2 --json"));
    r.check(
        "ping --json",
        code == 0 && !out.contains(r#""rtt_ms":null"#),
        &out,
    );
    let (code, out) = r.ctl(&a.sock, "doctor");
    let mut ok = code == 0 && out.contains("ok    interface") && out.contains("ok    route clash");
    if routes {
        ok &= out
            .lines()
            .filter(|l| l.starts_with("ok    route ") && l.contains(" through "))
            .count()
            >= 2;
    }
    r.check("doctor", ok, &out);
    let (code, out) = r.ctl(&a.sock, "doctor --json");
    r.check(
        "doctor --json",
        code == 0 && out.starts_with(r#"{"ok":true,"checks":["#),
        &out,
    );
    // Trace while a ping runs.
    let sock = a.sock.clone();
    let bin = r.bin.clone();
    let ping_line = format!("ping {short} --count 6");
    let pinger = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        Command::new(bin.join("k5net-ctl"))
            .arg("--socket")
            .arg(&sock)
            .args(ping_line.split_whitespace())
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    });
    let (code, out) = r.ctl(&a.sock, &format!("trace {short} --seconds 3"));
    let pinged = pinger.join().unwrap();
    r.check(
        "trace",
        code == 0
            && pinged
            && out.contains(" transport")
            && out.contains("phase=")
            && out.contains("packet(s) shown"),
        &out.lines()
            .take(12)
            .chain(out.lines().last())
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let (code, out) = r.ctl(&a.sock, &format!("trace {short} --seconds 1 --json"));
    r.check(
        "trace --json",
        code == 0 && out.contains(r#""shown":"#),
        out.lines().last().unwrap_or(""),
    );
    let (ok, text) = metrics();
    r.printed.push_str(&text);
    let peer = format!("k5net_peer_tx_bytes_total{{peer=\"{b_id}\"}}");
    let tx_ok = text
        .lines()
        .find(|l| l.starts_with(&peer))
        .and_then(|l| l.split_whitespace().last())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|v| v > 0);
    r.check(
        "metrics over HTTP on localhost",
        ok && text.contains("\nk5net_up 1\n") && tx_ok,
        &text
            .lines()
            .filter(|l| {
                l.starts_with("k5net_up")
                    || l.starts_with(&peer)
                    || l.starts_with("k5net_handshakes_total")
            })
            .collect::<Vec<_>>()
            .join("; "),
    );
    let (code, out) = r.ctl(&a.sock, "add box");
    r.check(
        "the issuer's tool is not the socket's",
        code == 2 && out.contains("k5net add <name> --token"),
        &out,
    );
}

fn refused_metrics(r: &mut Run, root: &Path, addr: &str) {
    let bad = Node::new(root, "bad");
    bad.write_config(&format!(
        "address 198.18.0.9\nmesh 198.18.0.0/16\nmetrics {addr}:9455\n"
    ));
    let out = Command::new(r.bin.join("k5net"))
        .args(["run", "--config"])
        .arg(&bad.conf)
        .output()
        .expect("k5net run");
    let text = String::from_utf8_lossy(&out.stderr).to_string();
    r.check(
        "a non-loopback metrics address is refused",
        out.status.code() == Some(2) && text.contains("localhost only"),
        &text,
    );
}

fn key_search(r: &mut Run, nodes: &[&Node]) {
    let mut all = r.printed.clone();
    for n in nodes {
        all.push_str(&std::fs::read_to_string(&n.log).unwrap_or_default());
    }
    let lines = nodes
        .iter()
        .map(|n| {
            std::fs::read_to_string(&n.log)
                .unwrap_or_default()
                .lines()
                .count()
        })
        .sum::<usize>();
    let mut found = Vec::new();
    let mut forms = 0;
    for n in nodes {
        for s in n.secrets() {
            forms += 1;
            if all.contains(&s) {
                found.push(format!("{}'s key material", n.name));
            }
        }
    }
    let debug = all.contains("level=debug");
    r.check(
        "no key material in the logs or anything printed",
        found.is_empty() && debug && lines > 0,
        &format!(
            "{forms} forms of both keys' secrets searched in {lines} log lines (at debug) and {} bytes; found: {found:?}",
            all.len()
        ),
    );
}

#[cfg(target_os = "linux")]
fn orchestrate() -> bool {
    let bin = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let host =
        std::env::var("K5_HOST_NETNS").expect("K5_HOST_NETNS is not set: run as RUN.md says");
    let me = std::fs::read_link("/proc/self/ns/net").expect("readlink /proc/self/ns/net");
    assert_ne!(
        me.to_string_lossy(),
        host,
        "this is the host's network namespace"
    );
    assert_eq!(must("id", &["-u"]).trim(), "0", "run as root");
    assert!(
        Path::new("/dev/net/tun").exists(),
        "/dev/net/tun is missing"
    );
    for tool in [
        "ip",
        "nsenter",
        "unshare",
        "ping",
        "kill",
        "systemd-analyze",
    ] {
        assert!(on_path(tool), "`{tool}` is not on PATH");
    }
    for b in ["k5net", "k5net-ctl"] {
        assert!(bin.join(b).exists(), "{b} is not beside this program");
    }
    println!("== host: {}", host_line());
    let mut r = Run {
        ok: true,
        printed: String::new(),
        bin: bin.clone(),
    };
    let root = scratch();
    // Two namespaces, held by sleeping children, joined by one veth link.
    let mut holders = Vec::new();
    let mut pids = Vec::new();
    for _ in 0..2 {
        let c = Command::new("unshare")
            .args(["--net", "--", "sleep", "3600"])
            .spawn()
            .expect("unshare");
        let pid = c.id().to_string();
        let t0 = Instant::now();
        while std::fs::read_link(format!("/proc/{pid}/ns/net")).ok() == Some(me.clone()) {
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "the namespace never appeared"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        holders.push(c);
        pids.push(pid);
    }
    let ns = |pid: &str, args: &[&str]| -> (bool, String) {
        let mut v = vec!["-t", pid, "-n", "--"];
        v.extend_from_slice(args);
        sh("nsenter", &v)
    };
    let (pa, pb) = (pids[0].clone(), pids[1].clone());
    must(
        "ip",
        &[
            "link", "add", "k5va", "type", "veth", "peer", "name", "k5vb",
        ],
    );
    must("ip", &["link", "set", "k5va", "netns", &pa]);
    must("ip", &["link", "set", "k5vb", "netns", &pb]);
    for (pid, dev, v4, v6) in [
        (&pa, "k5va", "198.19.10.1/24", "2001:2:0:10::1/64"),
        (&pb, "k5vb", "198.19.10.2/24", "2001:2:0:10::2/64"),
    ] {
        for args in [
            vec!["ip", "link", "set", "lo", "up"],
            vec!["ip", "addr", "add", v4, "dev", dev],
            vec!["ip", "-6", "addr", "add", v6, "dev", dev, "nodad"],
            vec!["ip", "link", "set", dev, "up"],
        ] {
            let (ok, out) = ns(pid, &args);
            assert!(ok, "{args:?}: {out}");
        }
    }
    let a = Node::new(&root, "a");
    let b = Node::new(&root, "b");
    let mesh = "mesh 198.18.0.0/16\nmesh 2001:2:0:5::/64\ninterface k5d0\nmtu 1400\n";
    a.write_config(&format!(
        "address 198.18.0.1\naddress 2001:2:0:5::1\n{mesh}listen 0.0.0.0:51820\nlisten [::]:51820\nmetrics 127.0.0.1:9455\n"
    ));
    b.write_config(&format!(
        "address 198.18.0.2\naddress 2001:2:0:5::2\n{mesh}listen 0.0.0.0:51820\nlisten [::]:51820\nmetrics 127.0.0.1:9455\n"
    ));
    let (ka, kb) = (a.key(&bin), b.key(&bin));
    let b_id = field(&kb, "id=").unwrap().to_string();
    std::fs::write(
        a.dir.join("peers"),
        format!("{kb} endpoint=198.19.10.2:51820 also=[2001:2:0:10::2]:51820 inner=198.18.0.2,2001:2:0:5::2 path=1472\n"),
    )
    .unwrap();
    std::fs::write(
        b.dir.join("peers"),
        format!("{ka} endpoint=198.19.10.1:51820 also=[2001:2:0:10::1]:51820 inner=198.18.0.1,2001:2:0:5::1 path=1472\n"),
    )
    .unwrap();
    let pre = |pid: &str| -> Vec<String> {
        ["nsenter", "-t", pid, "-n", "--"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    };
    let mut da = start(&pre(&pa), &bin, &a);
    let mut db = start(&pre(&pb), &bin, &b);
    let up = r.wait_normal("a's session", &a.sock) & r.wait_normal("b's session", &b.sock);
    if up {
        let bin2 = bin.clone();
        let pa2 = pa.clone();
        let metrics = move || -> (bool, String) {
            let (ok, out) = sh(
                "nsenter",
                &[
                    "-t",
                    &pa2,
                    "-n",
                    "--",
                    bin2.join("daemon-host").to_str().unwrap(),
                    "http-get",
                    "127.0.0.1:9455",
                    "/metrics",
                ],
            );
            (ok, out)
        };
        common_checks(&mut r, &a, &b_id, &metrics, true);
        for (what, args) in [
            (
                "the kernel's ping of b's tunnel address, IPv4",
                vec!["ping", "-c", "3", "-i", "0.3", "-W", "2", "198.18.0.2"],
            ),
            (
                "the kernel's ping of b's tunnel address, IPv6",
                vec![
                    "ping",
                    "-6",
                    "-c",
                    "3",
                    "-i",
                    "0.3",
                    "-W",
                    "2",
                    "2001:2:0:5::2",
                ],
            ),
        ] {
            let (ok, out) = ns(&pa, &args);
            r.check(
                what,
                ok,
                out.lines()
                    .rev()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" / ")
                    .as_str(),
            );
        }
        // a UDP echo's p99 under 8 bulk streams, through the tunnel and bare.
        let helper = bin.join("daemon-host");
        let spawn_in = |pid: &str, args: &[&str]| {
            Command::new("nsenter")
                .args(["-t", pid, "-n", "--"])
                .arg(&helper)
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("a helper")
        };
        let mut echo = spawn_in(&pb, &["echo-serve", "5300"]);
        let mut sink = spawn_in(&pb, &["tcp-sink", "5301"]);
        std::thread::sleep(Duration::from_millis(300));
        let mut p99 = Vec::new();
        for (what, dst) in [("tunnel", "198.18.0.2"), ("bare", "198.19.10.2")] {
            let (ok, out) = ns(
                &pa,
                &[
                    helper.to_str().unwrap(),
                    "bulk-latency",
                    dst,
                    "5301",
                    "5300",
                    "8",
                    "8",
                ],
            );
            let line = out.lines().last().unwrap_or("").to_string();
            let echoed: u64 = field(&line, "echoed=")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            r.check(
                &format!("latency under 8 bulk streams, {what}"),
                ok && echoed > 0,
                &line,
            );
            p99.push(field(&line, "p99_ms=").unwrap_or("?").to_string());
        }
        let _ = echo.kill();
        let _ = sink.kill();
        let _ = echo.wait();
        let _ = sink.wait();
        println!(
            "== tunnel p99 {} ms vs bare p99 {} ms (a 64-byte UDP echo every 10 ms under 8 bulk TCP streams; indicative)",
            p99[0], p99[1]
        );
    }
    refused_metrics(&mut r, &root, "198.19.10.1");
    // SIGTERM: each exits 0, its TUN, routes and socket gone.
    for (name, child, node, pid) in [("a", &mut da, &a, &pa), ("b", &mut db, &b, &pb)] {
        let code = stop(child);
        let (link, _) = ns(pid, &["ip", "-o", "link", "show", "k5d0"]);
        let (_, r4) = ns(pid, &["ip", "route", "show", "198.18.0.0/16"]);
        let (_, r6) = ns(pid, &["ip", "-6", "route", "show", "2001:2:0:5::/64"]);
        let log = std::fs::read_to_string(&node.log).unwrap_or_default();
        let down = log
            .lines()
            .any(|l| l.contains("event=tunnel-down") && l.contains("left=0"));
        r.check(
            &format!("SIGTERM to {name}'s daemon: exit 0, TUN, routes and socket gone"),
            code == Some(0) && !link && r4.trim().is_empty() && r6.trim().is_empty() && !node.sock.exists() && down,
            &format!(
                "exit {code:?}; k5d0 present {link}; routes left [{}] [{}]; socket present {}; tunnel-down logged {down}",
                r4.trim(),
                r6.trim(),
                node.sock.exists()
            ),
        );
    }
    key_search(&mut r, &[&a, &b]);
    // The shipped unit, checked by systemd (a copy pointing at this package; not installed).
    let unit = std::fs::read_to_string(bin.join("k5net.service"))
        .expect("k5net.service beside this program");
    let copy = root.join("k5net.service");
    std::fs::write(
        &copy,
        unit.replace(
            "ExecStart=/usr/local/bin/k5net run --config /etc/k5net/k5net.conf",
            &format!(
                "ExecStart={} run --config {}",
                bin.join("k5net").display(),
                a.conf.display()
            ),
        ),
    )
    .unwrap();
    let (ok, out) = sh("systemd-analyze", &["verify", copy.to_str().unwrap()]);
    r.check(
        "systemd-analyze verify k5net.service",
        ok,
        if out.trim().is_empty() {
            "no complaint"
        } else {
            &out
        },
    );
    println!("== a's log (last 15 lines)");
    for l in std::fs::read_to_string(&a.log)
        .unwrap_or_default()
        .lines()
        .rev()
        .take(15)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        println!("  {l}");
    }
    for mut h in holders {
        let _ = h.kill();
        let _ = h.wait();
    }
    let _ = std::fs::remove_dir_all(&root);
    r.ok
}

#[cfg(target_os = "macos")]
fn orchestrate() -> bool {
    let bin = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    assert_eq!(must("id", &["-u"]).trim(), "0", "run as root");
    for tool in ["ifconfig", "netstat", "plutil", "kill", "sysctl"] {
        assert!(on_path(tool), "`{tool}` is not on PATH");
    }
    for b in ["k5net", "k5net-ctl"] {
        assert!(bin.join(b).exists(), "{b} is not beside this program");
    }
    let ifc = must("ifconfig", &[]);
    for l in ifc.lines() {
        let l = l.trim();
        assert!(
            !(l.starts_with("inet 198.18.")
                || l.starts_with("inet 198.19.")
                || l.starts_with("inet6 2001:2:")),
            "an interface already has a test address ({l}): not running"
        );
    }
    println!("== host: {}", host_line());
    let before = must("ifconfig", &["-l"]);
    let mut r = Run {
        ok: true,
        printed: String::new(),
        bin: bin.clone(),
    };
    let root = scratch();
    let a = Node::new(&root, "a");
    let b = Node::new(&root, "b");
    let (pa, pb) = (51830, 51831);
    let map = format!(
        "listen 127.0.0.1:{{port}}\ndev-address-map 127.0.0.1:{pa} 198.19.0.1:{pa}\ndev-address-map 127.0.0.1:{pb} 198.19.0.2:{pb}\n"
    );
    a.write_config(&format!(
        "address 198.18.0.1\naddress 2001:2:0:5::1\nmesh 198.18.0.0/24\nmesh 2001:2:0:5::/64\nmetrics 127.0.0.1:9455\n{}",
        map.replace("{port}", &pa.to_string())
    ));
    b.write_config(&format!(
        "address 198.18.1.1\naddress 2001:2:0:6::1\nmesh 198.18.1.0/24\nmesh 2001:2:0:6::/64\nmetrics 127.0.0.1:9456\n{}",
        map.replace("{port}", &pb.to_string())
    ));
    let (ka, kb) = (a.key(&bin), b.key(&bin));
    let b_id = field(&kb, "id=").unwrap().to_string();
    std::fs::write(
        a.dir.join("peers"),
        format!("{kb} endpoint=198.19.0.2:{pb} inner=198.18.1.1,2001:2:0:6::1 path=1472\n"),
    )
    .unwrap();
    std::fs::write(
        b.dir.join("peers"),
        format!("{ka} endpoint=198.19.0.1:{pa} inner=198.18.0.1,2001:2:0:5::1 path=1472\n"),
    )
    .unwrap();
    let mut da = start(&[], &bin, &a);
    let mut db = start(&[], &bin, &b);
    let up = r.wait_normal("a's session", &a.sock) & r.wait_normal("b's session", &b.sock);
    let mut names = Vec::new();
    for n in [&a, &b] {
        let (_, out) = r.ctl(&n.sock, "status --json");
        if let Some(i) = out.find(r#""interface":""#) {
            let rest = &out[i + 13..];
            names.push(rest[..rest.find('"').unwrap_or(0)].to_string());
        }
    }
    println!("== utuns: {names:?}");
    if up {
        let metrics = || -> (bool, String) {
            let o = Command::new(std::env::current_exe().unwrap())
                .args(["http-get", "127.0.0.1:9455", "/metrics"])
                .output()
                .expect("http-get");
            (
                o.status.success(),
                String::from_utf8_lossy(&o.stdout).to_string(),
            )
        };
        common_checks(&mut r, &a, &b_id, &metrics, true);
    }
    refused_metrics(&mut r, &root, "0.0.0.0");
    for (name, child, node) in [("a", &mut da, &a), ("b", &mut db, &b)] {
        let code = stop(child);
        let log = std::fs::read_to_string(&node.log).unwrap_or_default();
        let down = log
            .lines()
            .any(|l| l.contains("event=tunnel-down") && l.contains("left=0"));
        r.check(
            &format!("SIGTERM to {name}'s daemon: exit 0, socket gone, nothing left"),
            code == Some(0) && !node.sock.exists() && down,
            &format!(
                "exit {code:?}; socket present {}; tunnel-down with nothing left logged {down}",
                node.sock.exists()
            ),
        );
    }
    let after = must("ifconfig", &["-l"]);
    let routes = must("netstat", &["-rn"]);
    let stale: Vec<&str> = routes
        .lines()
        .filter(|l| {
            names
                .iter()
                .any(|n| !n.is_empty() && l.split_whitespace().any(|w| w == n))
        })
        .collect();
    r.check(
        "the utuns and their routes are gone",
        before == after && stale.is_empty(),
        &format!(
            "interfaces before: {}; after: {}; routes through them: {stale:?}",
            before.trim(),
            after.trim()
        ),
    );
    key_search(&mut r, &[&a, &b]);
    let (ok, out) = sh(
        "plutil",
        &[
            "-lint",
            bin.join("dev.k5net.daemon.plist").to_str().unwrap(),
        ],
    );
    r.check("plutil -lint dev.k5net.daemon.plist", ok, &out);
    println!("== a's log (last 15 lines)");
    for l in std::fs::read_to_string(&a.log)
        .unwrap_or_default()
        .lines()
        .rev()
        .take(15)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        println!("  {l}");
    }
    let _ = std::fs::remove_dir_all(&root);
    r.ok
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn orchestrate() -> bool {
    eprintln!("daemon_host runs on Linux and macOS only");
    false
}

/// The CPU model, its count and the OS, without a host name.
fn host_line() -> String {
    if cfg!(target_os = "macos") {
        let (_, cpu) = sh("sysctl", &["-n", "machdep.cpu.brand_string"]);
        let (_, n) = sh("sysctl", &["-n", "hw.ncpu"]);
        let (_, v) = sh("sw_vers", &["-productVersion"]);
        format!("{}, {} CPUs, macOS {}", cpu.trim(), n.trim(), v.trim())
    } else {
        let cpu = std::fs::read_to_string("/proc/cpuinfo")
            .unwrap_or_default()
            .lines()
            .find_map(|l| {
                l.strip_prefix("model name")
                    .map(|v| v.trim_start_matches([' ', '\t', ':']).to_string())
            })
            .unwrap_or_default();
        let n = std::thread::available_parallelism().map_or(0, |n| n.get());
        let (_, k) = sh("uname", &["-r"]);
        format!("{cpu}, {n} CPUs, kernel {}", k.trim())
    }
}
