//! First light v3 on a lent Linux box: two k5net data loops over real TUN devices, each
//! in its own network namespace, joined through a third namespace that routes between
//! two veth links, IPv4 and IPv6. The path manager validates each path before data, the
//! loop sets its own routes for the mesh, and the network events are read. Built only
//! with the `host-tests` feature; run as FIRST-LIGHT.md says, inside `unshare --net`, as
//! root. It refuses to run in the host's own namespace.
//!
//! ```text
//!   [node a]  va 198.18.10.2 ── ra 198.18.10.1  [router]  rb 198.18.20.1 ── vb 198.18.20.2  [node b]
//!             2001:2:0:10::2    2001:2:0:10::1            2001:2:0:20::1    2001:2:0:20::2
//!   tun k5fl  198.18.0.1/32, 2001:2:0:5::1/128            tun k5fl  198.18.0.2/32, 2001:2:0:5::2/128
//!   routes (set by the loop): 198.18.0.0/24 and 2001:2:0:5::/64 through k5fl
//! ```
//!
//! The router namespace is the one this program starts in; each node is a child process
//! of this same program in a namespace of its own (`unshare --net`), driven over its
//! standard input and output. The links are set up with `ip` and `nsenter`; everything
//! a node does to its TUN and its routes goes through k5net's own code (ioctl and
//! netlink, never `ip`). The TUN's addresses are host addresses (/32, /128): the mesh is
//! reachable only through the routes the loop sets.
//!
//! Part 1, links of MTU 1500, one IPv4 path each way (up to 1472): the sessions come up
//! and the path is validated by a probe before any data; ping both ways (IPv4 and IPv6
//! inner), bulk TCP both ways (Gb/s and the CPU of each loop thread), UDP at a fixed rate
//! both ways with loss counted; the path size climbs to 1472 by probes.
//!
//! Part 2, the same session, the router's link to b dropped to MTU 1300: a 1280-byte
//! inner ping with DF set on the outer packet does not cross (DF was set on the wire: the
//! router may not fragment it, and the loop ignores its ICMP), until the path manager's
//! size watch has brought the path down to 1232; then it crosses (below the floor, DF
//! clear: fragmented by the router).
//!
//! Part 3, new loops with the router's link to b at MTU 1300 from the start: the path
//! manager confirms 1232 and not 1408 (`small_path` set); a 1280-byte inner ping crosses
//! (outer DF clear, fragmented by the router); a 1400-byte inner ping with DF gets the
//! loop's ICMP "fragmentation needed" (IPv4) or "packet too big" (IPv6) with MTU 1280.
//!
//! Part 4, new loops with two paths each way, IPv4 and IPv6, links of 1500: UDP at a
//! fixed rate from a to b; the path a's data goes on is cut in the router namespace (a
//! blackhole route to b's address on it, in this program's own namespace: no firewall
//! rule, nothing on the host) and later restored. The path goes Suspect, a's packets are
//! duplicated on the other path, then data moves there; the longest outage is measured;
//! the cut path is Validated again after it is restored.
//!
//! Part 5, lanes: new loops of four lanes each, over a TUN opened with
//! `IFF_MULTI_QUEUE` (a queue per lane thread), each lane's sockets on its own port.
//! Bulk TCP from a to b, one stream and then eight: Gb/s, each lane thread's CPU, and
//! packets per system call on each lane; the kernel's counters of UDP buffer overflows
//! and TCP retransmissions over each run. Then the latency of a small UDP echo (p50 and
//! p99) under eight bulk streams, with each socket's send buffer at the system's default
//! and then small (64 KB).
//!
//! Each part prints each loop's counters: the data loop's (with the senders' latency and
//! bulk queues, pacing and ECN), the path manager's and the adapter's (probes, paths), the
//! smoothed round-trip time of the path in use and the pacer's state. Bulk TCP under 0.3
//! Gb/s on these veth links is a failure, not a pass.
//!
//! Built with the `bench-loop` profile (`FIRST-LIGHT.md`): release optimizations, fat
//! LTO, debug assertions off in every crate but `k5-net` itself, which the
//! `dev-static-peers` feature requires to have them. Numbers are indicative only: one
//! box, veth links, no tuning.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use k5net_daemon::dataplane::{Dataplane, Settings, Stats};
use k5net_daemon::keyfile;
use k5net_daemon::paths;
use k5net_daemon::random::OsEntropy;
use k5net_daemon::static_peers;
use k5net_io::linux::{Offloads, Tun, TunQueue, UdpStats};
use k5p_crypto::RustCrypto;

const PORT: u16 = 51820;
const NETWORK: [u8; 32] = [7; 32];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("node") => node(&args[1..]),
        // The test harness's own flags (from `cargo test`) are ignored.
        _ => {
            let ok = orchestrate();
            println!("first-light: {}", if ok { "PASSED" } else { "FAILED" });
            std::process::exit(if ok { 0 } else { 1 });
        }
    }
}

// ---- the router: set-up, the parts, the report ------------------------------------------

fn sh(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{cmd}: {e}"));
    assert!(
        out.status.success(),
        "{cmd} {args:?}: {}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn guard() {
    let host = std::env::var("K5_HOST_NETNS")
        .expect("K5_HOST_NETNS is not set: run this as FIRST-LIGHT.md says");
    let me = std::fs::read_link("/proc/self/ns/net").expect("readlink /proc/self/ns/net");
    assert_ne!(
        me.to_string_lossy(),
        host,
        "this is the host's network namespace"
    );
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let uid = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap();
    assert_eq!(uid, "0", "run as root");
    assert!(
        Path::new("/dev/net/tun").exists(),
        "/dev/net/tun is missing"
    );
    for tool in ["ip", "nsenter", "unshare", "ping"] {
        let found = std::env::var("PATH")
            .unwrap_or_default()
            .split(':')
            .any(|d| Path::new(d).join(tool).exists());
        assert!(found, "`{tool}` is not on PATH");
    }
}

/// A node: a child process in its own namespace.
struct Node {
    name: &'static str,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    public: String,
}

impl Node {
    fn spawn(name: &'static str, dir: &Path) -> Node {
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new("unshare")
            .arg("--net")
            .arg("--")
            .arg(exe)
            .args(["node", name])
            .arg(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("unshare --net");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut n = Node {
            name,
            child,
            stdin,
            stdout,
            public: String::new(),
        };
        let line = n.read();
        n.public = line
            .strip_prefix("key ")
            .unwrap_or_else(|| panic!("{name}: {line}"))
            .to_string();
        n
    }

    fn pid(&self) -> String {
        self.child.id().to_string()
    }

    fn read(&mut self) -> String {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "node {} ended", self.name);
        line.trim_end().to_string()
    }

    /// Sends a command and returns its answer, which must start with `ok`.
    fn ask(&mut self, cmd: &str) -> String {
        writeln!(self.stdin, "{cmd}").unwrap();
        self.stdin.flush().unwrap();
        let a = self.read();
        assert!(a.starts_with("ok"), "node {}: `{cmd}`: {a}", self.name);
        a
    }

    /// Runs `ip` (or another tool) inside the node's namespace.
    fn ns(&self, args: &[&str]) -> String {
        let pid = self.pid();
        let mut full = vec!["-t", pid.as_str(), "-n", "--"];
        full.extend_from_slice(args);
        sh("nsenter", &full)
    }
}

struct Report {
    ok: bool,
}

impl Report {
    fn check(&mut self, what: &str, ok: bool, detail: &str) {
        println!(
            "{} {what}{}{detail}",
            if ok { "PASS" } else { "FAIL" },
            if detail.is_empty() { "" } else { ": " }
        );
        self.ok &= ok;
    }
}

/// A peer line for `public`: its endpoint (IPv4), more addresses (`also`), its inner
/// addresses, and the largest path the path manager may confirm.
fn peer_line(public: &str, inner_last: u8, endpoint: &str, also: &[&str], path: usize) -> String {
    let also = if also.is_empty() {
        String::new()
    } else {
        format!(" also={}", also.join(","))
    };
    format!(
        "{public} endpoint={endpoint}:{PORT}{also} inner=198.18.0.{inner_last},2001:2:0:5::{inner_last} path={path}\n"
    )
}

/// Starts both loops; `two_paths` gives each the other's IPv6 address as a second
/// candidate.
fn start_loops(
    a: &mut Node,
    b: &mut Node,
    dir: &Path,
    path: usize,
    tun_mtu: usize,
    two_paths: bool,
) {
    start_loops_with(a, b, dir, path, tun_mtu, two_paths, 1, 0);
}

/// [`start_loops`] with `lanes` lanes (1 to 8) and each socket's send buffer `sndbuf`
/// bytes (0: the system's default).
#[allow(clippy::too_many_arguments)]
fn start_loops_with(
    a: &mut Node,
    b: &mut Node,
    dir: &Path,
    path: usize,
    tun_mtu: usize,
    two_paths: bool,
    lanes: usize,
    sndbuf: usize,
) {
    let six = |net: u8| format!("[2001:2:0:{net}::2]:{PORT}");
    let (b6, a6) = (six(20), six(10));
    let (also_b, also_a): (Vec<&str>, Vec<&str>) = if two_paths {
        (vec![b6.as_str()], vec![a6.as_str()])
    } else {
        (vec![], vec![])
    };
    std::fs::write(
        dir.join("a/peers"),
        peer_line(&b.public, 2, "198.18.20.2", &also_b, path),
    )
    .unwrap();
    std::fs::write(
        dir.join("b/peers"),
        peer_line(&a.public, 1, "198.18.10.2", &also_a, path),
    )
    .unwrap();
    for (n, me, peers) in [
        (&mut *a, 1, dir.join("a/peers")),
        (&mut *b, 2, dir.join("b/peers")),
    ] {
        let net = if me == 1 { 10 } else { 20 };
        n.ask(&format!(
            "go 198.18.{net}.2:{PORT} [2001:2:0:{net}::2]:{PORT} {} 198.18.0.{me} 2001:2:0:5::{me} {tun_mtu} {lanes} {sndbuf}",
            peers.display()
        ));
    }
    for n in [a, b] {
        let up = n.ask("wait-up");
        println!("node {}: {up}", n.name);
    }
}

fn stop_loops(a: &mut Node, b: &mut Node) {
    a.ask("stop");
    b.ask("stop");
}

fn ping(n: &mut Node, to: &str, size: usize, df: bool) -> String {
    n.ask(&format!(
        "ping {to} {size} {}",
        if df { "do" } else { "dont" }
    ))
}

/// The Gb/s in a node's TCP result (`= 1.57 Gb/s`).
fn gbps(s: &str) -> f64 {
    s.rsplit_once("= ")
        .and_then(|(_, r)| r.split_whitespace().next())
        .and_then(|g| g.parse().ok())
        .unwrap_or(0.0)
}

/// The number after `key=` in a node's answer.
fn field(s: &str, key: &str) -> Option<u64> {
    let at = s.find(key)? + key.len();
    s[at..]
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// Traffic until a's path to b has climbed to 1472 (at most 15 s).
fn climb(a: &mut Node) {
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(15) {
        let _ = ping(a, "198.18.0.2", 56, false);
        if field(&a.ask("paths"), "size=") == Some(1472) {
            return;
        }
    }
}

fn print_stats(n: &mut Node) {
    let s = n.ask("stats");
    println!("stats {}: {s}", n.name);
}

fn orchestrate() -> bool {
    guard();
    let mut r = Report { ok: true };
    let cpu = std::fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            l.strip_prefix("model name")
                .map(|m| m.trim_start_matches([' ', '\t', ':']).to_string())
        })
        .unwrap_or_else(|| "unknown".into());
    let cpus = std::thread::available_parallelism().map_or(0, |n| n.get());
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    println!("box: cpu {cpu} x{cpus}; kernel {}", kernel.trim());
    println!(
        "numbers are indicative only: one box, veth links; release build, debug assertions \
         on in k5-net only: {} (k5-net's debug_assertions in this binary)",
        cfg!(debug_assertions)
    );

    let mut rnd = [0u8; 6];
    k5net_daemon::random::os_random(&mut rnd).unwrap();
    let dir = PathBuf::from(format!(
        "/tmp/k5-first-light-{}",
        k5net_daemon::hex::encode(&rnd)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut a = Node::spawn("a", &dir.join("a"));
    let mut b = Node::spawn("b", &dir.join("b"));

    // The links, IPv4 and IPv6: this namespace routes between them.
    sh("ip", &["link", "set", "lo", "up"]);
    for (n, v, rr, net) in [(&a, "va", "ra", 10), (&b, "vb", "rb", 20)] {
        sh(
            "ip",
            &["link", "add", v, "type", "veth", "peer", "name", rr],
        );
        sh("ip", &["link", "set", v, "netns", &n.pid()]);
        sh(
            "ip",
            &["addr", "add", &format!("198.18.{net}.1/24"), "dev", rr],
        );
        sh(
            "ip",
            &[
                "-6",
                "addr",
                "add",
                &format!("2001:2:0:{net}::1/64"),
                "dev",
                rr,
                "nodad",
            ],
        );
        sh("ip", &["link", "set", rr, "up"]);
        n.ns(&["ip", "link", "set", "lo", "up"]);
        n.ns(&["ip", "addr", "add", &format!("198.18.{net}.2/24"), "dev", v]);
        n.ns(&[
            "ip",
            "-6",
            "addr",
            "add",
            &format!("2001:2:0:{net}::2/64"),
            "dev",
            v,
            "nodad",
        ]);
        n.ns(&["ip", "link", "set", v, "up"]);
        n.ns(&[
            "ip",
            "route",
            "add",
            "default",
            "via",
            &format!("198.18.{net}.1"),
        ]);
        n.ns(&[
            "ip",
            "-6",
            "route",
            "add",
            "default",
            "via",
            &format!("2001:2:0:{net}::1"),
        ]);
    }
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").unwrap();

    // Part 1.
    println!("== part 1: links of MTU 1500, one IPv4 path each way, up to 1472");
    start_loops(&mut a, &mut b, &dir, 1472, 1440, false);
    for n in [&mut a, &mut b] {
        let routes = n.ns(&["ip", "route", "show", "dev", "k5fl"])
            + &n.ns(&["ip", "-6", "route", "show", "dev", "k5fl"]);
        let routes = routes.replace('\n', " | ");
        r.check(
            &format!(
                "node {}: the loop set the mesh's routes through the TUN",
                n.name
            ),
            routes.contains("198.18.0.0/24") && routes.contains("2001:2:0:5::/64"),
            &routes,
        );
        let p = n.ask("paths");
        r.check(
            &format!(
                "node {}: data waited for a probe to validate the path",
                n.name
            ),
            p.contains("ready=1") && field(&p, "probes_sent=").unwrap_or(0) > 0,
            &p,
        );
    }
    for (n, to) in [(&mut a, "198.18.0.2"), (&mut b, "198.18.0.1")] {
        let p = ping(n, to, 56, false);
        r.check(
            &format!("ping {} -> {to}", n.name),
            p.contains(" 0% loss"),
            &p,
        );
    }
    for (n, to) in [(&mut a, "2001:2:0:5::2"), (&mut b, "2001:2:0:5::1")] {
        let p = ping(n, to, 56, false);
        r.check(
            &format!("ping {} -> {to}", n.name),
            p.contains(" 0% loss"),
            &p,
        );
    }
    for (from, to, addr) in [("a", "b", "198.18.0.2"), ("b", "a", "198.18.0.1")] {
        let (src, dst) = if from == "a" {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        dst.ask("tcp-serve 5201");
        src.ask("cpu-mark");
        dst.ask("cpu-mark");
        let sent = src.ask(&format!("tcp-send {addr} 5201 5"));
        let got = dst.ask("tcp-result");
        let (c1, c2) = (src.ask("cpu"), dst.ask("cpu"));
        println!("tcp {from} -> {to}: {sent}; receiver {got}; loop cpu {from} {c1}, {to} {c2}");
        r.check(
            &format!("bulk tcp {from} -> {to}, at least 0.3 Gb/s"),
            got.contains("bytes=") && gbps(&got) >= 0.3,
            &got,
        );
    }
    for (from, to, addr) in [("a", "b", "198.18.0.2"), ("b", "a", "198.18.0.1")] {
        let (src, dst) = if from == "a" {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        dst.ask("udp-serve 5202");
        let sent = src.ask(&format!("udp-send {addr} 5202 20000 3 1200"));
        std::thread::sleep(Duration::from_millis(500));
        let got = dst.ask("udp-result 20000");
        println!("udp {from} -> {to} at 20000 a second for 3 s: {sent}; {got}");
        r.check(
            &format!("udp {from} -> {to}"),
            got.contains("received="),
            &got,
        );
    }
    let p = a.ask("paths");
    r.check(
        "a's path to b climbed to 1472 by probes",
        field(&p, "size=") == Some(1472),
        &p,
    );
    for n in [&mut a, &mut b] {
        print_stats(n);
    }

    // Part 2: the same session; the router's link to b drops to MTU 1300.
    println!("== part 2: the same session, the router's link to b dropped to MTU 1300");
    sh("ip", &["link", "set", "rb", "mtu", "1300"]);
    b.ns(&["ip", "link", "set", "vb", "mtu", "1300"]);
    let p = ping(&mut a, "198.18.0.2", 1252, true);
    r.check(
        "a 1280-byte inner ping does not cross at first (DF set on the outer packet, the router drops it)",
        p.contains("100% loss"),
        &p,
    );
    let small = ping(&mut a, "198.18.0.2", 56, false);
    r.check(
        "a small ping still crosses",
        small.contains(" 0% loss"),
        &small,
    );
    let t0 = Instant::now();
    let mut size = 0;
    while t0.elapsed() < Duration::from_secs(60) {
        // Traffic, so the size watch runs (§8).
        let _ = ping(&mut a, "198.18.0.2", 56, false);
        size = field(&a.ask("paths"), "size=").unwrap_or(0);
        if size <= 1232 {
            break;
        }
    }
    r.check(
        "the size watch brought a's path down to 1232",
        size == 1232,
        &format!("size {size} after {:.1} s", t0.elapsed().as_secs_f64()),
    );
    let p = ping(&mut a, "198.18.0.2", 1252, true);
    r.check(
        "then the 1280-byte inner ping crosses (outer DF clear, fragmented by the router)",
        p.contains(" 0% loss"),
        &p,
    );
    print_stats(&mut a);
    stop_loops(&mut a, &mut b);

    // Part 3: new loops over the 1300 link.
    println!("== part 3: new loops, the router's link to b at MTU 1300, TUNs of 1500");
    start_loops(&mut a, &mut b, &dir, 1472, 1500, false);
    let t0 = Instant::now();
    let mut p = String::new();
    while t0.elapsed() < Duration::from_secs(15) {
        let _ = ping(&mut a, "198.18.0.2", 56, false);
        p = a.ask("paths");
        if p.contains("small=1") {
            break;
        }
    }
    r.check(
        "a's path manager confirmed 1232 and not 1408, and set small_path",
        field(&p, "size=") == Some(1232) && p.contains("small=1"),
        &p,
    );
    let p = ping(&mut a, "198.18.0.2", 1252, true);
    r.check(
        "a 1280-byte inner ping crosses a 1300 link (outer DF clear, fragmented by the router)",
        p.contains(" 0% loss"),
        &p,
    );
    let p = ping(&mut a, "198.18.0.2", 1372, true);
    r.check(
        "a 1400-byte inner IPv4 ping with DF gets fragmentation needed, mtu 1280",
        p.contains("mtu = 1280") || p.contains("mtu=1280"),
        &p,
    );
    let p = ping(&mut a, "2001:2:0:5::2", 1352, true);
    r.check(
        "a 1400-byte inner IPv6 ping gets packet too big, mtu 1280",
        p.contains("mtu = 1280") || p.contains("mtu=1280"),
        &p,
    );
    let s = a.ask("stats");
    println!("stats a: {s}");
    r.check(
        "a sent its ICMP",
        s.contains("icmp_sent: ") && !s.contains("icmp_sent: 0,"),
        "",
    );
    stop_loops(&mut a, &mut b);

    // Part 4: two paths each way; the one in use is cut and restored.
    println!("== part 4: two paths each way (IPv4, IPv6), the one in use cut and restored");
    sh("ip", &["link", "set", "rb", "mtu", "1500"]);
    b.ns(&["ip", "link", "set", "vb", "mtu", "1500"]);
    start_loops(&mut a, &mut b, &dir, 1472, 1440, true);
    // Both paths Validated, with traffic.
    let t0 = Instant::now();
    let mut p = String::new();
    while t0.elapsed() < Duration::from_secs(15) {
        let _ = ping(&mut a, "198.18.0.2", 56, false);
        p = a.ask("paths");
        if field(&p, "validated=").unwrap_or(0) >= 2 {
            break;
        }
    }
    r.check(
        "a has two Validated paths to b",
        field(&p, "validated=").unwrap_or(0) >= 2,
        &p,
    );
    b.ask("udp-serve 5203");
    a.ask("udp-send-bg 198.18.0.2 5203 2000 14 200");
    std::thread::sleep(Duration::from_secs(3));
    let before = a.ask("paths");
    let cut = before
        .split_whitespace()
        .find_map(|w| w.strip_prefix("current="))
        .unwrap_or("")
        .to_string();
    let host = cut
        .rsplit_once(':')
        .map(|(h, _)| h.trim_matches(['[', ']']).to_string())
        .unwrap_or_default();
    println!("a's path in use: {cut}; cut: {host}");
    let (fam, len) = if host.contains(':') {
        ("-6", "128")
    } else {
        ("-4", "32")
    };
    let route = format!("{host}/{len}");
    sh("ip", &[fam, "route", "add", "blackhole", &route]);
    std::thread::sleep(Duration::from_secs(5));
    let during = a.ask("paths");
    sh("ip", &[fam, "route", "del", "blackhole", &route]);
    let now_on = during
        .split_whitespace()
        .find_map(|w| w.strip_prefix("current="))
        .unwrap_or("")
        .to_string();
    r.check(
        "a's data moved to the other path while the first was cut",
        !now_on.is_empty() && now_on != cut,
        &during,
    );
    a.ask("udp-wait");
    let got = b.ask("udp-result");
    println!("udp a -> b at 2000 a second for 14 s across the cut: {got}");
    let gap = field(&got, "longest_gap_ms=").unwrap_or(u64::MAX);
    r.check(
        "the longest outage across the cut is at most 2.5 s (rto plus a probe interval, then the duplicate)",
        gap <= 2_500,
        &got,
    );
    let s = a.ask("stats");
    r.check(
        "a duplicated packets on the next path while the cut one was Suspect",
        field(&s, "duplicated: ").unwrap_or(0) > 0,
        "",
    );
    let t0 = Instant::now();
    let mut p = String::new();
    while t0.elapsed() < Duration::from_secs(45) {
        let _ = ping(&mut a, "198.18.0.2", 56, false);
        p = a.ask("paths");
        if field(&p, "validated=").unwrap_or(0) >= 2 {
            break;
        }
    }
    r.check(
        "the cut path is Validated again once restored",
        field(&p, "validated=").unwrap_or(0) >= 2,
        &format!("after {:.1} s: {p}", t0.elapsed().as_secs_f64()),
    );
    for n in [&mut a, &mut b] {
        print_stats(n);
    }
    stop_loops(&mut a, &mut b);

    // Part 5: lanes, then latency under bulk with and without a small send buffer.
    println!("== part 5: four lanes each over a multiqueue TUN, links of 1500");
    start_loops_with(&mut a, &mut b, &dir, 1472, 1440, false, 4, 0);
    climb(&mut a);
    for streams in [1usize, 8] {
        b.ask(&format!("tcp-serve 5210 {streams}"));
        let (ka, kb) = (a.ask("kernel"), b.ask("kernel"));
        a.ask("cpu-mark");
        b.ask("cpu-mark");
        let sent = a.ask(&format!("tcp-send 198.18.0.2 5210 5 {streams}"));
        let got = b.ask("tcp-result");
        let (ca, cb) = (a.ask("cpu"), b.ask("cpu"));
        let (ka2, kb2) = (a.ask("kernel"), b.ask("kernel"));
        println!(
            "lanes: tcp a -> b over {streams} streams: {sent}; receiver {got}; cpu a {ca}; cpu b {cb}; kernel a {ka} -> {ka2}; kernel b {kb} -> {kb2}"
        );
        println!("lanes a: {}", a.ask("lanes"));
        println!("lanes b: {}", b.ask("lanes"));
        r.check(
            &format!("lanes: bulk tcp a -> b over {streams} streams, at least 0.3 Gb/s"),
            gbps(&got) >= 0.3,
            &got,
        );
    }
    let l = a.ask("lanes");
    let busy = l
        .split("[lane ")
        .skip(1)
        .filter(|x| field(x, "sealed ").unwrap_or(0) > 0)
        .count();
    r.check(
        "lanes: eight streams were sealed on more than one of a's lanes",
        busy >= 2,
        &l,
    );
    b.ask("echo-serve 5211");
    let idle = a.ask("latency 198.18.0.2 5211 3");
    println!("latency, idle, four lanes: {idle}");
    let mut loaded = Vec::new();
    for (round, sndbuf) in [(0, 0usize), (1, 65536)] {
        if round == 1 {
            stop_loops(&mut a, &mut b);
            start_loops_with(&mut a, &mut b, &dir, 1472, 1440, false, 4, sndbuf);
            climb(&mut a);
        }
        let port = 5212 + round;
        b.ask(&format!("tcp-serve {port} 8"));
        a.ask(&format!("tcp-send-bg 198.18.0.2 {port} 8 8"));
        std::thread::sleep(Duration::from_secs(1));
        let lat = a.ask("latency 198.18.0.2 5211 5");
        let bulk = a.ask("tcp-wait");
        let got = b.ask("tcp-result");
        let what = if sndbuf == 0 {
            "the system's send buffer".to_string()
        } else {
            format!("a send buffer of {sndbuf} bytes")
        };
        println!("latency under 8 bulk streams, {what}: {lat}; bulk {bulk}; receiver {got}");
        r.check(
            &format!("latency under bulk with {what}: echoes came back"),
            field(&lat, "echoed=").unwrap_or(0) > 0,
            &lat,
        );
        loaded.push(lat);
    }
    println!(
        "latency p99 under bulk: system send buffer {} ms, 64 KB send buffer {} ms (indicative)",
        loaded[0]
            .split("p99_ms=")
            .nth(1)
            .and_then(|x| x.split_whitespace().next())
            .unwrap_or("?"),
        loaded[1]
            .split("p99_ms=")
            .nth(1)
            .and_then(|x| x.split_whitespace().next())
            .unwrap_or("?")
    );
    for n in [&mut a, &mut b] {
        print_stats(n);
    }
    stop_loops(&mut a, &mut b);

    for n in [&mut a, &mut b] {
        let _ = writeln!(n.stdin, "quit");
        let _ = n.child.wait();
    }
    let _ = std::fs::remove_dir_all(&dir);
    r.ok
}

// ---- a node --------------------------------------------------------------------------

struct Running {
    stop: Arc<AtomicBool>,
    /// One thread a lane, lane 0 first.
    threads: Vec<std::thread::JoinHandle<std::io::Result<()>>>,
    /// What each lane publishes, lane 0 first.
    shared: Vec<Arc<Mutex<Shared>>>,
}

#[derive(Default)]
struct Shared {
    stats: Stats,
    /// The lane's own counters.
    lane_stats: Stats,
    udp: Option<UdpStats>,
    tid: u64,
    /// The path manager's view of the path to the peer, one line.
    paths: String,
    /// The path manager's, the adapter's and the sender's counters, one line.
    more: String,
    /// A direct path to the peer is Validated.
    ready: bool,
}

/// One line of what the path manager has for `peer`: `ready=`, `current=` (the address
/// data goes to), `size=`, `validated=` (direct paths Validated or Suspect), `small=`,
/// `probes_sent=`, and each path.
fn paths_line(dp: &Dataplane<TunQueue, OsEntropy>, peer: &[u8; 16], now: u64) -> String {
    let views = dp.paths_of(peer, now);
    let direct = |v: &k5net_path::PathView| matches!(v.via, k5net_path::Via::Direct { .. });
    let validated = views
        .iter()
        .filter(|v| direct(v) && v.table == k5net_path::Table::Pair)
        .filter(|v| v.state != k5net_path::State::Probing)
        .count();
    let cur = dp.current_path(peer, now);
    let current = cur.map_or("none".to_string(), |v| match v.via {
        k5net_path::Via::Direct { remote, .. } => paths::socket_of(remote).to_string(),
        k5net_path::Via::Relayed(r) => format!("relayed{}", r.0),
    });
    let (_, ps) = dp.path_stats();
    let list: Vec<String> = views
        .iter()
        .map(|v| {
            let to = match v.via {
                k5net_path::Via::Direct { remote, .. } => paths::socket_of(remote).to_string(),
                k5net_path::Via::Relayed(r) => format!("relayed{}", r.0),
            };
            format!(
                "[{:?} {to} {:?} rank {} size {} srtt {:?}]",
                v.table, v.state, v.rank, v.size, v.srtt_ms
            )
        })
        .collect();
    format!(
        "ready={} current={current} size={} validated={validated} small={} probes_sent={} path_changes={} {}",
        u8::from(dp.path_ready(peer, now)),
        cur.map_or(0, |v| v.size),
        u8::from(dp.small_path(peer) == Some(true)),
        ps.probes_sent,
        ps.path_changes,
        list.join(" ")
    )
}

/// One line of the path manager's, the adapter's and the peer's sender's counters, the
/// path in use's smoothed round-trip time, and the pacer's state.
fn more_line(dp: &Dataplane<TunQueue, OsEntropy>, peer: &[u8; 16], now: u64) -> String {
    let srtt = dp.current_path(peer, now).map(|v| v.srtt_ms);
    let (pc, ps) = dp.path_stats();
    let t = dp.traffic(peer).map(|t| {
        format!(
            "traffic {:?} pacer on {} {:?}",
            t.stats(),
            t.pacer().is_on(),
            t.pacer().stats()
        )
    });
    format!(
        "srtt_ms of the path in use {srtt:?} (whole milliseconds: under 1 ms reads 0); paths {pc:?} adapter {ps:?} {} ecn {:?}",
        t.unwrap_or_default(),
        dp.ecn_counts()
    )
}

fn node(args: &[String]) {
    let dir = PathBuf::from(&args[1]);
    let key = keyfile::load_or_create(&dir).expect("the node's key");
    let mut out = std::io::stdout();
    writeln!(out, "key {}", key.public_line(&RustCrypto)).unwrap();
    out.flush().unwrap();
    let start = Instant::now();
    let mut running: Option<Running> = None;
    let mut cpu_mark: Vec<u64> = Vec::new();
    let mut tcp_bg: Option<std::thread::JoinHandle<String>> = None;
    let tcp_got = Arc::new(AtomicU64::new(0));
    let tcp_secs = Arc::new(Mutex::new(0f64));
    let udp_seen: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let mut udp_bg: Option<std::thread::JoinHandle<String>> = None;
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let w: Vec<&str> = line.split_whitespace().collect();
        let reply = match w.first().copied() {
            // go <listen v4> <listen v6> <peers> <tun v4> <tun v6> <tun mtu>: the TUN gets
            // host addresses; the loop routes the mesh through it and watches the
            // network.
            // go <listen v4> <listen v6> <peers> <tun v4> <tun v6> <tun mtu> [lanes]
            // [sndbuf]: the TUN gets host addresses; the loop routes the mesh through it
            // and watches the network. With several lanes the TUN has a queue for each,
            // lane `l`'s sockets are at the listening port plus `l`, and each lane runs on
            // a thread of its own. `sndbuf` (not 0) sets each socket's send buffer.
            Some("go") => {
                let listen: Vec<SocketAddr> = vec![w[1].parse().unwrap(), w[2].parse().unwrap()];
                let text = std::fs::read_to_string(w[3]).unwrap();
                let peers = static_peers::parse(&text).expect("the peer file");
                let v4: std::net::Ipv4Addr = w[4].parse().unwrap();
                let v6: std::net::Ipv6Addr = w[5].parse().unwrap();
                let mtu: u32 = w[6].parse().unwrap();
                let lanes: usize = w.get(7).and_then(|x| x.parse().ok()).unwrap_or(1).max(1);
                let sndbuf: usize = w.get(8).and_then(|x| x.parse().ok()).unwrap_or(0);
                let tun = Tun::open("k5fl", lanes, Offloads::FULL).expect("the TUN");
                tun.set_mtu(mtu).unwrap();
                tun.set_ipv4(v4, 32).unwrap();
                tun.set_ipv6(v6, 128).unwrap();
                tun.set_up().unwrap();
                let index = tun.index().unwrap();
                let offloads = tun.offloads();
                let mut queues = tun.into_queues().into_iter();
                let mut settings = Settings::new(NETWORK, offloads.gro());
                settings.tun_mtu = mtu as usize;
                settings.lanes = lanes as u8;
                settings.send_buffer = (sndbuf > 0).then_some(sndbuf);
                settings.mesh = vec![
                    "198.18.0.0/24".parse().unwrap(),
                    "2001:2:0:5::/64".parse().unwrap(),
                ];
                let now = start.elapsed().as_millis() as u64;
                let ids: Vec<[u8; 16]> = peers.iter().map(|p| p.id).collect();
                let mut dp = Dataplane::new(
                    &key,
                    settings,
                    queues.next().unwrap(),
                    &listen,
                    peers,
                    OsEntropy,
                    now,
                )
                .expect("the data loop");
                let mut more = Vec::new();
                for l in 1..lanes {
                    let at: Vec<SocketAddr> = listen
                        .iter()
                        .map(|a| SocketAddr::new(a.ip(), a.port() + l as u16))
                        .collect();
                    more.push(
                        dp.add_lane(queues.next().unwrap(), &at, now)
                            .expect("a lane"),
                    );
                }
                dp.install_routes(index).expect("the mesh's routes");
                dp.watch_network(Some(index), now)
                    .expect("the event socket");
                let warnings = dp.setup_warnings().len();
                let buffers = dp.socket_buffers();
                for id in &ids {
                    let _ = dp.connect(id, now);
                }
                let stop = Arc::new(AtomicBool::new(false));
                let mut threads = Vec::new();
                let mut shared = Vec::new();
                for lane in std::iter::once(dp).chain(more) {
                    let sh = Arc::new(Mutex::new(Shared::default()));
                    let (s2, sh2, ids) = (stop.clone(), sh.clone(), ids.clone());
                    shared.push(sh);
                    threads.push(std::thread::spawn(move || {
                        let mut lane = lane;
                        let tid = thread_id();
                        lane.run(
                            &s2,
                            || start.elapsed().as_millis() as u64,
                            |dp| {
                                let now = start.elapsed().as_millis() as u64;
                                let mut s = sh2.lock().unwrap();
                                s.stats = dp.stats();
                                s.lane_stats = dp.lane_stats();
                                s.udp = dp.udp_stats().0;
                                s.tid = tid;
                                if dp.lane() == 0
                                    && let Some(id) = ids.first()
                                {
                                    s.ready = dp.path_ready(id, now);
                                    s.paths = paths_line(dp, id, now);
                                    s.more = more_line(dp, id, now);
                                }
                            },
                        )
                    }));
                }
                running = Some(Running {
                    stop,
                    threads,
                    shared,
                });
                format!(
                    "ok offloads {offloads:?}; lanes {lanes}; socket buffers {buffers:?}; socket set-up warnings {warnings}"
                )
            }
            // Waits (at most 15 s) until the loop has seen two sessions made (the first
            // contact's restricted one, then the normal one under the new pair key) and
            // a probe has validated a direct path to the peer (data waits for it). On a
            // failure the answer carries the paths and the counters.
            Some("wait-up") => match &running {
                Some(r) => {
                    let t0 = Instant::now();
                    loop {
                        let (est, ready) = {
                            let s = r.shared[0].lock().unwrap();
                            (s.stats.established, s.ready)
                        };
                        if est >= 2 && ready {
                            break format!(
                                "ok up and a path validated after {:.2} s",
                                t0.elapsed().as_secs_f64()
                            );
                        }
                        if t0.elapsed() > Duration::from_secs(15) {
                            let s = r.shared[0].lock().unwrap();
                            break format!(
                                "error: {est} sessions, path ready {ready}, after 15 s; paths {}; stats {:?} {}",
                                s.paths, s.stats, s.more
                            );
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
                None => "error: not running".into(),
            },
            Some("stop") => match running.take() {
                Some(r) => {
                    r.stop.store(true, Ordering::Relaxed);
                    let mut errors = Vec::new();
                    for t in r.threads {
                        if let Err(e) = t.join().unwrap() {
                            errors.push(e.to_string());
                        }
                    }
                    if errors.is_empty() {
                        "ok stopped".into()
                    } else {
                        format!("error: a lane ended with {errors:?}")
                    }
                }
                None => "error: not running".into(),
            },
            Some("paths") => match &running {
                Some(r) => {
                    std::thread::sleep(Duration::from_millis(150));
                    format!("ok {}", r.shared[0].lock().unwrap().paths)
                }
                None => "error: not running".into(),
            },
            Some("stats") => match &running {
                Some(r) => {
                    let s = r.shared[0].lock().unwrap();
                    format!("ok {:?} udp {:?} {}", s.stats, s.udp, s.more)
                }
                None => "error: not running".into(),
            },
            // Each lane's own counters: sealed, written, and packets per system call
            // (sends and receives of its sockets, writes to its TUN queue).
            Some("lanes") => match &running {
                Some(r) => {
                    let lines: Vec<String> = r
                        .shared
                        .iter()
                        .enumerate()
                        .map(|(l, sh)| {
                            let s = sh.lock().unwrap();
                            let u = s.udp.unwrap_or_default();
                            let sends = u.gso_sends + u.mmsg_sends + u.single_sends;
                            format!(
                                "[lane {l}: sealed {} written {} tun_writes {} sent {} in {sends} sends ({:.1} a send), received {} in {} receives ({:.1} a receive), through handles {}]",
                                s.lane_stats.sealed,
                                s.lane_stats.written,
                                s.lane_stats.tun_writes,
                                u.sent,
                                u.sent as f64 / sends.max(1) as f64,
                                u.received,
                                u.recv_calls,
                                u.received as f64 / u.recv_calls.max(1) as f64,
                                s.lane_stats.handle_sealed,
                            )
                        })
                        .collect();
                    format!("ok {}", lines.join(" "))
                }
                None => "error: not running".into(),
            },
            Some("cpu-mark") => {
                cpu_mark = loop_cpu_ns(&running);
                "ok".into()
            }
            // The CPU of every lane thread since the mark, in all and lane by lane.
            Some("cpu") => {
                let now = loop_cpu_ns(&running);
                let per: Vec<String> = now
                    .iter()
                    .zip(cpu_mark.iter().chain(std::iter::repeat(&0)))
                    .map(|(n, m)| format!("{:.2}", n.saturating_sub(*m) as f64 / 1e9))
                    .collect();
                let all: u64 = now
                    .iter()
                    .zip(cpu_mark.iter().chain(std::iter::repeat(&0)))
                    .map(|(n, m)| n.saturating_sub(*m))
                    .sum();
                format!(
                    "ok {:.2} s of CPU (lanes: {})",
                    all as f64 / 1e9,
                    per.join(", ")
                )
            }
            // The namespace's kernel counters: UDP receive and send buffer overflows, TCP
            // segments retransmitted.
            Some("kernel") => format!("ok {}", kernel_counters()),
            // A UDP echo on `port`: each datagram sent back as it came.
            Some("echo-serve") => {
                let s = UdpSocket::bind(("::", w[1].parse::<u16>().unwrap())).unwrap();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 2048];
                    while let Ok((n, from)) = s.recv_from(&mut buf) {
                        let _ = s.send_to(&buf[..n], from);
                    }
                });
                "ok".into()
            }
            // latency <addr> <port> <secs>: a 64-byte UDP datagram every 10 ms to the echo,
            // and the round trip of each: p50, p99, max, how many came back.
            Some("latency") => {
                let to = SocketAddr::new(w[1].parse().unwrap(), w[2].parse().unwrap());
                let secs: u64 = w[3].parse().unwrap();
                format!("ok {}", latency(to, secs))
            }
            // tcp-send-bg <addr> <port> <secs> <streams>: bulk TCP in the background.
            Some("tcp-send-bg") => {
                let addr: IpAddr = w[1].parse().unwrap();
                let port: u16 = w[2].parse().unwrap();
                let secs: u64 = w[3].parse().unwrap();
                let streams: usize = w.get(4).and_then(|x| x.parse().ok()).unwrap_or(1);
                tcp_bg = Some(std::thread::spawn(move || {
                    tcp_send(SocketAddr::new(addr, port), secs, streams)
                }));
                "ok".into()
            }
            Some("tcp-wait") => match tcp_bg.take() {
                Some(t) => format!("ok {}", t.join().unwrap()),
                None => "error: no sender".into(),
            },
            Some("ping") => {
                let mut args = vec!["-c", "3", "-i", "0.3", "-W", "2", "-s", w[2], "-M", w[3]];
                if w[1].contains(':') {
                    args.insert(0, "-6");
                }
                args.push(w[1]);
                let o = Command::new("ping").args(&args).output().unwrap();
                let text = String::from_utf8_lossy(&o.stdout).replace('\n', " | ")
                    + &String::from_utf8_lossy(&o.stderr).replace('\n', " | ");
                let text = text.replace("packet loss", "loss");
                format!("ok {text}")
            }
            // tcp-serve <port> [streams]: takes that many connections and counts what
            // they all carry.
            Some("tcp-serve") => {
                let l = TcpListener::bind(("0.0.0.0", w[1].parse::<u16>().unwrap())).unwrap();
                let streams: usize = w.get(2).and_then(|x| x.parse().ok()).unwrap_or(1);
                let (got, secs) = (tcp_got.clone(), tcp_secs.clone());
                got.store(0, Ordering::Relaxed);
                std::thread::spawn(move || {
                    let mut readers = Vec::new();
                    let t0 = Instant::now();
                    for _ in 0..streams {
                        let (mut s, _) = l.accept().unwrap();
                        let got = got.clone();
                        readers.push(std::thread::spawn(move || {
                            let mut buf = vec![0u8; 1 << 20];
                            loop {
                                match s.read(&mut buf) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        got.fetch_add(n as u64, Ordering::Relaxed);
                                    }
                                }
                            }
                        }));
                    }
                    for r in readers {
                        let _ = r.join();
                    }
                    *secs.lock().unwrap() = t0.elapsed().as_secs_f64();
                });
                "ok".into()
            }
            // tcp-send <addr> <port> <secs> [streams].
            Some("tcp-send") => {
                let addr: IpAddr = w[1].parse().unwrap();
                let port: u16 = w[2].parse().unwrap();
                let secs: u64 = w[3].parse().unwrap();
                let streams: usize = w.get(4).and_then(|x| x.parse().ok()).unwrap_or(1);
                format!(
                    "ok {}",
                    tcp_send(SocketAddr::new(addr, port), secs, streams)
                )
            }
            Some("tcp-result") => {
                let t0 = Instant::now();
                while *tcp_secs.lock().unwrap() == 0.0 && t0.elapsed() < Duration::from_secs(10) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                let secs = std::mem::take(&mut *tcp_secs.lock().unwrap());
                let got = tcp_got.load(Ordering::Relaxed);
                format!(
                    "ok bytes={got} in {secs:.2} s = {:.2} Gb/s",
                    got as f64 * 8.0 / secs.max(1e-9) / 1e9
                )
            }
            Some("udp-serve") => {
                let s = UdpSocket::bind(("::", w[1].parse::<u16>().unwrap())).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let seen = udp_seen.clone();
                *seen.lock().unwrap() = Vec::new();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 2048];
                    while let Ok(n) = s.recv(&mut buf) {
                        if n >= 8 {
                            let seq = u64::from_be_bytes(buf[..8].try_into().unwrap());
                            seen.lock().unwrap().push(seq);
                        }
                    }
                });
                "ok".into()
            }
            Some("udp-send") => {
                let to = SocketAddr::new(w[1].parse().unwrap(), w[2].parse().unwrap());
                let rate: u64 = w[3].parse().unwrap();
                let secs: u64 = w[4].parse().unwrap();
                let size: usize = w[5].parse().unwrap();
                format!("ok {}", udp_send(to, rate, secs, size))
            }
            // A sender in the background (part 4): rate a second for secs, size bytes.
            Some("udp-send-bg") => {
                let to = SocketAddr::new(w[1].parse().unwrap(), w[2].parse().unwrap());
                let rate: u64 = w[3].parse().unwrap();
                let secs: u64 = w[4].parse().unwrap();
                let size: usize = w[5].parse().unwrap();
                udp_bg = Some(std::thread::spawn(move || udp_send(to, rate, secs, size)));
                "ok".into()
            }
            Some("udp-wait") => match udp_bg.take() {
                Some(t) => format!("ok {}", t.join().unwrap()),
                None => "error: no sender".into(),
            },
            // What the receiver got: received, the highest sequence number, loss, and the
            // longest run of sequence numbers missing, in milliseconds at the rate given
            // (`rate`, default 2000 a second).
            Some("udp-result") => {
                std::thread::sleep(Duration::from_millis(3500));
                let rate: u64 = w.get(1).and_then(|x| x.parse().ok()).unwrap_or(2000);
                let mut got = udp_seen.lock().unwrap().clone();
                got.sort_unstable();
                got.dedup();
                let max = got.last().map_or(0, |m| m + 1);
                let mut longest = 0u64;
                let mut prev: Option<u64> = None;
                for &q in &got {
                    let missing = match prev {
                        Some(p) => q - p - 1,
                        None => q,
                    };
                    longest = longest.max(missing);
                    prev = Some(q);
                }
                let n = got.len() as u64;
                let loss = if max == 0 {
                    100.0
                } else {
                    100.0 * (max - n) as f64 / max as f64
                };
                format!(
                    "ok received={n} of the first {max} sent: loss {loss:.3}% longest_gap_ms={} (at {rate}/s)",
                    longest * 1000 / rate.max(1)
                )
            }
            Some("quit") => break,
            _ => format!("error: unknown command `{line}`"),
        };
        writeln!(out, "{reply}").unwrap();
        out.flush().unwrap();
    }
    if let Some(r) = running {
        r.stop.store(true, Ordering::Relaxed);
        for t in r.threads {
            let _ = t.join();
        }
    }
}

/// Sends `rate` datagrams a second of `size` bytes for `secs` to `to`, each starting with
/// its sequence number.
fn udp_send(to: SocketAddr, rate: u64, secs: u64, size: usize) -> String {
    let s = UdpSocket::bind(if to.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).unwrap();
    let mut buf = vec![0u8; size.max(8)];
    let total = rate * secs;
    let t0 = Instant::now();
    let mut refused = 0;
    for seq in 0..total {
        let due = Duration::from_nanos(seq * 1_000_000_000 / rate);
        while t0.elapsed() < due {
            std::hint::spin_loop();
        }
        buf[..8].copy_from_slice(&seq.to_be_bytes());
        if s.send_to(&buf, to).is_err() {
            refused += 1;
        }
    }
    format!(
        "sent={total} refused_by_the_kernel={refused} in {:.2} s",
        t0.elapsed().as_secs_f64()
    )
}

/// This thread's id, from /proc/thread-self.
fn thread_id() -> u64 {
    let link = std::fs::read_link("/proc/thread-self").unwrap();
    link.to_string_lossy()
        .rsplit('/')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// The CPU time of each lane thread so far, in nanoseconds, from its schedstat.
fn loop_cpu_ns(running: &Option<Running>) -> Vec<u64> {
    let Some(r) = running else { return Vec::new() };
    r.shared
        .iter()
        .map(|sh| {
            let tid = sh.lock().unwrap().tid;
            let s = std::fs::read_to_string(format!("/proc/self/task/{tid}/schedstat"))
                .expect("the loop thread's schedstat");
            s.split_whitespace().next().unwrap().parse().unwrap()
        })
        .collect()
}

/// Bulk TCP to `to` for `secs` over `streams` connections at once.
fn tcp_send(to: SocketAddr, secs: u64, streams: usize) -> String {
    let sent = Arc::new(AtomicU64::new(0));
    let t0 = Instant::now();
    let threads: Vec<_> = (0..streams)
        .map(|_| {
            let sent = sent.clone();
            std::thread::spawn(move || {
                let mut s = TcpStream::connect_timeout(&to, Duration::from_secs(5)).unwrap();
                let buf = vec![0x5au8; 1 << 20];
                let t0 = Instant::now();
                while t0.elapsed() < Duration::from_secs(secs) {
                    if s.write_all(&buf).is_err() {
                        break;
                    }
                    sent.fetch_add(buf.len() as u64, Ordering::Relaxed);
                }
                let _ = s.shutdown(std::net::Shutdown::Both);
            })
        })
        .collect();
    for t in threads {
        let _ = t.join();
    }
    let t = t0.elapsed().as_secs_f64();
    let sent = sent.load(Ordering::Relaxed);
    format!(
        "sent={sent} over {streams} streams in {t:.2} s = {:.2} Gb/s",
        sent as f64 * 8.0 / t / 1e9
    )
}

/// A 64-byte UDP datagram to an echo every 10 ms for `secs`, each with its sequence
/// number and send time; the round trips of those that came back: p50, p99, max (ms).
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

/// UDP's receive and send buffer overflows and TCP's retransmitted segments in this
/// namespace (`/proc/net/snmp`).
fn kernel_counters() -> String {
    let s = std::fs::read_to_string("/proc/net/snmp").unwrap_or_default();
    let get = |proto: &str, name: &str| -> u64 {
        let mut lines = s.lines().filter(|l| l.starts_with(proto));
        let names: Vec<&str> = lines.next().unwrap_or("").split_whitespace().collect();
        let vals: Vec<&str> = lines.next().unwrap_or("").split_whitespace().collect();
        names
            .iter()
            .position(|n| *n == name)
            .and_then(|k| vals.get(k))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    format!(
        "udp_rcvbuf_errors={} udp_sndbuf_errors={} tcp_retrans_segs={}",
        get("Udp:", "RcvbufErrors"),
        get("Udp:", "SndbufErrors"),
        get("Tcp:", "RetransSegs")
    )
}
