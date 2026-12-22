//! First light v3 on a Mac: two k5net data loops in one process, each over its own utun,
//! with real UDP between them on loopback through two forwarders (two paths). The path
//! manager validates each path before data, each loop sets a route of its own through
//! its utun (the Link form) and watches the network. Built only with the
//! `host-tests` feature; run as root, as `crates/k5-net-io/HOST-TESTS-MACOS.md` says. It
//! refuses to run if any interface already has an address in 198.18.0.0/15 or 2001:2::/48.
//!
//! ```text
//!   loop a: utun A  198.18.0.1 -> 198.18.0.2, 2001:2:0:5::1 -> ::2   UDP 127.0.0.1:pa
//!   loop b: utun B  198.18.0.2 -> 198.18.0.1, 2001:2:0:5::2 -> ::1   UDP 127.0.0.1:pb
//!   forwarders 127.0.0.1:f1 and 127.0.0.1:f2 between them: two paths
//!   loop a routes 198.18.0.2/31 and 2001:2:0:5::2/127 through utun A; loop b
//!   198.18.0.0/31 and 2001:2:0:5::/127 through utun B
//! ```
//!
//! macOS has no network namespaces, so both ends' inner addresses are this machine's
//! own. Each utun is point to point with the other end's address as its far end, which
//! gives the kernel a route to that address through the utun, and every socket here (and
//! `ping`) is scoped to its utun (`IP_BOUND_IF`), the receiving ones too. Whether the
//! kernel then sends through the utun, rather than delivering to its own address
//! directly, is part of what this measures: **every check also requires the loops'
//! counters to show the traffic crossed them** (sealed by one, opened by the other), and
//! fails if it didn't. Both loops' sockets are on 127.0.0.1, and the path rules compare IP
//! addresses (a request from one's own address is refused), so each loop is given an
//! address map (`Dataplane::set_address_map`): a is 198.19.0.1 and b 198.19.0.2 to its
//! path manager, at the real ports.
//!
//! The checks, on paths of up to 1472 (inner MTU 1440): the sessions up and a path
//! validated by a probe before data; each loop's own routes; ping both ways, IPv4 and
//! IPv6; bulk TCP both ways for 5 seconds (Gb/s, and the CPU time of each loop thread);
//! UDP at 20,000 datagrams of 1200 bytes a second for 3 seconds both ways, with loss
//! counted from sequence numbers. Then **failover**: UDP at 2,000 a second from a to b,
//! the forwarder that carries a's path in use stops forwarding (a socket-level cut: it
//! drops what it receives), and starts again 5 seconds later: a's data moves to the other
//! path, the longest outage is measured, the cut path is Validated again. Each loop's
//! counters (paths, probes, pacing, the latency queue) are printed. Then the utuns are
//! closed and must be gone.
//!
//! v3 adds: bulk TCP under 0.3 Gb/s is a failure; during the bulk transfer from a to b,
//! a small UDP echo's round trip (p50, p99) between the two utuns; and the environment
//! variable `K5_SNDBUF` (bytes) sets each loop socket's send buffer, so the
//! package runs the program twice, with the system's send buffer and with 64 KB. One
//! lane: a utun is one queue, so a second lane could only take packets from the first
//! lane's reader one by one, or read the same descriptor and split a flow's packets
//! between threads.
//!
//! **Numbers are indicative only:** one machine, both ends on it, loopback between them,
//! no tuning. Built with the `bench-loop` profile: release optimizations, debug
//! assertions off in every crate but `k5-net` (the `dev-static-peers` feature needs them
//! there). The first lines record the CPU model, its core count, the macOS version and
//! the firewall's state, and no host name.

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("first_light_macos runs on macOS only");
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
fn main() {
    let ok = mac::run();
    println!(
        "first-light-macos: {}",
        if ok { "PASSED" } else { "FAILED" }
    );
    std::process::exit(if ok { 0 } else { 1 });
}

#[cfg(target_os = "macos")]
mod mac {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use k5net_daemon::Peer;
    use k5net_daemon::dataplane::{Dataplane, Settings, Stats};
    use k5net_daemon::keyfile::NodeKey;
    use k5net_daemon::paths;
    use k5net_daemon::random::OsEntropy;
    use k5net_io::macos::{self, UdpStats, Utun};
    use k5net_io::route::Prefix;
    use k5p_crypto::RustCrypto;

    const NETWORK: [u8; 32] = [7; 32];
    const PATH: usize = 1472;
    const TUN_MTU: u32 = 1440;

    /// A read-only command with fixed arguments, for the record (never to change
    /// anything): its standard output, trimmed, or what went wrong.
    fn fact(cmd: &str, args: &[&str]) -> String {
        match Command::new(cmd).args(args).output() {
            Ok(o) => {
                let mut s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if !o.status.success() {
                    s.push_str(&format!(" [{}]", o.status));
                }
                s
            }
            Err(e) => format!("[{cmd}: {e}]"),
        }
    }

    /// Runs a test tool (ping) for at most `secs`; its output and whether it succeeded.
    fn tool(cmd: &str, args: &[&str], secs: u64) -> (bool, String) {
        let mut child = Command::new(cmd)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{cmd}: {e}"));
        let t0 = Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break Some(s);
            }
            if t0.elapsed() > Duration::from_secs(secs) {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut out = String::new();
        if let Some(mut o) = child.stdout.take() {
            let _ = o.read_to_string(&mut out);
        }
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut out);
        }
        let out = out.replace('\n', " | ");
        match status {
            Some(s) => (s.success(), out),
            None => (false, format!("killed after {secs} s: {out}")),
        }
    }

    fn ours(a: &IpAddr) -> bool {
        match a {
            IpAddr::V4(a) => a.octets()[0] == 198 && (a.octets()[1] & 0xfe) == 18,
            IpAddr::V6(a) => a.segments()[..3] == [0x2001, 2, 0],
        }
    }

    fn utuns() -> Vec<String> {
        let mut v: Vec<String> = macos::interfaces()
            .expect("getifaddrs")
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| n.starts_with("utun"))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    fn guard() {
        assert!(macos::is_root(), "run as root (HOST-TESTS-MACOS.md)");
        for (name, a) in macos::interfaces().expect("getifaddrs") {
            if let Some(a) = a {
                assert!(
                    !ours(&a),
                    "{name} already has {a}, in 198.18.0.0/15 or 2001:2::/48: refusing to run"
                );
            }
        }
        for tool in ["/sbin/ping", "/sbin/ping6"] {
            assert!(std::path::Path::new(tool).exists(), "{tool} is missing");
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

    #[derive(Clone, Default)]
    struct Shared {
        stats: Stats,
        udp: Option<UdpStats>,
        cpu: Duration,
        /// A direct path to the peer is Validated.
        ready: bool,
        /// Direct paths to the peer Validated or Suspect.
        validated: usize,
        /// The real address the path data goes on leads to.
        current: Option<SocketAddr>,
        /// The path manager's, the adapter's and the sender's counters, one line.
        more: String,
    }

    /// A UDP forwarder between the loops: one path. It drops everything while `cut`.
    struct Fwd {
        addr: SocketAddr,
        cut: Arc<AtomicBool>,
        halt: Arc<AtomicBool>,
        thread: Option<JoinHandle<u64>>,
    }

    impl Fwd {
        fn new() -> (Fwd, UdpSocket) {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            let addr = sock.local_addr().unwrap();
            (
                Fwd {
                    addr,
                    cut: Arc::new(AtomicBool::new(false)),
                    halt: Arc::new(AtomicBool::new(false)),
                    thread: None,
                },
                sock,
            )
        }

        /// Forwards between `a` and `b` until halted; returns how many it dropped.
        fn start(&mut self, sock: UdpSocket, a: SocketAddr, b: SocketAddr) {
            let (cut, halt) = (self.cut.clone(), self.halt.clone());
            self.thread = Some(std::thread::spawn(move || {
                let mut buf = vec![0u8; 65536];
                let mut dropped = 0;
                while !halt.load(Ordering::Relaxed) {
                    let Ok((n, from)) = sock.recv_from(&mut buf) else {
                        continue;
                    };
                    let to = if from == a {
                        b
                    } else if from == b {
                        a
                    } else {
                        continue;
                    };
                    if cut.load(Ordering::Relaxed) {
                        dropped += 1;
                        continue;
                    }
                    let _ = sock.send_to(&buf[..n], to);
                }
                dropped
            }));
        }

        fn stop(&mut self) -> u64 {
            self.halt.store(true, Ordering::Relaxed);
            self.thread.take().map_or(0, |t| t.join().unwrap())
        }
    }

    /// The path address of loop a (`a`) or b at `port`.
    fn path_addr(a: bool, port: u16) -> SocketAddr {
        let ip = if a { [198, 19, 0, 1] } else { [198, 19, 0, 2] };
        SocketAddr::from((ip, port))
    }

    /// One data loop, on its own thread.
    struct Loop {
        name: &'static str,
        utun: String,
        index: u32,
        v4: Ipv4Addr,
        v6: Ipv6Addr,
        halt: Arc<AtomicBool>,
        shared: Arc<Mutex<Shared>>,
        thread: Option<JoinHandle<std::io::Result<()>>>,
    }

    impl Loop {
        fn now(&self) -> Shared {
            self.shared.lock().unwrap().clone()
        }

        fn local(&self, v6: bool) -> IpAddr {
            if v6 { self.v6.into() } else { self.v4.into() }
        }

        fn stop(&mut self) -> std::io::Result<()> {
            self.halt.store(true, Ordering::Relaxed);
            self.thread.take().map_or(Ok(()), |t| t.join().unwrap())
        }
    }

    fn peer(key: &NodeKey, at: &[SocketAddr], last: u8) -> Peer {
        let p = RustCrypto;
        Peer {
            id: key.peer_id,
            static_key: key.static_public(&p),
            kem_key: Box::new(key.kem(&p).ek),
            endpoint: at[0],
            also: at[1..].to_vec(),
            inner: vec![
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, last)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 5, 0, 0, 0, u16::from(last))),
            ],
            path_size: PATH,
        }
    }

    fn utun(me: u8, far: u8) -> Utun {
        let u = Utun::open().expect("open a utun (as root)");
        u.set_mtu(TUN_MTU).expect("SIOCSIFMTU");
        u.set_ipv4_p2p(
            Ipv4Addr::new(198, 18, 0, me),
            Ipv4Addr::new(198, 18, 0, far),
            32,
        )
        .expect("SIOCAIFADDR");
        u.set_ipv6_p2p(
            Ipv6Addr::new(0x2001, 2, 0, 5, 0, 0, 0, u16::from(me)),
            Ipv6Addr::new(0x2001, 2, 0, 5, 0, 0, 0, u16::from(far)),
        )
        .expect("SIOCAIFADDR_IN6");
        u.set_up().expect("SIOCSIFFLAGS");
        u
    }

    fn start(
        name: &'static str,
        me: u8,
        mut dp: Dataplane<Utun, OsEntropy>,
        utun: String,
        start: Instant,
        peer: [u8; 16],
    ) -> Loop {
        let halt = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (s2, sh2) = (halt.clone(), shared.clone());
        let thread = std::thread::spawn(move || {
            dp.run(
                &s2,
                || start.elapsed().as_millis() as u64,
                |dp| {
                    let now = start.elapsed().as_millis() as u64;
                    let views = dp.paths_of(&peer, now);
                    let validated = views
                        .iter()
                        .filter(|v| {
                            matches!(v.via, k5net_path::Via::Direct { .. })
                                && v.table == k5net_path::Table::Pair
                                && v.state != k5net_path::State::Probing
                        })
                        .count();
                    let current = dp.current_path(&peer, now).and_then(|v| match v.via {
                        k5net_path::Via::Direct { remote, .. } => {
                            Some(dp.real_addr(paths::socket_of(remote)))
                        }
                        k5net_path::Via::Relayed(_) => None,
                    });
                    let (pc, ps) = dp.path_stats();
                    let t = dp.traffic(&peer).map(|t| {
                        format!(
                            "traffic {:?} pacer on {} {:?}",
                            t.stats(),
                            t.pacer().is_on(),
                            t.pacer().stats()
                        )
                    });
                    let more = format!(
                        "paths {pc:?} adapter {ps:?} {} ecn {:?} views {views:?}",
                        t.unwrap_or_default(),
                        dp.ecn_counts()
                    );
                    let mut s = sh2.lock().unwrap();
                    s.stats = dp.stats();
                    s.udp = dp.udp_stats().0;
                    s.cpu = macos::thread_cpu_time().unwrap_or_default();
                    s.ready = dp.path_ready(&peer, now);
                    s.validated = validated;
                    s.current = current;
                    s.more = more;
                },
            )
        });
        Loop {
            name,
            index: macos::if_index(&utun).expect("the utun's index"),
            utun,
            v4: Ipv4Addr::new(198, 18, 0, me),
            v6: Ipv6Addr::new(0x2001, 2, 0, 5, 0, 0, 0, u16::from(me)),
            halt,
            shared,
            thread: Some(thread),
        }
    }

    /// The loops' counters moved by at least `n` packets from `src` to `dst`: sealed by
    /// one, opened by the other.
    fn crossed(src: (&Shared, &Shared), dst: (&Shared, &Shared), n: u64) -> (bool, String) {
        let sealed = src.1.stats.sealed - src.0.stats.sealed;
        let opened = dst.1.stats.opened - dst.0.stats.opened;
        (
            sealed >= n && opened >= n,
            format!("loops: {sealed} sealed, {opened} opened (at least {n} wanted)"),
        )
    }

    /// A 64-byte UDP datagram every 10 ms for `secs` from `s` to an echo at `to`; the
    /// round trips of those that came back: p50, p99, max (ms).
    fn latency(s: &UdpSocket, to: SocketAddr, secs: u64) -> String {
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

    pub fn run() -> bool {
        guard();
        let mut r = Report { ok: true };
        println!(
            "machine: cpu {} x{}; macOS {}",
            fact("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]),
            fact("/usr/sbin/sysctl", &["-n", "hw.ncpu"]),
            fact("/usr/bin/sw_vers", &["-productVersion"])
        );
        println!(
            "firewall: {}; pf: {}",
            fact(
                "/usr/libexec/ApplicationFirewall/socketfilterfw",
                &["--getglobalstate"]
            ),
            fact("/sbin/pfctl", &["-s", "info"])
                .lines()
                .find(|l| l.starts_with("Status"))
                .unwrap_or("(no status line)")
        );
        let sndbuf: Option<usize> = std::env::var("K5_SNDBUF")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|n| *n > 0);
        println!(
            "numbers are indicative only: one machine, both loops on it, loopback between them; release build, debug assertions on in k5-net only: {}; socket send buffer {}",
            cfg!(debug_assertions),
            sndbuf.map_or("the system's".to_string(), |n| format!("{n} bytes"))
        );
        let before = utuns();
        println!("utuns before: {before:?}");

        let t0 = Instant::now();
        let (ka, kb) = (NodeKey::generate().unwrap(), NodeKey::generate().unwrap());
        let (ua, ub) = (utun(1, 2), utun(2, 1));
        let (na, nb) = (ua.name().to_owned(), ub.name().to_owned());
        println!("utun a: {na}; utun b: {nb}");
        let (ia, ib) = (
            macos::if_index(&na).expect("utun a's index"),
            macos::if_index(&nb).expect("utun b's index"),
        );
        let settings = |gro, mesh: [&str; 2]| {
            let mut s = Settings::new(NETWORK, gro);
            s.tun_mtu = TUN_MTU as usize;
            s.send_buffer = sndbuf;
            s.mesh = mesh.iter().map(|m| m.parse::<Prefix>().unwrap()).collect();
            s
        };
        let (sa, sb) = (
            settings(ua.gro(), ["198.18.0.2/31", "2001:2:0:5::2/127"]),
            settings(ub.gro(), ["198.18.0.0/31", "2001:2:0:5::/127"]),
        );
        let lo = ["127.0.0.1:0".parse().unwrap()];
        let (mut f1, s1) = Fwd::new();
        let (mut f2, s2) = Fwd::new();
        let ports = [f1.addr.port(), f2.addr.port()];
        let b_at: Vec<SocketAddr> = ports.iter().map(|p| path_addr(false, *p)).collect();
        let a_at: Vec<SocketAddr> = ports.iter().map(|p| path_addr(true, *p)).collect();
        let mut a =
            Dataplane::new(&ka, sa, ua, &lo, vec![peer(&kb, &b_at, 2)], OsEntropy, 0).unwrap();
        let mut b =
            Dataplane::new(&kb, sb, ub, &lo, vec![peer(&ka, &a_at, 1)], OsEntropy, 0).unwrap();
        let (pa, pb) = (a.local_addrs()[0], b.local_addrs()[0]);
        a.set_address_map(
            vec![
                (pa, path_addr(true, pa.port())),
                (f1.addr, b_at[0]),
                (f2.addr, b_at[1]),
            ],
            0,
        );
        b.set_address_map(
            vec![
                (pb, path_addr(false, pb.port())),
                (f1.addr, a_at[0]),
                (f2.addr, a_at[1]),
            ],
            0,
        );
        f1.start(s1, pa, pb);
        f2.start(s2, pa, pb);
        for (dp, idx, name) in [(&mut a, ia, "a"), (&mut b, ib, "b")] {
            let routes = dp.install_routes(idx);
            r.check(
                &format!("loop {name} set its routes through its utun (Link form)"),
                routes.is_ok(),
                &format!("{routes:?}"),
            );
            dp.watch_network(Some(idx), 0).expect("the event socket");
            println!(
                "loop {name}: socket set-up warnings {:?}",
                dp.setup_warnings()
            );
        }
        for (far, idx, name) in [
            ("198.18.0.3", ia, "a"),
            ("2001:2:0:5::3", ia, "a"),
            ("198.18.0.0", ib, "b"),
            ("2001:2:0:5::", ib, "b"),
        ] {
            let got = macos::route::lookup(far.parse().unwrap());
            r.check(
                &format!("the kernel routes {far} through loop {name}'s utun"),
                got.as_ref().is_ok_and(|x| x.index == idx),
                &format!("{got:?}"),
            );
        }
        let now = t0.elapsed().as_millis() as u64;
        a.connect(&kb.peer_id, now).unwrap();
        let mut la = start("a", 1, a, na.clone(), t0, kb.peer_id);
        let mut lb = start("b", 2, b, nb.clone(), t0, ka.peer_id);

        // Up: the restricted session of first contact, then the normal one, and a path
        // validated by a probe before any data.
        let up = Instant::now();
        while la.now().stats.established < 2
            || lb.now().stats.established < 2
            || !la.now().ready
            || !lb.now().ready
        {
            if up.elapsed() > Duration::from_secs(15) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let (ea, eb) = (la.now().stats.established, lb.now().stats.established);
        r.check(
            "sessions up and a path validated",
            ea >= 2 && eb >= 2 && la.now().ready && lb.now().ready,
            &format!(
                "{ea} and {eb} sessions after {:.2} s; probes out {} and {}",
                up.elapsed().as_secs_f64(),
                la.now().stats.probes_out,
                lb.now().stats.probes_out
            ),
        );

        for v6 in [false, true] {
            for (src, dst) in [(&la, &lb), (&lb, &la)] {
                let (s0, d0) = (src.now(), dst.now());
                let to = dst.local(v6).to_string();
                let (ok, out) = if v6 {
                    tool(
                        "/sbin/ping6",
                        &["-c", "5", "-i", "0.2", "-B", &src.utun, &to],
                        15,
                    )
                } else {
                    tool(
                        "/sbin/ping",
                        &["-c", "5", "-i", "0.2", "-t", "10", "-b", &src.utun, &to],
                        15,
                    )
                };
                std::thread::sleep(Duration::from_millis(200));
                let (go, back) = (
                    crossed((&s0, &src.now()), (&d0, &dst.now()), 5),
                    crossed((&d0, &dst.now()), (&s0, &src.now()), 5),
                );
                r.check(
                    &format!("ping {} -> {to}", src.name),
                    ok && go.0 && back.0,
                    &format!("{out}; there: {}; back: {}", go.1, back.1),
                );
            }
        }

        for (src, dst) in [(&la, &lb), (&lb, &la)] {
            let (s0, d0) = (src.now(), dst.now());
            let l = TcpListener::bind(SocketAddr::new(dst.local(false), 0)).unwrap();
            macos::bind_to_interface(&l, false, dst.index).unwrap();
            let to = l.local_addr().unwrap();
            let got = Arc::new(AtomicU64::new(0));
            let g2 = got.clone();
            let rx = std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = vec![0u8; 1 << 20];
                let t = Instant::now();
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    g2.fetch_add(n as u64, Ordering::Relaxed);
                }
                t.elapsed().as_secs_f64()
            });
            // During a's bulk transfer to b: a small UDP echo's round trip, utun to utun.
            let echo = (src.name == la.name).then(|| {
                let es = UdpSocket::bind(SocketAddr::new(dst.local(false), 0)).unwrap();
                macos::bind_to_interface(&es, false, dst.index).unwrap();
                let eto = es.local_addr().unwrap();
                es.set_read_timeout(Some(Duration::from_secs(7))).unwrap();
                std::thread::spawn(move || {
                    let mut b = [0u8; 256];
                    while let Ok((n, f)) = es.recv_from(&mut b) {
                        let _ = es.send_to(&b[..n], f);
                    }
                });
                let cs = UdpSocket::bind(SocketAddr::new(src.local(false), 0)).unwrap();
                macos::bind_to_interface(&cs, false, src.index).unwrap();
                std::thread::spawn(move || latency(&cs, eto, 4))
            });
            let detail = match macos::tcp_connect_bound(to, src.index) {
                Ok(mut s) => {
                    let buf = vec![0x5au8; 1 << 20];
                    let t = Instant::now();
                    let mut sent = 0u64;
                    while t.elapsed() < Duration::from_secs(5) {
                        if s.write_all(&buf).is_err() {
                            break;
                        }
                        sent += buf.len() as u64;
                    }
                    let _ = s.shutdown(std::net::Shutdown::Both);
                    let secs = t.elapsed().as_secs_f64();
                    let rsecs = rx.join().unwrap();
                    let bytes = got.load(Ordering::Relaxed);
                    let (s1, d1) = (src.now(), dst.now());
                    let c = crossed((&s0, &s1), (&d0, &d1), bytes / 1440);
                    let cpu = |a: &Shared, b: &Shared| (b.cpu - a.cpu).as_secs_f64();
                    let line = format!(
                        "sent {:.2} Gb/s ({sent} bytes in {secs:.2} s); received {:.2} Gb/s ({bytes} bytes in {rsecs:.2} s); loop cpu {} {:.2} s, {} {:.2} s; {}",
                        sent as f64 * 8.0 / secs / 1e9,
                        bytes as f64 * 8.0 / rsecs.max(1e-9) / 1e9,
                        src.name,
                        cpu(&s0, &s1),
                        dst.name,
                        cpu(&d0, &d1),
                        c.1
                    );
                    (bytes > 0 && c.0, line)
                }
                Err(e) => (false, format!("connect: {e}")),
            };
            let gbps = detail
                .1
                .strip_prefix("sent ")
                .and_then(|x| x.split_once("received "))
                .and_then(|(_, x)| x.split_whitespace().next())
                .and_then(|g| g.parse::<f64>().ok())
                .unwrap_or(0.0);
            r.check(
                &format!("bulk tcp {} -> {}, at least 0.3 Gb/s", src.name, dst.name),
                detail.0 && gbps >= 0.3,
                &detail.1,
            );
            if let Some(e) = echo {
                let lat = e.join().unwrap();
                println!(
                    "latency under bulk tcp {} -> {}, send buffer {}: {lat}",
                    src.name,
                    dst.name,
                    sndbuf.map_or("the system's".to_string(), |n| format!("{n} bytes"))
                );
            }
        }

        for (src, dst) in [(&la, &lb), (&lb, &la)] {
            let (s0, d0) = (src.now(), dst.now());
            let rxs = UdpSocket::bind(SocketAddr::new(dst.local(false), 0)).unwrap();
            macos::bind_to_interface(&rxs, false, dst.index).unwrap();
            rxs.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let to = rxs.local_addr().unwrap();
            let rx = std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let mut seen = std::collections::HashSet::new();
                let mut max = 0u64;
                while let Ok(n) = rxs.recv(&mut buf) {
                    if n >= 8 {
                        let seq = u64::from_be_bytes(buf[..8].try_into().unwrap());
                        seen.insert(seq);
                        max = max.max(seq + 1);
                    }
                }
                (seen.len() as u64, max)
            });
            let txs = UdpSocket::bind(SocketAddr::new(src.local(false), 0)).unwrap();
            macos::bind_to_interface(&txs, false, src.index).unwrap();
            let (rate, secs, size) = (20_000u64, 3u64, 1200usize);
            let mut buf = vec![0u8; size];
            let t = Instant::now();
            let mut refused = 0;
            for seq in 0..rate * secs {
                let due = Duration::from_nanos(seq * 1_000_000_000 / rate);
                while t.elapsed() < due {
                    std::hint::spin_loop();
                }
                buf[..8].copy_from_slice(&seq.to_be_bytes());
                if txs.send_to(&buf, to).is_err() {
                    refused += 1;
                }
            }
            let (got, max) = rx.join().unwrap();
            let total = rate * secs;
            let c = crossed((&s0, &src.now()), (&d0, &dst.now()), got);
            let loss = 100.0 * (total - got.min(total)) as f64 / total as f64;
            r.check(
                &format!("udp {} -> {} at {rate}/s", src.name, dst.name),
                got > 0 && c.0,
                &format!(
                    "sent {total} ({refused} refused by the kernel), received {got} (highest {max}): loss {loss:.3}%; {}",
                    c.1
                ),
            );
        }

        // Failover: UDP from a to b at 2000 a second for 12 s; the forwarder carrying a's
        // path in use is cut after 3 s and restored 5 s later.
        {
            let (rate, secs) = (2_000u64, 12u64);
            let rxs = UdpSocket::bind(SocketAddr::new(lb.local(false), 0)).unwrap();
            macos::bind_to_interface(&rxs, false, lb.index).unwrap();
            rxs.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let to = rxs.local_addr().unwrap();
            let rx = std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let mut seen = Vec::new();
                while let Ok(n) = rxs.recv(&mut buf) {
                    if n >= 8 {
                        seen.push(u64::from_be_bytes(buf[..8].try_into().unwrap()));
                    }
                }
                seen
            });
            let txs = UdpSocket::bind(SocketAddr::new(la.local(false), 0)).unwrap();
            macos::bind_to_interface(&txs, false, la.index).unwrap();
            let s0 = la.now();
            let mut buf = vec![0u8; 200];
            let t = Instant::now();
            let mut cut: Option<(&Fwd, Option<SocketAddr>)> = None;
            let mut moved = None;
            for seq in 0..rate * secs {
                let due = Duration::from_nanos(seq * 1_000_000_000 / rate);
                while t.elapsed() < due {
                    std::hint::spin_loop();
                }
                buf[..8].copy_from_slice(&seq.to_be_bytes());
                let _ = txs.send_to(&buf, to);
                if seq == 3 * rate {
                    let cur = la.now().current;
                    let f = if cur == Some(f2.addr) { &f2 } else { &f1 };
                    f.cut.store(true, Ordering::Relaxed);
                    println!(
                        "failover: a's path in use leads to {cur:?}; cutting {}",
                        f.addr
                    );
                    cut = Some((f, cur));
                }
                if seq == 8 * rate {
                    let now_on = la.now().current;
                    moved = Some(now_on);
                    if let Some((f, _)) = cut {
                        f.cut.store(false, Ordering::Relaxed);
                    }
                }
            }
            let mut seen = rx.join().unwrap();
            seen.sort_unstable();
            seen.dedup();
            let mut longest = 0;
            let mut prev: Option<u64> = None;
            for &q in &seen {
                longest = longest.max(prev.map_or(q, |p| q - p - 1));
                prev = Some(q);
            }
            let gap_ms = longest * 1000 / rate;
            let s1 = la.now();
            let before = cut.and_then(|(_, c)| c);
            let after = moved.flatten();
            println!(
                "failover: {} of {} received, longest gap {gap_ms} ms; duplicated {}; path in use {before:?} -> {after:?}",
                seen.len(),
                rate * secs,
                s1.stats.duplicated - s0.stats.duplicated
            );
            r.check(
                "a's data moved to the other path while the first was cut",
                after.is_some() && after != before,
                &format!("{before:?} -> {after:?}"),
            );
            r.check(
                "the longest outage across the cut is at most 2.5 s",
                gap_ms <= 2_500,
                &format!("{gap_ms} ms"),
            );
            r.check(
                "a duplicated packets on the next path while the cut one was Suspect",
                s1.stats.duplicated > s0.stats.duplicated,
                "",
            );
            let back = Instant::now();
            while la.now().validated < 2 && back.elapsed() < Duration::from_secs(45) {
                let _ = txs.send_to(&buf, to);
                std::thread::sleep(Duration::from_millis(50));
            }
            r.check(
                "the cut path is Validated again once restored",
                la.now().validated >= 2,
                &format!("after {:.1} s", back.elapsed().as_secs_f64()),
            );
        }

        for l in [&la, &lb] {
            let s = l.now();
            println!("loop {}: {:?}", l.name, s.stats);
            println!("loop {} socket: {:?}", l.name, s.udp);
            println!("loop {} paths and traffic: {}", l.name, s.more);
        }
        let ea = la.stop();
        let eb = lb.stop();
        println!("forwarders dropped {} and {}", f1.stop(), f2.stop());
        r.check(
            "loops stopped cleanly",
            ea.is_ok() && eb.is_ok(),
            &format!("{ea:?} {eb:?}"),
        );
        // The loops owned the utuns: they are closed now, and must be gone.
        let deadline = Instant::now() + Duration::from_secs(5);
        while (macos::if_index(&na).is_ok() || macos::if_index(&nb).is_ok())
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        let after = utuns();
        println!("utuns after: {after:?}");
        r.check("both utuns gone", after == before, "");
        r.ok
    }
}
