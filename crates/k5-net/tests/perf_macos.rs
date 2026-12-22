//! The data path's throughput on a Mac, through two utuns: two k5net data loops in one
//! process, as the macOS first light runs them, with one variant of the loop chosen by
//! the command line, so that a batch of runs compares them on one machine. Built only
//! with the `host-tests` feature; run as root from a macOS batch package
//! one build folder per variant. It refuses to
//! run if any interface already has an address in 198.18.0.0/15 or 2001:2::/48.
//!
//! ```text
//!   loop a: utun A 198.18.0.1 -> 198.18.0.2   UDP 127.0.0.1:pa ─┐ direct, or through
//!   loop b: utun B 198.18.0.2 -> 198.18.0.1   UDP 127.0.0.1:pb ─┘ a forwarder thread
//! ```
//!
//! Every socket of the test traffic is scoped to its utun (`IP_BOUND_IF`), as in the
//! first light, and every result requires the loops' counters to show the traffic
//! crossed them. The run: sessions up and a path validated; bulk TCP from a to b over one
//! connection for `--secs` (8) seconds, with a 64-byte UDP echo every 10 ms between the
//! utuns from its second second (p50, p99); then, with `--timing`, the same again for 5
//! seconds with the loops' stage timers on. Reported for the measured interval: Gb/s
//! received; each loop thread's CPU time and the whole process's (both ends, the TCP
//! sender and receiver, and the forwarder share this one Mac); each loop's passes and
//! waits; utun read and write system calls (and the reads that found nothing) and
//! packets; UDP `sendmsg_x`/`recvmsg_x` calls and packets; with timing, nanoseconds a
//! packet in each stage. The last line is `RESULT ...`, then `perf-macos: PASSED` (or
//! FAILED: no sessions, under 0.05 Gb/s, or traffic that didn't cross the loops).
//!
//! Variants (each off by default):
//! - `--forwarder`: the loops' UDP goes through a forwarder thread (recv, then send), as
//!   the first light's two paths do; without it, straight between the loops' sockets.
//! - `--kqueue`: the loops wait in a kqueue made once ([`Wait::kqueue`]), not poll(2).
//! - `--spin US`: the loops pass again for up to `US` microseconds before waiting.
//! - `--interactive`: the loop threads run in QoS class user-interactive.
//! - `--utun-batch`: utun reads and writes by `recvmsg_x`/`sendmsg_x`, up to 64 packets a
//!   call, if the kernel takes them on the utun's socket (it says if it refused).
//! - `--sndbuf BYTES`: each loop socket's send buffer.
//!
//! Numbers are indicative only: one machine, both ends on it, loopback between them.
//! Built with the `bench-loop` profile (release, debug assertions only in `k5-net`, which
//! the `dev-static-peers` feature needs). The first lines record the CPU, its core count
//! and the macOS version, and no host name.

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("perf_macos runs on macOS only (Linux: perf_host)");
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
fn main() {
    let ok = mac::run();
    println!("perf-macos: {}", if ok { "PASSED" } else { "FAILED" });
    std::process::exit(if ok { 0 } else { 1 });
}

#[cfg(target_os = "macos")]
mod mac {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use k5net_daemon::Peer;
    use k5net_daemon::dataplane::{Dataplane, Settings, Stages, Stats, Wait};
    use k5net_daemon::keyfile::NodeKey;
    use k5net_daemon::random::OsEntropy;
    use k5net_io::macos::{self, UdpStats, Utun, UtunStats};
    use k5net_io::route::Prefix;
    use k5p_crypto::RustCrypto;

    const NETWORK: [u8; 32] = [7; 32];
    const PATH: usize = 1472;
    const TUN_MTU: u32 = 1440;

    #[derive(Clone, Default, Debug)]
    struct Opts {
        forwarder: bool,
        kqueue: bool,
        spin_us: u32,
        interactive: bool,
        utun_batch: bool,
        sndbuf: Option<usize>,
        secs: u64,
        timing: bool,
        label: String,
    }

    fn opts() -> Opts {
        let mut o = Opts {
            secs: 8,
            label: "run".into(),
            ..Opts::default()
        };
        let a: Vec<String> = std::env::args().skip(1).collect();
        let mut i = 0;
        while i < a.len() {
            let val = |i: usize| -> &str { a.get(i + 1).map_or("", String::as_str) };
            match a[i].as_str() {
                "--forwarder" => o.forwarder = true,
                "--kqueue" => o.kqueue = true,
                "--interactive" => o.interactive = true,
                "--utun-batch" => o.utun_batch = true,
                "--timing" => o.timing = true,
                "--spin" => {
                    o.spin_us = val(i).parse().expect("--spin US");
                    i += 1;
                }
                "--sndbuf" => {
                    o.sndbuf = Some(val(i).parse().expect("--sndbuf BYTES"));
                    i += 1;
                }
                "--secs" => {
                    o.secs = val(i).parse().expect("--secs N");
                    i += 1;
                }
                "--label" => {
                    o.label = val(i).to_string();
                    i += 1;
                }
                other => panic!("unknown option {other}"),
            }
            i += 1;
        }
        o
    }

    fn fact(cmd: &str, args: &[&str]) -> String {
        match Command::new(cmd).args(args).output() {
            Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
            Err(e) => format!("[{cmd}: {e}]"),
        }
    }

    fn ours(a: &IpAddr) -> bool {
        match a {
            IpAddr::V4(a) => a.octets()[0] == 198 && (a.octets()[1] & 0xfe) == 18,
            IpAddr::V6(a) => a.segments()[..2] == [0x2001, 2],
        }
    }

    fn guard() {
        assert!(macos::is_root(), "run as root");
        for (name, a) in macos::interfaces().expect("getifaddrs") {
            if let Some(a) = a {
                assert!(
                    !ours(&a),
                    "{name} already has {a}, in 198.18.0.0/15 or 2001:2::/48: refusing to run"
                );
            }
        }
    }

    /// What a loop's thread publishes.
    #[derive(Clone, Copy, Default)]
    struct Snap {
        stats: Stats,
        udp: Option<UdpStats>,
        utun: UtunStats,
        stages: Stages,
        cpu: Duration,
        ready: bool,
    }

    struct Loop {
        index: u32,
        v4: Ipv4Addr,
        halt: Arc<AtomicBool>,
        timing: Arc<AtomicBool>,
        snap: Arc<Mutex<Snap>>,
        thread: Option<JoinHandle<std::io::Result<()>>>,
    }

    impl Loop {
        fn now(&self) -> Snap {
            *self.snap.lock().unwrap()
        }

        fn stop(&mut self) -> std::io::Result<()> {
            self.halt.store(true, Ordering::Relaxed);
            self.thread.take().map_or(Ok(()), |t| t.join().unwrap())
        }
    }

    fn peer(key: &NodeKey, at: SocketAddr, last: u8) -> Peer {
        let p = RustCrypto;
        Peer {
            id: key.peer_id,
            static_key: key.static_public(&p),
            kem_key: Box::new(key.kem(&p).ek),
            endpoint: at,
            also: Vec::new(),
            inner: vec![
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, last)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 5, 0, 0, 0, u16::from(last))),
            ],
            path_size: PATH,
        }
    }

    fn utun(me: u8, far: u8, batch: bool) -> Utun {
        let mut u = Utun::open().expect("open a utun (as root)");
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
        if batch {
            u.set_batched(true).expect("batched utun");
        }
        u
    }

    fn path_addr(a: bool, port: u16) -> SocketAddr {
        let ip = if a { [198, 19, 0, 1] } else { [198, 19, 0, 2] };
        SocketAddr::from((ip, port))
    }

    fn free_port() -> u16 {
        UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn start(
        me: u8,
        mut dp: Dataplane<Utun, OsEntropy>,
        name: &str,
        t0: Instant,
        peer: [u8; 16],
    ) -> Loop {
        let halt = Arc::new(AtomicBool::new(false));
        let timing = Arc::new(AtomicBool::new(false));
        let snap = Arc::new(Mutex::new(Snap::default()));
        let (h2, t2, s2) = (halt.clone(), timing.clone(), snap.clone());
        let thread = std::thread::spawn(move || {
            let mut timing_on = false;
            dp.run(
                &h2,
                || t0.elapsed().as_millis() as u64,
                |dp| {
                    let want = t2.load(Ordering::Relaxed);
                    if want != timing_on {
                        dp.set_timing(want);
                        timing_on = want;
                    }
                    let now = t0.elapsed().as_millis() as u64;
                    let mut s = s2.lock().unwrap();
                    s.stats = dp.stats();
                    s.udp = dp.udp_stats().0;
                    s.utun = dp.tun().stats();
                    s.stages = dp.stages();
                    s.cpu = macos::thread_cpu_time().unwrap_or_default();
                    s.ready = dp.path_ready(&peer, now);
                },
            )
        });
        Loop {
            index: macos::if_index(name).expect("the utun's index"),
            v4: Ipv4Addr::new(198, 18, 0, me),
            halt,
            timing,
            snap,
            thread: Some(thread),
        }
    }

    /// A forwarder thread between two loop sockets (one recv, one send a datagram).
    fn forwarder(
        a: SocketAddr,
        b: SocketAddr,
        halt: Arc<AtomicBool>,
    ) -> (SocketAddr, JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let at = sock.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !halt.load(Ordering::Relaxed) {
                let Ok((n, from)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                let to = if from == a { b } else { a };
                let _ = sock.send_to(&buf[..n], to);
            }
        });
        (at, t)
    }

    fn process_cpu() -> f64 {
        let mut ru = std::mem::MaybeUninit::<RUsage>::uninit();
        // SAFETY: getrusage writes one `struct rusage` (whose start is laid out as
        // `RUsage` here, and which `RUsage` is as large as) into the pointer.
        let r = unsafe { getrusage(0, ru.as_mut_ptr()) };
        if r != 0 {
            return f64::NAN;
        }
        // SAFETY: getrusage succeeded and wrote the whole struct.
        let ru = unsafe { ru.assume_init() };
        let t = |s: i64, us: i32| s as f64 + f64::from(us) / 1e6;
        t(ru.utime_s, ru.utime_us) + t(ru.stime_s, ru.stime_us)
    }

    /// `struct rusage`, `<sys/resource.h>` on 64-bit macOS: two `timeval`s (8-byte
    /// seconds, 4-byte microseconds, padded to 16) and 14 longs.
    #[repr(C)]
    struct RUsage {
        utime_s: i64,
        utime_us: i32,
        _pad1: i32,
        stime_s: i64,
        stime_us: i32,
        _pad2: i32,
        _rest: [i64; 14],
    }

    unsafe extern "C" {
        fn getrusage(who: i32, usage: *mut RUsage) -> i32;
    }

    fn latency(s: &UdpSocket, to: SocketAddr, secs: u64) -> (f64, f64, usize) {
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
                .map_or(f64::NAN, |v| *v as f64 / 1000.0)
        };
        (pick(0.5), pick(0.99), rtts.len())
    }

    /// Bulk TCP from `src` to `dst` for `secs`, with the echo if `echo`: (Gb/s received,
    /// bytes, echo p50, p99, echoed).
    fn bulk(src: &Loop, dst: &Loop, secs: u64, echo: bool) -> (f64, u64, f64, f64, usize) {
        let l = TcpListener::bind(SocketAddr::new(IpAddr::V4(dst.v4), 0)).unwrap();
        macos::bind_to_interface(&l, false, dst.index).unwrap();
        let to = l.local_addr().unwrap();
        let got = Arc::new(AtomicU64::new(0));
        let g2 = got.clone();
        let rx = std::thread::spawn(move || {
            let Ok((mut s, _)) = l.accept() else {
                return 1e-9;
            };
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
        let lat = echo.then(|| {
            let es = UdpSocket::bind(SocketAddr::new(IpAddr::V4(dst.v4), 0)).unwrap();
            macos::bind_to_interface(&es, false, dst.index).unwrap();
            let eto = es.local_addr().unwrap();
            es.set_read_timeout(Some(Duration::from_secs(secs + 3)))
                .unwrap();
            std::thread::spawn(move || {
                let mut b = [0u8; 256];
                while let Ok((n, f)) = es.recv_from(&mut b) {
                    let _ = es.send_to(&b[..n], f);
                }
            });
            let cs = UdpSocket::bind(SocketAddr::new(IpAddr::V4(src.v4), 0)).unwrap();
            macos::bind_to_interface(&cs, false, src.index).unwrap();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(1));
                latency(&cs, eto, secs.saturating_sub(2).max(1))
            })
        });
        if let Ok(mut s) = macos::tcp_connect_bound(to, src.index) {
            let buf = vec![0x5au8; 1 << 20];
            let t = Instant::now();
            while t.elapsed() < Duration::from_secs(secs) {
                if s.write_all(&buf).is_err() {
                    break;
                }
            }
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
        let rsecs = rx.join().unwrap();
        let bytes = got.load(Ordering::Relaxed);
        let (p50, p99, n) = lat.map_or((f64::NAN, f64::NAN, 0), |h| h.join().unwrap());
        (
            bytes as f64 * 8.0 / rsecs.max(1e-9) / 1e9,
            bytes,
            p50,
            p99,
            n,
        )
    }

    fn per(n: u64, d: u64) -> f64 {
        n as f64 / d.max(1) as f64
    }

    /// One loop's counters over an interval, one line.
    fn line(name: &str, a: &Snap, b: &Snap, secs: f64) -> String {
        let (s0, s1) = (a.stats, b.stats);
        let (u0, u1) = (a.utun, b.utun);
        let (x0, x1) = (a.udp.unwrap_or_default(), b.udp.unwrap_or_default());
        let reads = u1.reads - u0.reads;
        let writes = u1.writes - u0.writes;
        let rcalls = u1.read_calls - u0.read_calls;
        let wcalls = u1.write_calls - u0.write_calls;
        let xs = x1.x_sends - x0.x_sends;
        let sent = x1.sent - x0.sent;
        let xr = x1.x_recvs - x0.x_recvs;
        let recv = x1.received - x0.received;
        format!(
            "loop {name}: cpu {:.2} s of {secs:.1} s; passes {} waits {} ({:.0} a second); utun reads {reads} in {rcalls} calls ({} found nothing; {:.2} packets a call), writes {writes} in {wcalls} calls ({:.2} a call), batch refused {}, write errors {}; udp sent {sent} in {xs} sendmsg_x ({:.2} a call), received {recv} in {xr} recvmsg_x ({:.2} a call); sealed {} opened {}",
            (b.cpu - a.cpu).as_secs_f64(),
            s1.passes - s0.passes,
            s1.waits - s0.waits,
            (s1.waits - s0.waits) as f64 / secs,
            u1.empty_reads - u0.empty_reads,
            per(reads, rcalls),
            per(writes, wcalls),
            u1.batch_refused,
            u1.write_errors - u0.write_errors,
            per(sent, xs),
            per(recv, xr),
            s1.sealed - s0.sealed,
            s1.opened - s0.opened,
        )
    }

    fn stages(name: &str, a: &Snap, b: &Snap) -> String {
        let (g0, g1) = (a.stages, b.stages);
        let out = (b.stats.tun_packets - a.stats.tun_packets).max(1);
        let inn = (b.stats.opened - a.stats.opened).max(1);
        let ns = |x1: u64, x0: u64, n: u64| (x1 - x0) / n;
        format!(
            "stages {name} (ns a packet; out per TUN packet {out}, in per opened {inn}): timers {} tun_read {} split {} classify {} route {} seal {} train {} send {} | recv {} open {} deliver {} output {} write {}",
            ns(g1.timers_ns, g0.timers_ns, out),
            ns(g1.tun_read_ns, g0.tun_read_ns, out),
            ns(g1.split_ns, g0.split_ns, out),
            ns(g1.classify_ns, g0.classify_ns, out),
            ns(g1.route_ns, g0.route_ns, out),
            ns(g1.seal_ns, g0.seal_ns, out),
            ns(g1.train_ns, g0.train_ns, out),
            ns(g1.send_ns, g0.send_ns, out),
            ns(g1.recv_ns, g0.recv_ns, inn),
            ns(g1.open_ns, g0.open_ns, inn),
            ns(g1.deliver_ns, g0.deliver_ns, inn),
            ns(g1.output_ns, g0.output_ns, inn),
            ns(g1.write_ns, g0.write_ns, inn),
        )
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

    pub fn run() -> bool {
        let o = opts();
        guard();
        println!(
            "machine: cpu {} x{}; macOS {}",
            fact("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]),
            fact("/usr/sbin/sysctl", &["-n", "hw.ncpu"]),
            fact("/usr/bin/sw_vers", &["-productVersion"])
        );
        println!(
            "variant {}: {o:?}; indicative only: one machine, both ends on it; debug assertions in k5-net only: {}",
            o.label,
            cfg!(debug_assertions)
        );
        let before = utuns();
        let t0 = Instant::now();
        let (ka, kb) = (NodeKey::generate().unwrap(), NodeKey::generate().unwrap());
        let (ua, ub) = (utun(1, 2, o.utun_batch), utun(2, 1, o.utun_batch));
        let (na, nb) = (ua.name().to_owned(), ub.name().to_owned());
        let (ia, ib) = (
            macos::if_index(&na).expect("utun a's index"),
            macos::if_index(&nb).expect("utun b's index"),
        );
        let settings = |gro, mesh: [&str; 2]| {
            let mut s = Settings::new(NETWORK, gro);
            s.tun_mtu = TUN_MTU as usize;
            s.send_buffer = o.sndbuf;
            s.mesh = mesh.iter().map(|m| m.parse::<Prefix>().unwrap()).collect();
            s.wait = Wait {
                kqueue: o.kqueue,
                spin_us: o.spin_us,
                interactive: o.interactive,
            };
            s
        };
        let (sa, sb) = (
            settings(ua.gro(), ["198.18.0.2/31", "2001:2:0:5::2/127"]),
            settings(ub.gro(), ["198.18.0.0/31", "2001:2:0:5::/127"]),
        );
        let (pa, pb) = (free_port(), free_port());
        let (ra, rb): (SocketAddr, SocketAddr) = (
            SocketAddr::from(([127, 0, 0, 1], pa)),
            SocketAddr::from(([127, 0, 0, 1], pb)),
        );
        let halt_fwd = Arc::new(AtomicBool::new(false));
        let mut fwd = None;
        // Where each loop sends: the other's socket, or the forwarder.
        let (a_to, b_to) = if o.forwarder {
            let (at, t) = forwarder(ra, rb, halt_fwd.clone());
            fwd = Some(t);
            (at, at)
        } else {
            (rb, ra)
        };
        let (b_path, a_path) = (path_addr(false, pb), path_addr(true, pa));
        let mut a = Dataplane::new(&ka, sa, ua, &[ra], vec![peer(&kb, b_path, 2)], OsEntropy, 0)
            .expect("loop a");
        let mut b = Dataplane::new(&kb, sb, ub, &[rb], vec![peer(&ka, a_path, 1)], OsEntropy, 0)
            .expect("loop b");
        a.set_address_map(vec![(ra, a_path), (a_to, b_path)], 0);
        b.set_address_map(vec![(rb, b_path), (b_to, a_path)], 0);
        let mut ok = true;
        for (dp, idx, name) in [(&mut a, ia, "a"), (&mut b, ib, "b")] {
            if let Err(e) = dp.install_routes(idx) {
                println!("FAIL loop {name}'s routes: {e:?}");
                ok = false;
            }
        }
        let now = t0.elapsed().as_millis() as u64;
        a.connect(&kb.peer_id, now).unwrap();
        let mut la = start(1, a, &na, t0, kb.peer_id);
        let mut lb = start(2, b, &nb, t0, ka.peer_id);
        let up = Instant::now();
        while !(la.now().ready && lb.now().ready && la.now().stats.established >= 2)
            && up.elapsed() < Duration::from_secs(15)
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        let ready = la.now().ready && lb.now().ready;
        println!(
            "{} sessions up and a path validated after {:.2} s",
            if ready { "PASS" } else { "FAIL" },
            up.elapsed().as_secs_f64()
        );
        ok &= ready;
        let mut result = String::from("RESULT none");
        if ready {
            std::thread::sleep(Duration::from_millis(300));
            let (a0, b0, c0) = (la.now(), lb.now(), process_cpu());
            let w = Instant::now();
            let (gbps, bytes, p50, p99, echoed) = bulk(&la, &lb, o.secs, true);
            std::thread::sleep(Duration::from_millis(150));
            let secs = w.elapsed().as_secs_f64();
            let (a1, b1, c1) = (la.now(), lb.now(), process_cpu());
            let crossed = a1.stats.sealed - a0.stats.sealed >= bytes / 1440
                && b1.stats.opened - b0.stats.opened >= bytes / 1440;
            println!("{}", line("a", &a0, &a1, secs));
            println!("{}", line("b", &b0, &b1, secs));
            println!(
                "process cpu {:.2} s over {secs:.1} s (both loops, the TCP ends, the echo{})",
                c1 - c0,
                if o.forwarder { ", the forwarder" } else { "" }
            );
            let good = crossed && gbps >= 0.05;
            println!(
                "{} bulk tcp a -> b: {gbps:.2} Gb/s received ({bytes} bytes); crossed the loops {crossed}; echo p50 {p50:.3} ms p99 {p99:.3} ms ({echoed} echoed)",
                if good { "PASS" } else { "FAIL" }
            );
            ok &= good;
            result = format!(
                "RESULT label={} gbps={gbps:.3} p50_ms={p50:.3} p99_ms={p99:.3} cpu_a={:.2} cpu_b={:.2} cpu_process={:.2} secs={secs:.2} utun_batch_refused={}",
                o.label,
                (a1.cpu - a0.cpu).as_secs_f64(),
                (b1.cpu - b0.cpu).as_secs_f64(),
                c1 - c0,
                a1.utun.batch_refused + b1.utun.batch_refused,
            );
            if o.timing {
                la.timing.store(true, Ordering::Relaxed);
                lb.timing.store(true, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(300));
                let (a0, b0) = (la.now(), lb.now());
                let (tg, _, _, _, _) = bulk(&la, &lb, 5, false);
                std::thread::sleep(Duration::from_millis(150));
                let (a1, b1) = (la.now(), lb.now());
                println!("timed run: {tg:.2} Gb/s (stage timers on)");
                println!("{}", stages("a", &a0, &a1));
                println!("{}", stages("b", &b0, &b1));
            }
        }
        let (ea, eb) = (la.stop(), lb.stop());
        halt_fwd.store(true, Ordering::Relaxed);
        if let Some(t) = fwd {
            let _ = t.join();
        }
        println!(
            "{} loops stopped cleanly: {ea:?} {eb:?}",
            if ea.is_ok() && eb.is_ok() {
                "PASS"
            } else {
                "FAIL"
            }
        );
        ok &= ea.is_ok() && eb.is_ok();
        std::thread::sleep(Duration::from_millis(200));
        let after = utuns();
        let gone = after == before;
        println!(
            "{} utuns after equal those before: {before:?} / {after:?}",
            if gone { "PASS" } else { "FAIL" }
        );
        ok &= gone;
        println!("{result}");
        ok
    }
}
