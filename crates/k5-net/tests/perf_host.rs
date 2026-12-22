//! The data path's performance on a lent Linux machine, as root: latency under load
//! against the bare link under the same bottleneck, and the daemon's
//! throughput. Two daemons started by the real `k5net` binary, as `daemon_host` starts
//! them, in two network namespaces joined by one veth link, each on a TUN of its own.
//! Built only with the `host-tests` feature; run from a host package
//! whose RUN.md says how. A program of its own (no
//! test harness). It refuses to run in the host's own network namespace.
//!
//! ```text
//!   [ns a]  k5va 198.19.10.1/24  ──veth──  k5vb 198.19.10.2/24  [ns b]
//!   TUN k5d0 198.18.0.1                     TUN k5d0 198.18.0.2
//!   the bottleneck, when there is one: tbf on k5va (a to b), for bare and tunnel alike
//! ```
//!
//! **Each case** (a section of its own in the output) starts both daemons with the
//! case's configuration and binary, puts the case's bottleneck on `k5va`, and runs, from
//! ns a to ns b, bulk TCP over N streams for 10 seconds with, from its second second, a
//! 64-byte UDP echo every 10 ms. The echo carries `CLOCK_MONOTONIC` (shared by every
//! namespace of the machine): the client's send time, then the echo server's receive
//! time, so each round trip splits into its forward (a to b, with the bulk) and reverse
//! halves. A bare case runs the same over the veth addresses with no daemon. While a
//! case runs, a sampler in each namespace reads every 100 ms the daemon socket's queues
//! (`/proc/net/udp`: bytes waiting to send and to be read), the TUN's packets and drops
//! (`/proc/net/dev`: a TUN drops what its queue can't hold, which a queueing discipline
//! in front of it never sees on this kernel) and the kernel's UDP buffer errors
//! (`/proc/net/snmp`); `tc -s qdisc` of the TUN and of `k5va` is printed at the middle
//! and the end; and a's `status --all --json` every 250 ms gives our own queues and the
//! TUN reads that found a backlog (a fill of every slot). Each daemon's CPU time, and
//! its lane threads', comes from `/proc`.
//!
//! **The pass mark**: under the same bottleneck, the tunnel's p99 is no worse
//! than the bare link's p99 plus a margin of 1 ms plus 10% of the bare p99 (the
//! tunnel's own processing, two TUN crossings and one more socket each way, measured
//! idle at about 0.4 ms, plus run-to-run spread). Each case marked `verdict` prints
//! `PASS` or `FAIL` for it, and the program's exit code follows those.
//!
//! Usage: `perf-host [--only NAME[,NAME...]] [--timing] [--list]`; the matrix is [`cases`].
//! `--timing` runs every daemon with `timing on` and prints, after each case, a `stages a:`
//! and a `stages b:` line: each side's lanes' time per stage, per datagram received or
//! packet read, and as a share of the daemon's CPU (the receiving side's: `recv`,
//! `rx_aead` under the lane lock, `rx_lane_hold`, `rx_core_hold`, `write`).
//! Numbers are indicative: one machine, veth links. The first lines record the CPU
//! model, its count and the kernel, and no host name.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("perf_host runs on Linux only (macOS: perf_macos)");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use k5net_io::linux::monotonic;

    const SECS: u64 = 10;
    const ECHO_PORT: &str = "5300";
    const SINK_PORT: &str = "5301";

    pub fn main() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let code = match args.first().map(String::as_str) {
            Some("echo-serve") => echo_serve(&args[1..]),
            Some("tcp-sink") => tcp_sink(&args[1..]),
            Some("bulk-latency") => bulk_latency(&args[1..]),
            Some("sample") => sample(&args[1..]),
            Some("--list") => {
                for c in cases() {
                    println!("{}", c.name);
                }
                0
            }
            _ => {
                // `--timing`: every daemon runs with `timing on`, and each case prints
                // where each side's lanes spent their time (job 21: the receiver's).
                TIMING.store(
                    args.iter().any(|a| a == "--timing"),
                    std::sync::atomic::Ordering::Relaxed,
                );
                let only: Option<Vec<String>> = args
                    .iter()
                    .position(|a| a == "--only")
                    .and_then(|i| args.get(i + 1))
                    .map(|v| v.split(',').map(str::to_string).collect());
                orchestrate(only.as_deref())
            }
        };
        std::process::exit(code);
    }

    /// `--timing` was given: `timing on` in every daemon's configuration.
    static TIMING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// A measured number that is missing (NaN) or not above zero.
    fn missing(x: f64) -> bool {
        x.is_nan() || x <= 0.0
    }

    fn now_ns() -> u64 {
        monotonic().expect("CLOCK_MONOTONIC").as_nanos() as u64
    }

    // ---- helpers, run inside a namespace ------------------------------------------------

    /// `echo-serve <port>`: a UDP echo that writes its receive time (monotonic ns) into
    /// bytes 16..24 of what it sends back, and how many requests it has received so far
    /// (this one included) into bytes 24..32: so the client can tell a request lost on
    /// the way there from a reply lost on the way back. A reply it could not send is
    /// counted in bytes 32..40 of the next.
    fn echo_serve(a: &[String]) -> i32 {
        let port: u16 = a[0].parse().unwrap();
        let s = UdpSocket::bind(("::", port)).expect("bind the echo");
        let mut buf = [0u8; 2048];
        let (mut got, mut failed) = (0u64, 0u64);
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            let t = now_ns();
            got += 1;
            if n >= 40 {
                buf[16..24].copy_from_slice(&t.to_be_bytes());
                buf[24..32].copy_from_slice(&got.to_be_bytes());
                buf[32..40].copy_from_slice(&failed.to_be_bytes());
            }
            if s.send_to(&buf[..n], from).is_err() {
                failed += 1;
            }
        }
        0
    }

    /// `tcp-sink <port>`: reads every connection to the end.
    fn tcp_sink(a: &[String]) -> i32 {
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

    fn pct(v: &mut [u64], p: f64) -> f64 {
        if v.is_empty() {
            return f64::NAN;
        }
        v.sort_unstable();
        v[((v.len() as f64 * p) as usize).min(v.len() - 1)] as f64 / 1e6
    }

    /// `bulk-latency <ip> <streams> <secs> <echo 0|1>`: bulk TCP to the sink over
    /// `streams` connections for `secs`, and (with echo 1) from its second second until a
    /// second before its end a 64-byte datagram every 10 ms to the echo; prints one line.
    fn bulk_latency(a: &[String]) -> i32 {
        let ip: std::net::IpAddr = a[0].parse().unwrap();
        let streams: usize = a[1].parse().unwrap();
        let secs: u64 = a[2].parse().unwrap();
        let echo = a[3] == "1";
        let tcp = SocketAddr::new(ip, SINK_PORT.parse().unwrap());
        let udp = SocketAddr::new(ip, ECHO_PORT.parse().unwrap());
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
        let lat = if echo {
            std::thread::sleep(Duration::from_secs(1));
            latency(udp, secs.saturating_sub(2).max(1))
        } else {
            "echo=off".to_string()
        };
        for t in bulk {
            let _ = t.join();
        }
        let gbps = sent.load(Ordering::Relaxed) as f64 * 8.0 / t0.elapsed().as_secs_f64() / 1e9;
        println!("{lat} bulk_gbps={gbps:.2} streams={streams}");
        0
    }

    fn latency(to: SocketAddr, secs: u64) -> String {
        let s = UdpSocket::bind(if to.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(1))).unwrap();
        let total = secs * 100;
        let start = now_ns();
        let (mut rtt, mut fwd, mut rev) = (Vec::new(), Vec::new(), Vec::new());
        // Per echo: the server's count of requests when it answered it (0: no reply).
        let mut count = vec![0u64; total as usize];
        let (mut send_failed, mut server_failed, mut late) = (0u64, 0u64, 0u64);
        let mut buf = [0u8; 64];
        let mut next = 0u64;
        while now_ns() - start < (secs * 1000 + 500) * 1_000_000 {
            let now = now_ns();
            if next < total && now >= start + next * 10_000_000 {
                let mut out = [0u8; 64];
                out[..8].copy_from_slice(&next.to_be_bytes());
                out[8..16].copy_from_slice(&now.to_be_bytes());
                if s.send_to(&out, to).is_err() {
                    send_failed += 1;
                }
                next += 1;
            }
            if let Ok(n) = s.recv(&mut buf)
                && n >= 40
            {
                let back = now_ns();
                let seq = u64::from_be_bytes(buf[..8].try_into().unwrap());
                let sent = u64::from_be_bytes(buf[8..16].try_into().unwrap());
                let there = u64::from_be_bytes(buf[16..24].try_into().unwrap());
                let got = u64::from_be_bytes(buf[24..32].try_into().unwrap());
                server_failed =
                    server_failed.max(u64::from_be_bytes(buf[32..40].try_into().unwrap()));
                if sent >= start
                    && sent <= back
                    && there >= sent
                    && there <= back
                    && let Some(c) = count.get_mut(seq as usize)
                {
                    *c = got;
                    rtt.push(back - sent);
                    fwd.push(there - sent);
                    rev.push(back - there);
                }
            }
        }
        // Each echo with no reply: the server's counts on the replies before and after it
        // say whether it got there. All of a run of lost echoes between two replies are
        // put on the side the counts say for the run (requests the server got there, the
        // rest on the way there).
        let (mut lost_fwd, mut lost_rev) = (0u64, 0u64);
        let mut lost = Vec::new();
        let mut i = 0usize;
        while i < count.len() {
            if count[i] > 0 {
                i += 1;
                continue;
            }
            let j = (i..count.len())
                .find(|k| count[*k] > 0)
                .unwrap_or(count.len());
            let before = if i == 0 { 0 } else { count[i - 1] };
            let run = (j - i) as u64;
            if j == count.len() {
                // No reply after the run: its echoes are past the end, or lost; unknown
                // side.
                late += run;
            } else {
                // The server got count[j] - before requests among echoes i..=j.
                let reached = (count[j] - before).saturating_sub(1).min(run);
                lost_rev += reached;
                lost_fwd += run - reached;
            }
            lost.extend((i..j).take(8));
            i = j;
        }
        let lost_s: Vec<String> = lost.iter().take(16).map(|x| x.to_string()).collect();
        let echoed = rtt.len();
        let max = rtt.iter().max().map_or(f64::NAN, |v| *v as f64 / 1e6);
        format!(
            "lost_there={lost_fwd} lost_back={lost_rev} lost_unplaced={late} client_send_failed={send_failed} server_send_failed={server_failed} lost_echoes=[{}] echoed={echoed} of {total} p50_ms={:.3} p99_ms={:.3} max_ms={max:.3} fwd_p50_ms={:.3} fwd_p99_ms={:.3} rev_p50_ms={:.3} rev_p99_ms={:.3}",
            lost_s.join(","),
            pct(&mut rtt.clone(), 0.50),
            pct(&mut rtt, 0.99),
            pct(&mut fwd.clone(), 0.50),
            pct(&mut fwd, 0.99),
            pct(&mut rev.clone(), 0.50),
            pct(&mut rev, 0.99),
        )
    }

    /// One reading of the namespace's counters.
    #[derive(Clone, Copy, Default)]
    struct Reading {
        /// The socket on the port: bytes waiting to be sent, and to be read.
        tx_queue: u64,
        rx_queue: u64,
        sock_drops: u64,
        /// The TUN's packets out (to our reads) and the ones it dropped.
        dev_tx_packets: u64,
        dev_tx_drop: u64,
        rcvbuf_errors: u64,
        sndbuf_errors: u64,
    }

    fn read_counters(port: u16, dev: &str) -> Reading {
        let mut r = Reading::default();
        let hex_port = format!(":{port:04X}");
        for f in ["/proc/net/udp", "/proc/net/udp6"] {
            for l in std::fs::read_to_string(f)
                .unwrap_or_default()
                .lines()
                .skip(1)
            {
                let w: Vec<&str> = l.split_whitespace().collect();
                if w.len() > 12 && w[1].ends_with(&hex_port) {
                    if let Some((t, rx)) = w[4].split_once(':') {
                        r.tx_queue += u64::from_str_radix(t, 16).unwrap_or(0);
                        r.rx_queue += u64::from_str_radix(rx, 16).unwrap_or(0);
                    }
                    r.sock_drops += w[12].parse::<u64>().unwrap_or(0);
                }
            }
        }
        for l in std::fs::read_to_string("/proc/net/dev")
            .unwrap_or_default()
            .lines()
        {
            if let Some(rest) = l.trim_start().strip_prefix(&format!("{dev}:")) {
                let v: Vec<u64> = rest
                    .split_whitespace()
                    .map(|x| x.parse().unwrap_or(0))
                    .collect();
                if v.len() >= 12 {
                    r.dev_tx_packets = v[9];
                    r.dev_tx_drop = v[11];
                }
            }
        }
        let snmp = std::fs::read_to_string("/proc/net/snmp").unwrap_or_default();
        let udp: Vec<&str> = snmp.lines().filter(|l| l.starts_with("Udp:")).collect();
        if udp.len() >= 2 {
            let names: Vec<&str> = udp[0].split_whitespace().collect();
            let vals: Vec<&str> = udp[1].split_whitespace().collect();
            for (n, v) in names.iter().zip(vals.iter()) {
                match *n {
                    "RcvbufErrors" => r.rcvbuf_errors = v.parse().unwrap_or(0),
                    "SndbufErrors" => r.sndbuf_errors = v.parse().unwrap_or(0),
                    _ => {}
                }
            }
        }
        r
    }

    /// The counters with the sockets of every port from `lo` to `hi` summed (the lanes'
    /// sockets: lane `l` on lane 0's port plus `l`).
    fn read_ports(lo: u16, hi: u16, dev: &str) -> Reading {
        let mut r = read_counters(lo, dev);
        for port in lo + 1..=hi {
            let x = read_counters(port, dev);
            r.tx_queue += x.tx_queue;
            r.rx_queue += x.rx_queue;
            r.sock_drops += x.sock_drops;
        }
        r
    }

    /// `sample <secs> <port>[-<port>] <dev>`: reads the counters every 100 ms for `secs`,
    /// then prints one line: the sockets' queues (mean and max; with a range of ports,
    /// summed over them at each reading: what every lane has queued in the kernel), and
    /// the deltas of the rest.
    fn sample(a: &[String]) -> i32 {
        let secs: u64 = a[0].parse().unwrap();
        let (lo, hi) = match a[1].split_once('-') {
            Some((l, h)) => (l.parse::<u16>().unwrap(), h.parse::<u16>().unwrap()),
            None => {
                let p = a[1].parse::<u16>().unwrap();
                (p, p)
            }
        };
        let dev = &a[2];
        let first = read_ports(lo, hi, dev);
        let mut last = first;
        let (mut tx, mut rx) = (Vec::new(), Vec::new());
        // Each port's own send queue (lane `l` on `lo + l`): its sum and its max.
        let mut per = vec![(0u64, 0u64); usize::from(hi - lo) + 1];
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(secs) {
            std::thread::sleep(Duration::from_millis(100));
            last = read_ports(lo, hi, dev);
            tx.push(last.tx_queue);
            rx.push(last.rx_queue);
            for (i, p) in per.iter_mut().enumerate() {
                let q = read_counters(lo + i as u16, dev).tx_queue;
                p.0 += q;
                p.1 = p.1.max(q);
            }
        }
        let mean = |v: &[u64]| v.iter().sum::<u64>() / (v.len().max(1) as u64);
        println!(
            "sock_send_q_mean={} sock_send_q_max={} sock_recv_q_mean={} sock_recv_q_max={} sock_drops={} tun_tx_packets={} tun_tx_drop={} udp_rcvbuf_errors={} udp_sndbuf_errors={}",
            mean(&tx),
            tx.iter().max().copied().unwrap_or(0),
            mean(&rx),
            rx.iter().max().copied().unwrap_or(0),
            last.sock_drops.saturating_sub(first.sock_drops),
            last.dev_tx_packets.saturating_sub(first.dev_tx_packets),
            last.dev_tx_drop.saturating_sub(first.dev_tx_drop),
            last.rcvbuf_errors.saturating_sub(first.rcvbuf_errors),
            last.sndbuf_errors.saturating_sub(first.sndbuf_errors),
        );
        if per.len() > 1 {
            let n = tx.len().max(1) as u64;
            let each: Vec<String> = per
                .iter()
                .enumerate()
                .map(|(i, p)| format!("{}:{}/{}", lo + i as u16, p.0 / n, p.1))
                .collect();
            println!("sock_send_q per port (mean/max): {}", each.join(" "));
        }
        0
    }

    // ---- the matrix ---------------------------------------------------------------------

    /// A bottleneck on `k5va`, a to b.
    #[derive(Clone, Copy, PartialEq)]
    enum Neck {
        None,
        /// tbf at this many Mbit/s.
        Tbf(u32),
    }

    #[derive(Clone)]
    struct Case {
        name: String,
        neck: Neck,
        /// None: bare. Some(binary name): the tunnel with that daemon binary.
        daemon: Option<&'static str>,
        /// Lines added to both daemons' configurations.
        extra: String,
        streams: usize,
        echo: bool,
        /// A pass-mark verdict against the bare case of the same bottleneck.
        verdict: bool,
        /// The peers' path ceiling (`path=` in the static-peer file).
        path: usize,
    }

    fn neck_name(n: Neck) -> String {
        match n {
            Neck::None => "none".into(),
            Neck::Tbf(m) => format!("tbf{m}"),
        }
    }

    /// The matrix. For each bottleneck (none; tbf at 2 Gbit/s, below what the tunnel
    /// carries; tbf at 20 Gbit/s, above it): bare, then the tunnel with the daemon's
    /// defaults (the verdict), then the TUN's transmit queue at 64, 16 and 4, the TUN kept
    /// drained (`tun-drain`, alone and with a queue of 64), then the root disciplines
    /// fq_codel and cake at the kernel's queue length. Then the daemon's
    /// throughput: the host-test build (debug assertions everywhere, as the daemon host
    /// run was built) against this build, with and without the echo, 1 and 8 streams, and
    /// 4 lanes.
    fn cases() -> Vec<Case> {
        let mut v = Vec::new();
        // Round 1's cases: the static peers' default path ceiling, 1232.
        let mk = |name: String, neck, daemon, extra: &str, streams, echo, verdict| Case {
            name,
            neck,
            daemon,
            extra: extra.to_string(),
            streams,
            echo,
            verdict,
            path: 1232,
        };
        for neck in [Neck::None, Neck::Tbf(2000), Neck::Tbf(20000)] {
            let n = neck_name(neck);
            v.push(mk(format!("{n}-bare"), neck, None, "", 8, true, false));
            v.push(mk(
                format!("{n}-tunnel"),
                neck,
                Some("k5net"),
                "",
                8,
                true,
                true,
            ));
            for q in [64, 16, 4] {
                v.push(mk(
                    format!("{n}-tunnel-txq{q}"),
                    neck,
                    Some("k5net"),
                    &format!("tun-queue {q}\n"),
                    8,
                    true,
                    false,
                ));
            }
            for (tag, extra) in [
                ("drain", "tun-drain on\n"),
                ("drain-txq64", "tun-drain on\ntun-queue 64\n"),
            ] {
                v.push(mk(
                    format!("{n}-tunnel-{tag}"),
                    neck,
                    Some("k5net"),
                    extra,
                    8,
                    true,
                    false,
                ));
            }
            for d in ["fq_codel", "cake"] {
                v.push(mk(
                    format!("{n}-tunnel-{d}"),
                    neck,
                    Some("k5net"),
                    &format!("tun-qdisc {d}\n"),
                    8,
                    true,
                    false,
                ));
            }
        }
        let none = Neck::None;
        for (name, bin, extra, streams, echo) in [
            ("tput-hosttest-8", "k5net-hosttest", "", 8, true),
            ("tput-hosttest-8-noecho", "k5net-hosttest", "", 8, false),
            ("tput-8-noecho", "k5net", "", 8, false),
            ("tput-1", "k5net", "", 1, true),
            ("tput-1-noecho", "k5net", "", 1, false),
            ("tput-4lanes-8-noecho", "k5net", "lanes 4\n", 8, false),
            ("tput-4lanes-8", "k5net", "lanes 4\n", 8, true),
            ("tput-drain-8-noecho", "k5net", "tun-drain on\n", 8, false),
            ("tput-drain-1-noecho", "k5net", "tun-drain on\n", 1, false),
        ] {
            v.push(mk(
                name.into(),
                none,
                Some(bin),
                extra,
                streams,
                echo,
                false,
            ));
        }
        v.extend(round2());
        v.extend(round3());
        v.extend(round4());
        v.extend(round5());
        v.extend(round6());
        v
    }

    /// The lanes a case's configuration asks for (`lanes N`), 1 if none.
    fn lanes_of(extra: &str) -> u8 {
        extra
            .lines()
            .find_map(|l| l.strip_prefix("lanes "))
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or(1)
    }

    /// Round 5's cases (`r5-`, lanes package 3), path ceiling 1472, the TUN drained (the
    /// default): the lanes that send share one socket's send buffer (`send-share`, on by
    /// default; `dataplane::SendShare`). Under tbf 2 Gbit/s, where lanes package 2 failed
    /// the pass mark with 4 lanes and 8 streams (p99 15.7 ms, a limit of 7.2): 1 lane as
    /// the reference, 2 and 4 lanes with the share (twice for 4), and 4 lanes with it off
    /// (the build before's behaviour), then 4 lanes with 1 stream, with and without
    /// helpers. Under tbf 10 Gbit/s, above what one lane carries: 4 lanes with the share
    /// and without (its throughput). With no bottleneck: 4 lanes, 8 streams (twice) and 1
    /// (the throughput of lanes package 2: 14.5 and 16.3 Gb/s with 8). The kernel lines
    /// sum every lane's socket.
    fn round5() -> Vec<Case> {
        let mut v = Vec::new();
        let mk = |name: &str, neck, daemon, extra: &str, streams, verdict| Case {
            name: name.to_string(),
            neck,
            daemon,
            extra: extra.to_string(),
            streams,
            echo: true,
            verdict,
            path: 1472,
        };
        let (none, t2, t10) = (Neck::None, Neck::Tbf(2000), Neck::Tbf(10000));
        let k = Some("k5net");
        let (l2, l4) = ("lanes 2\n", "lanes 4\n");
        let l4off = "lanes 4\nsend-share off\n";
        let l4h = "lanes 4\nhelpers 3\n";
        v.push(mk("r5-none-bare", none, None, "", 8, false));
        v.push(mk("r5-4lanes-8-a", none, k, l4, 8, true));
        v.push(mk("r5-4lanes-8-b", none, k, l4, 8, true));
        v.push(mk("r5-4lanes-1", none, k, l4, 1, true));
        v.push(mk("r5-tbf2000-bare", t2, None, "", 8, false));
        v.push(mk("r5-tbf2000-1lane-8", t2, k, "", 8, true));
        v.push(mk("r5-tbf2000-2lanes-8", t2, k, l2, 8, true));
        v.push(mk("r5-tbf2000-4lanes-8-a", t2, k, l4, 8, true));
        v.push(mk("r5-tbf2000-4lanes-8-b", t2, k, l4, 8, true));
        v.push(mk("r5-tbf2000-4lanes-8-share-off", t2, k, l4off, 8, false));
        v.push(mk("r5-tbf2000-4lanes-1", t2, k, l4, 1, true));
        v.push(mk("r5-tbf2000-4lanes-1-helpers", t2, k, l4h, 1, true));
        v.push(mk("r5-tbf10000-bare", t10, None, "", 8, false));
        v.push(mk("r5-tbf10000-4lanes-8", t10, k, l4, 8, true));
        v.push(mk(
            "r5-tbf10000-4lanes-8-share-off",
            t10,
            k,
            l4off,
            8,
            false,
        ));
        v
    }

    /// Round 6's cases (`r6-`, lanes package 4), path ceiling 1472, the TUN drained: the
    /// lanes that send share one lane's bound on what waits in their queues while their
    /// sockets are full (`bulk-share`, on by default; `dataplane::SendShare`), and a
    /// lane's held packets go first. Round 5's cases, each twice (an `a` round of all of
    /// them, then a `b` round; each tunnel case is compared with its own round's bare
    /// case), plus `bulk-share off` (the build before's queues) with 4 lanes and 8
    /// streams with no bottleneck, under tbf 2 and 10 Gbit/s. The `lanes a:` line gives
    /// each lane's queues, its waits for a full socket and the inner UDP it read (the
    /// echo's lane); the kernel lines give each lane's socket too.
    /// One of round 6's cases: name, bottleneck, daemon, configuration, streams, verdict.
    type Row = (
        &'static str,
        Neck,
        Option<&'static str>,
        &'static str,
        usize,
        bool,
    );

    fn round6() -> Vec<Case> {
        let mut v = Vec::new();
        let mk = |name: String, neck, daemon, extra: &str, streams, verdict| Case {
            name,
            neck,
            daemon,
            extra: extra.to_string(),
            streams,
            echo: true,
            verdict,
            path: 1472,
        };
        let (none, t2, t10) = (Neck::None, Neck::Tbf(2000), Neck::Tbf(10000));
        let k = Some("k5net");
        let (l2, l4) = ("lanes 2\n", "lanes 4\n");
        let l4off = "lanes 4\nsend-share off\n";
        let l4bulk = "lanes 4\nbulk-share off\n";
        let l4h = "lanes 4\nhelpers 3\n";
        for r in ["a", "b"] {
            let cases: [Row; 16] = [
                ("none-bare", none, None, "", 8, false),
                ("4lanes-8", none, k, l4, 8, true),
                ("4lanes-8-bulk-off", none, k, l4bulk, 8, false),
                ("4lanes-1", none, k, l4, 1, true),
                ("tbf2000-bare", t2, None, "", 8, false),
                ("tbf2000-1lane-8", t2, k, "", 8, true),
                ("tbf2000-2lanes-8", t2, k, l2, 8, true),
                ("tbf2000-4lanes-8", t2, k, l4, 8, true),
                ("tbf2000-4lanes-8-bulk-off", t2, k, l4bulk, 8, false),
                ("tbf2000-4lanes-8-share-off", t2, k, l4off, 8, false),
                ("tbf2000-4lanes-1", t2, k, l4, 1, true),
                ("tbf2000-4lanes-1-helpers", t2, k, l4h, 1, true),
                ("tbf10000-bare", t10, None, "", 8, false),
                ("tbf10000-4lanes-8", t10, k, l4, 8, true),
                ("tbf10000-4lanes-8-bulk-off", t10, k, l4bulk, 8, false),
                ("tbf10000-4lanes-8-share-off", t10, k, l4off, 8, false),
            ];
            for (name, neck, daemon, extra, streams, verdict) in cases {
                v.push(mk(
                    format!("r6-{name}-{r}"),
                    neck,
                    daemon,
                    extra,
                    streams,
                    verdict,
                ));
            }
        }
        v
    }

    /// Round 4's cases (`r4-`, lanes package 2), path ceiling 1472, the TUN drained (the
    /// default): the data loop on lane handles (each lane seals and opens outside the
    /// shared lock) and elephant splitting (`helpers 3`: helper threads per lane). 4 lanes
    /// with 1 and 8 streams, this build against the build before (`k5net-before`, main
    /// de73530), twice each; 1 stream with helpers on 4 lanes and on 1; 1 lane alone.
    /// Each with the echo, so every case is compared with the bare link's p99 under the
    /// same bottleneck; the verdicts are this build's. Then the same under tbf 2 Gbit/s.
    /// Each case's `cpu a:` / `cpu b:` lines give every lane and helper thread's CPU.
    fn round4() -> Vec<Case> {
        let mut v = Vec::new();
        let mk = |name: &str, neck, daemon, extra: &str, streams, verdict| Case {
            name: name.to_string(),
            neck,
            daemon,
            extra: extra.to_string(),
            streams,
            echo: true,
            verdict,
            path: 1472,
        };
        let (none, t2) = (Neck::None, Neck::Tbf(2000));
        let after = Some("k5net");
        let before = Some("k5net-before");
        let l4 = "lanes 4\n";
        let l4h = "lanes 4\nhelpers 3\n";
        v.push(mk("r4-none-bare", none, None, "", 8, false));
        for r in ["a", "b"] {
            v.push(mk(
                &format!("r4-4lanes-8-before-{r}"),
                none,
                before,
                l4,
                8,
                false,
            ));
            v.push(mk(&format!("r4-4lanes-8-{r}"), none, after, l4, 8, true));
            v.push(mk(
                &format!("r4-4lanes-1-before-{r}"),
                none,
                before,
                l4,
                1,
                false,
            ));
            v.push(mk(&format!("r4-4lanes-1-{r}"), none, after, l4, 1, true));
            v.push(mk(
                &format!("r4-4lanes-1-helpers-{r}"),
                none,
                after,
                l4h,
                1,
                true,
            ));
        }
        v.push(mk("r4-1lane-1", none, after, "", 1, false));
        v.push(mk(
            "r4-1lane-1-helpers",
            none,
            after,
            "helpers 3\n",
            1,
            true,
        ));
        v.push(mk("r4-tbf2000-bare", t2, None, "", 8, false));
        v.push(mk("r4-tbf2000-4lanes-8", t2, after, l4, 8, true));
        v.push(mk("r4-tbf2000-4lanes-1-helpers", t2, after, l4h, 1, true));
        v
    }

    /// Round 3's cases (`r3-`), path ceiling 1472, the TUN drained (the default now):
    /// under tbf 2 Gbit/s, where a's socket is full most of the time, this build against
    /// the build before the loop waited for a full socket to take more (`k5net-before`):
    /// passes a second and the loop's CPU, and the echo's p99 (it must not get worse).
    /// Then with no bottleneck, drained and not, three times each: where each lost echo
    /// was lost (on the way there or back) and every drop counter on both sides.
    fn round3() -> Vec<Case> {
        let mut v = Vec::new();
        let mk = |name: &str, neck, daemon, extra: &str| Case {
            name: name.to_string(),
            neck,
            daemon,
            extra: extra.to_string(),
            streams: 8,
            echo: true,
            verdict: false,
            path: 1472,
        };
        let t2 = Neck::Tbf(2000);
        v.push(mk("r3-tbf2000-bare", t2, None, ""));
        for r in ["a", "b"] {
            v.push(mk(
                &format!("r3-tbf2000-before-{r}"),
                t2,
                Some("k5net-before"),
                "tun-drain on\n",
            ));
            v.push(mk(
                &format!("r3-tbf2000-after-{r}"),
                t2,
                Some("k5net"),
                "tun-drain on\n",
            ));
        }
        v.push(mk(
            "r3-tbf2000-after-nodrain",
            t2,
            Some("k5net"),
            "tun-drain off\n",
        ));
        v.push(mk(
            "r3-tbf2000-before-nodrain",
            t2,
            Some("k5net-before"),
            "tun-drain off\n",
        ));
        v.push(mk("r3-none-bare", Neck::None, None, ""));
        for r in ["a", "b", "c"] {
            v.push(mk(
                &format!("r3-none-drain-{r}"),
                Neck::None,
                Some("k5net"),
                "tun-drain on\n",
            ));
            v.push(mk(
                &format!("r3-none-nodrain-{r}"),
                Neck::None,
                Some("k5net"),
                "tun-drain off\n",
            ));
        }
        v
    }

    /// Round 2's cases (`r2-`): the peers' path ceiling 1472 (the veth's 1500 less IPv4
    /// and UDP), so full-size packets fit and go with UDP GSO; each socket read until
    /// empty at every pass. For each bottleneck: bare; the tunnel as is; the TUN kept
    /// drained (`tun-drain on`, the verdict, twice); drained with a TUN queue of 64; a
    /// TUN queue of 16 alone. Then throughput: 1 and 8 streams, drained or not, 4 lanes,
    /// the host-test build, and the old ceiling of 1232 (to show its cost).
    fn round2() -> Vec<Case> {
        let mut v = Vec::new();
        let mk = |name: String, neck, daemon, extra: &str, streams, echo, verdict, path| Case {
            name,
            neck,
            daemon,
            extra: extra.to_string(),
            streams,
            echo,
            verdict,
            path,
        };
        for neck in [Neck::None, Neck::Tbf(2000), Neck::Tbf(20000)] {
            let n = format!("r2-{}", neck_name(neck));
            v.push(mk(
                format!("{n}-bare"),
                neck,
                None,
                "",
                8,
                true,
                false,
                1472,
            ));
            for (tag, extra, verdict) in [
                ("tunnel", "", false),
                ("tunnel-drain", "tun-drain on\n", true),
                ("tunnel-drain-txq64", "tun-drain on\ntun-queue 64\n", false),
                ("tunnel-txq16", "tun-queue 16\n", false),
                ("tunnel-drain-again", "tun-drain on\n", true),
            ] {
                v.push(mk(
                    format!("{n}-{tag}"),
                    neck,
                    Some("k5net"),
                    extra,
                    8,
                    true,
                    verdict,
                    1472,
                ));
            }
        }
        for (name, bin, extra, streams, path) in [
            ("r2-tput-1", "k5net", "", 1, 1472),
            ("r2-tput-8", "k5net", "", 8, 1472),
            ("r2-tput-drain-1", "k5net", "tun-drain on\n", 1, 1472),
            ("r2-tput-drain-8", "k5net", "tun-drain on\n", 8, 1472),
            ("r2-tput-hosttest-8", "k5net-hosttest", "", 8, 1472),
            ("r2-tput-4lanes-8", "k5net", "lanes 4\n", 8, 1472),
            (
                "r2-tput-4lanes-drain-8",
                "k5net",
                "lanes 4\ntun-drain on\n",
                8,
                1472,
            ),
            ("r2-tput-path1232-8", "k5net", "", 8, 1232),
        ] {
            v.push(mk(
                name.into(),
                Neck::None,
                Some(bin),
                extra,
                streams,
                false,
                false,
                path,
            ));
        }
        v
    }

    // ---- the orchestrator ---------------------------------------------------------------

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

    fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
        line.split_whitespace().find_map(|w| w.strip_prefix(name))
    }

    fn num(line: &str, name: &str) -> f64 {
        field(line, name)
            .and_then(|v| v.parse().ok())
            .unwrap_or(f64::NAN)
    }

    fn host_line() -> String {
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

    fn scratch() -> PathBuf {
        let mut n = [0u8; 6];
        std::fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut n)
            .unwrap();
        let hex: String = n.iter().map(|b| format!("{b:02x}")).collect();
        let d = std::env::temp_dir().join(format!("k5-perf-host-{hex}"));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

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

        fn write_config(&self, addr: &str, extra: &str) {
            let text = format!(
                "# k5net perf host test, node {}\nnetwork-id {}\nstate-dir {}\nsocket {}\n\
                 log info\ndev-static-peers {}\naddress {addr}\nmesh 198.18.0.0/16\n\
                 interface k5d0\nmtu 1400\nlisten 0.0.0.0:51820\n{extra}{}",
                self.name,
                "07".repeat(32),
                self.dir.join("state").display(),
                self.sock.display(),
                self.dir.join("peers").display(),
                if TIMING.load(std::sync::atomic::Ordering::Relaxed) {
                    "timing on\n"
                } else {
                    ""
                },
            );
            std::fs::write(&self.conf, text).unwrap();
        }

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
    }

    fn ctl(bin: &Path, sock: &Path, line: &str) -> (bool, String) {
        let out = Command::new(bin.join("k5net-ctl"))
            .arg("--socket")
            .arg(sock)
            .args(line.split_whitespace())
            .output()
            .expect("k5net-ctl");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    }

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

    /// A process's CPU seconds (user + system), and each of its lane threads'
    /// (`k5net-lane<l>`) and helper threads' (`k5net-l<l>h<i>`), from `/proc`.
    fn cpu_of(pid: u32) -> (f64, Vec<(String, f64)>) {
        let tick = 100.0; // USER_HZ
        let parse = |stat: &str| -> f64 {
            let after = stat.rsplit_once(')').map_or("", |x| x.1);
            let w: Vec<&str> = after.split_whitespace().collect();
            if w.len() > 12 {
                (w[11].parse::<f64>().unwrap_or(0.0) + w[12].parse::<f64>().unwrap_or(0.0)) / tick
            } else {
                0.0
            }
        };
        let all = parse(&std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default());
        let mut lanes = Vec::new();
        if let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/task")) {
            for e in rd.flatten() {
                let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
                let comm = comm.trim().to_string();
                if comm.starts_with("k5net-l") {
                    let s = std::fs::read_to_string(e.path().join("stat")).unwrap_or_default();
                    lanes.push((comm, parse(&s)));
                }
            }
        }
        lanes.sort_by(|a, b| a.0.cmp(&b.0));
        (all, lanes)
    }

    fn cpu_delta(a: &(f64, Vec<(String, f64)>), b: &(f64, Vec<(String, f64)>)) -> String {
        let lanes: Vec<String> =
            b.1.iter()
                .map(|(n, v)| {
                    let v0 = a.1.iter().find(|x| &x.0 == n).map_or(0.0, |x| x.1);
                    format!("{n}={:.2}", v - v0)
                })
                .collect();
        format!("{:.2} s ({})", b.0 - a.0, lanes.join(" "))
    }

    /// The JSON number after `"key":` in `text` (the first one).
    /// One lane of a status's `lane_detail`.
    #[derive(Clone, Copy, Default)]
    struct LaneDetail {
        lane: u8,
        cpu_ms: u64,
        tun_packets: u64,
        inner_udp: u64,
        queued_bulk: u64,
        unsent: u64,
        blocked_waits: u64,
        head_dropped: u64,
        share_dropped: u64,
    }

    /// Every lane of a status's `lane_detail` (none in a status without it).
    fn lane_details(text: &str) -> Vec<LaneDetail> {
        let Some(at) = text.find("\"lane_detail\":") else {
            return Vec::new();
        };
        let rest = &text[at..];
        let end = rest.find(']').unwrap_or(rest.len());
        rest[..end]
            .split("{\"lane\":")
            .skip(1)
            .map(|seg| {
                let one = format!("{{\"lane\":{seg}");
                let n = |k: &str| json_num(&one, k).unwrap_or(0);
                LaneDetail {
                    lane: n("lane") as u8,
                    cpu_ms: n("cpu_ms"),
                    tun_packets: n("tun_packets"),
                    inner_udp: n("inner_udp"),
                    queued_bulk: n("queued_bulk"),
                    unsent: n("unsent"),
                    blocked_waits: n("blocked_waits"),
                    head_dropped: n("head_dropped"),
                    share_dropped: n("share_dropped"),
                }
            })
            .collect()
    }

    fn json_num(text: &str, key: &str) -> Option<u64> {
        let at = text.find(&format!("\"{key}\":"))? + key.len() + 3;
        let digits: String = text[at..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().ok()
    }

    struct Env {
        bin: PathBuf,
        pa: String,
        pb: String,
        a: Node,
        b: Node,
        failed: bool,
        /// Each node's public static-peer line.
        keys: (String, String),
    }

    impl Env {
        fn ns(&self, pid: &str, args: &[&str]) -> (bool, String) {
            let mut v = vec!["-t", pid, "-n", "--"];
            v.extend_from_slice(args);
            sh("nsenter", &v)
        }

        fn spawn_in(&self, pid: &str, args: &[&str]) -> Child {
            Command::new("nsenter")
                .args(["-t", pid, "-n", "--"])
                .arg(self.bin.join("perf-host"))
                .args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("a helper")
        }

        fn start_daemon(&self, pid: &str, bin: &str, n: &Node) -> Child {
            let log = std::fs::File::create(&n.log).unwrap();
            Command::new("nsenter")
                .args(["-t", pid, "-n", "--"])
                .arg(self.bin.join(bin))
                .args(["run", "--config"])
                .arg(&n.conf)
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .expect("start the daemon")
        }

        fn wait_normal(&self, sock: &Path) -> bool {
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(30) {
                let (ok, out) = ctl(&self.bin, sock, "status --json");
                if ok
                    && out.contains(r#""session":"normal""#)
                    && out.contains(r#""state":"validated""#)
                {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            false
        }

        fn set_neck(&self, neck: Neck) {
            let _ = self.ns(&self.pa, &["tc", "qdisc", "del", "dev", "k5va", "root"]);
            if let Neck::Tbf(mbit) = neck {
                // A burst of 1 ms at the rate (at least 128 KB, so a 64 KB GSO packet
                // passes whole), and a queue of 20 ms at the rate behind it.
                let burst = (u64::from(mbit) * 1000 / 8).max(128 * 1024);
                let (ok, out) = self.ns(
                    &self.pa,
                    &[
                        "tc",
                        "qdisc",
                        "replace",
                        "dev",
                        "k5va",
                        "root",
                        "tbf",
                        "rate",
                        &format!("{mbit}mbit"),
                        "burst",
                        &burst.to_string(),
                        "latency",
                        "20ms",
                    ],
                );
                assert!(ok, "tbf on k5va: {out}");
            }
        }

        fn tc_line(&self, dev: &str) -> String {
            self.tc_line_in(&self.pa, dev)
        }

        fn tc_line_in(&self, pid: &str, dev: &str) -> String {
            let (_, out) = self.ns(pid, &["tc", "-s", "qdisc", "show", "dev", dev]);
            out.split_whitespace().collect::<Vec<_>>().join(" ")
        }

        /// Drops below our own counters, now: the machine's backlog queues
        /// (`/proc/net/softnet_stat`, the second column of every CPU: packets the kernel
        /// dropped because a CPU's input queue was full, which a veth's receiver goes
        /// through), and the veth ends' receive and transmit drops (`/proc/net/dev` in
        /// each namespace).
        fn drop_counts(&self) -> [u64; 5] {
            let softnet: u64 = std::fs::read_to_string("/proc/net/softnet_stat")
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.split_whitespace().nth(1))
                .filter_map(|x| u64::from_str_radix(x, 16).ok())
                .sum();
            let dev = |pid: &str, name: &str| -> (u64, u64) {
                let (_, out) = self.ns(pid, &["cat", "/proc/net/dev"]);
                for l in out.lines() {
                    if let Some(rest) = l.trim_start().strip_prefix(&format!("{name}:")) {
                        let v: Vec<u64> = rest
                            .split_whitespace()
                            .map(|x| x.parse().unwrap_or(0))
                            .collect();
                        if v.len() >= 12 {
                            return (v[3], v[11]);
                        }
                    }
                }
                (0, 0)
            };
            let (ar, at) = dev(&self.pa, "k5va");
            let (br, bt) = dev(&self.pb, "k5vb");
            [softnet, ar, at, br, bt]
        }

        /// Runs one case; returns its result line (empty if it could not run).
        fn run(&mut self, c: &Case) -> String {
            println!("== case {}", c.name);
            println!(
                "setup: bottleneck {}; {}; streams {}; echo {}; path ceiling {}; config [{}]",
                neck_name(c.neck),
                c.daemon
                    .map_or("bare veth".to_string(), |b| format!("tunnel, daemon {b}")),
                c.streams,
                c.echo,
                c.path,
                c.extra.trim().replace('\n', "; ")
            );
            self.set_neck(c.neck);
            let mut daemons = Vec::new();
            let mut dst = "198.19.10.2";
            if let Some(bin) = c.daemon {
                let (ka, kb) = &self.keys;
                std::fs::write(
                    self.a.dir.join("peers"),
                    format!(
                        "{kb} endpoint=198.19.10.2:51820 inner=198.18.0.2 path={}\n",
                        c.path
                    ),
                )
                .unwrap();
                std::fs::write(
                    self.b.dir.join("peers"),
                    format!(
                        "{ka} endpoint=198.19.10.1:51820 inner=198.18.0.1 path={}\n",
                        c.path
                    ),
                )
                .unwrap();
                self.a.write_config("198.18.0.1", &c.extra);
                self.b.write_config("198.18.0.2", &c.extra);
                daemons.push(self.start_daemon(&self.pa.clone(), bin, &self.a));
                daemons.push(self.start_daemon(&self.pb.clone(), bin, &self.b));
                if !(self.wait_normal(&self.a.sock) && self.wait_normal(&self.b.sock)) {
                    println!(
                        "FAIL {}: no session; a's log:\n{}",
                        c.name,
                        std::fs::read_to_string(&self.a.log).unwrap_or_default()
                    );
                    self.failed = true;
                    for d in &mut daemons {
                        stop(d);
                    }
                    return String::new();
                }
                dst = "198.18.0.2";
                let (_, doc) = ctl(&self.bin, &self.a.sock, "doctor");
                for l in doc.lines().filter(|l| l.contains("interface")) {
                    println!("a's doctor: {}", l.trim());
                }
            }
            let mut echo = self.spawn_in(&self.pb.clone(), &["echo-serve", ECHO_PORT]);
            let mut sink = self.spawn_in(&self.pb.clone(), &["tcp-sink", SINK_PORT]);
            std::thread::sleep(Duration::from_millis(300));
            let dev = if c.daemon.is_some() { "k5d0" } else { "k5va" };
            // Every lane's socket, summed: lane `l` is on 51820 + `l`.
            let ports = match lanes_of(&c.extra) {
                1 => "51820".to_string(),
                n => format!("51820-{}", 51820 + u32::from(n) - 1),
            };
            let samp_a = self.spawn_in(
                &self.pa.clone(),
                &["sample", &(SECS - 1).to_string(), &ports, dev],
            );
            let samp_b = self.spawn_in(
                &self.pb.clone(),
                &["sample", &(SECS - 1).to_string(), &ports, dev],
            );
            let cpu0: Vec<_> = daemons.iter().map(|d| cpu_of(d.id())).collect();
            // Our own queues and the TUN reads, from a's status every 250 ms.
            let stop_poll = Arc::new(AtomicBool::new(false));
            let seen = Arc::new(Mutex::new((0u64, 0u64, 0u64, 0u64)));
            // Each lane's: (samples, queued bulk sum, its max, unsent sum, its max).
            let lane_seen = Arc::new(Mutex::new(vec![[0u64; 5]; 8]));
            let poller = c.daemon.map(|_| {
                let (bin, sock) = (self.bin.clone(), self.a.sock.clone());
                let (stop_poll, seen) = (stop_poll.clone(), seen.clone());
                let lane_seen = lane_seen.clone();
                std::thread::spawn(move || {
                    while !stop_poll.load(Ordering::Relaxed) {
                        let (_, out) = ctl(&bin, &sock, "status --all --json");
                        let l = json_num(&out, "queued_latency").unwrap_or(0);
                        let b = json_num(&out, "queued_bulk").unwrap_or(0);
                        let mut s = seen.lock().unwrap();
                        s.0 = s.0.max(l);
                        s.1 = s.1.max(b);
                        s.2 += b;
                        s.3 += 1;
                        drop(s);
                        let mut ls = lane_seen.lock().unwrap();
                        for d in lane_details(&out) {
                            let x = &mut ls[usize::from(d.lane) % 8];
                            x[0] += 1;
                            x[1] += d.queued_bulk;
                            x[2] = x[2].max(d.queued_bulk);
                            x[3] += d.unsent;
                            x[4] = x[4].max(d.unsent);
                        }
                        drop(ls);
                        std::thread::sleep(Duration::from_millis(250));
                    }
                })
            });
            let counters = |e: &Env, n: &Node| {
                if c.daemon.is_some() {
                    ctl(&e.bin, &n.sock, "status --all --json").1
                } else {
                    String::new()
                }
            };
            let before = counters(self, &self.a);
            let before_b = counters(self, &self.b);
            let drops0 = self.drop_counts();
            let helper = self.bin.join("perf-host");
            let pa = self.pa.clone();
            let streams = c.streams.to_string();
            let echo_arg = if c.echo { "1" } else { "0" };
            let runner = std::thread::spawn({
                let dst = dst.to_string();
                move || {
                    sh(
                        "nsenter",
                        &[
                            "-t",
                            &pa,
                            "-n",
                            "--",
                            helper.to_str().unwrap(),
                            "bulk-latency",
                            &dst,
                            &streams,
                            &SECS.to_string(),
                            echo_arg,
                        ],
                    )
                }
            });
            std::thread::sleep(Duration::from_secs(SECS / 2));
            if c.daemon.is_some() {
                println!("mid tc k5d0: {}", self.tc_line("k5d0"));
                let (_, st) = ctl(&self.bin, &self.a.sock, "status");
                for l in st.lines().filter(|l| l.trim_start().starts_with("path ")) {
                    println!("mid a's path: {}", l.trim());
                }
                let (_, doc) = ctl(&self.bin, &self.a.sock, "doctor");
                for l in doc
                    .lines()
                    .filter(|l| l.contains("sockets") || l.contains("path ceiling"))
                {
                    println!("mid a's doctor: {}", l.trim());
                }
            }
            if c.neck != Neck::None {
                println!("mid tc k5va: {}", self.tc_line("k5va"));
            }
            let (ok, out) = runner.join().unwrap();
            stop_poll.store(true, Ordering::Relaxed);
            if let Some(p) = poller {
                let _ = p.join();
            }
            let after = counters(self, &self.a);
            let after_b = counters(self, &self.b);
            let drops1 = self.drop_counts();
            let cpu1: Vec<_> = daemons.iter().map(|d| cpu_of(d.id())).collect();
            let line = out.lines().last().unwrap_or("").to_string();
            println!("result: {line}");
            for (who, s) in [("a", samp_a), ("b", samp_b)] {
                let o = s.wait_with_output().expect("the sampler");
                println!(
                    "kernel {who} ({dev}, port {ports}): {}",
                    String::from_utf8_lossy(&o.stdout).trim()
                );
            }
            println!(
                "drops (whole run): softnet backlog {}; k5va rx {} tx {}; k5vb rx {} tx {}",
                drops1[0].saturating_sub(drops0[0]),
                drops1[1].saturating_sub(drops0[1]),
                drops1[2].saturating_sub(drops0[2]),
                drops1[3].saturating_sub(drops0[3]),
                drops1[4].saturating_sub(drops0[4]),
            );
            if c.daemon.is_some() {
                println!("end tc k5d0: {}", self.tc_line("k5d0"));
                println!("end tc b k5d0: {}", self.tc_line_in(&self.pb, "k5d0"));
                for (who, b0, b1) in [("a", &before, &after), ("b", &before_b, &after_b)] {
                    let d = |k: &str| {
                        json_num(b1, k)
                            .unwrap_or(0)
                            .saturating_sub(json_num(b0, k).unwrap_or(0))
                    };
                    println!(
                        "drops {who}: latency {} stale {} head {} (all our queues {}); held {} hold dropped {}; refused {}; k5p dropped datagrams {}; tun written {} write failed {}; ecn dropped {}; bad inner {} bad source {}; duplicated {}; passes {} ({:.0}/s) waits {} blocked waits {}; send buffer shared {} times, among at most {} lanes; queues shared among at most {} lanes, {} dropped for the share",
                        d("latency_dropped"),
                        d("stale_dropped"),
                        d("head_dropped"),
                        d("traffic_dropped"),
                        d("held"),
                        d("hold_dropped"),
                        d("refused"),
                        d("dropped_datagrams"),
                        d("tun_written"),
                        d("tun_write_failed"),
                        d("ecn_dropped"),
                        d("bad_inner"),
                        d("bad_source"),
                        d("duplicated"),
                        d("passes"),
                        d("passes") as f64 / SECS as f64,
                        d("waits"),
                        d("blocked_waits"),
                        d("send_shares"),
                        json_num(b1, "send_share_max").unwrap_or(0),
                        json_num(b1, "bulk_share_max").unwrap_or(0),
                        d("share_dropped"),
                    );
                }
                let s = *seen.lock().unwrap();
                let d = |k: &str| {
                    json_num(&after, k)
                        .unwrap_or(0)
                        .saturating_sub(json_num(&before, k).unwrap_or(0))
                };
                println!(
                    "ours a: queued latency max {} bulk max {} bulk mean {}; tun reads {} fills {} full {} ({:.1}% of fills found a backlog); passes {} waits {} packets {} dropped by our queues {}; icmp too-big sent {} limited {}, too-big dropped {}, fragments {}",
                    s.0,
                    s.1,
                    s.2 / s.3.max(1),
                    d("tun_reads"),
                    d("tun_fills"),
                    d("tun_full"),
                    100.0 * d("tun_full") as f64 / d("tun_fills").max(1) as f64,
                    d("passes"),
                    d("waits"),
                    d("tun_packets"),
                    d("traffic_dropped"),
                    d("icmp_sent"),
                    d("icmp_limited"),
                    d("too_big_dropped"),
                    d("fragments"),
                );
                for (who, (c0, c1)) in ["a", "b"].iter().zip(cpu0.iter().zip(cpu1.iter())) {
                    println!("cpu {who}: {}", cpu_delta(c0, c1));
                }
                // Each of a's lanes: where its backlog waited (its queues, sampled every
                // 250 ms; its batch's sealed and unsent), what it read (inner UDP: the
                // echo is the case's one UDP flow a to b, so its lane is the one that read
                // it), its waits for a full socket, and what it dropped.
                let (l0, l1) = (lane_details(&before), lane_details(&after));
                let ls = lane_seen.lock().unwrap().clone();
                let mut parts = Vec::new();
                for d1 in &l1 {
                    let d0 = l0
                        .iter()
                        .find(|d| d.lane == d1.lane)
                        .copied()
                        .unwrap_or_default();
                    let x = ls[usize::from(d1.lane) % 8];
                    let n = x[0].max(1);
                    parts.push(format!(
                        "l{} read {} udp {} cpu_ms {} blocked_waits {} head_dropped {} share_dropped {} queued_bulk mean {} max {} unsent mean {} max {}",
                        d1.lane,
                        d1.tun_packets.saturating_sub(d0.tun_packets),
                        d1.inner_udp.saturating_sub(d0.inner_udp),
                        d1.cpu_ms.saturating_sub(d0.cpu_ms),
                        d1.blocked_waits.saturating_sub(d0.blocked_waits),
                        d1.head_dropped.saturating_sub(d0.head_dropped),
                        d1.share_dropped.saturating_sub(d0.share_dropped),
                        x[1] / n,
                        x[2],
                        x[3] / n,
                        x[4],
                    ));
                }
                println!("lanes a: {}", parts.join("; "));
                // With --timing: each side's stages over the case, every lane added, per
                // datagram received (the receiving stages) and per packet read from the
                // TUN (the sending ones); and each as a share of the daemon's CPU.
                if TIMING.load(Ordering::Relaxed) {
                    for (who, b0, b1, ci) in
                        [("a", &before, &after, 0), ("b", &before_b, &after_b, 1)]
                    {
                        let d = |k: &str| {
                            json_num(b1, k)
                                .unwrap_or(0)
                                .saturating_sub(json_num(b0, k).unwrap_or(0))
                        };
                        let rx = d("udp_received").max(1);
                        let tx = d("tun_packets").max(1);
                        let cpu_ns = (((cpu1[ci].0 - cpu0[ci].0) * 1e9) as u64).max(1);
                        let mut line = format!(
                            "stages {who}: received {rx} read {tx} cpu_ms {}",
                            cpu_ns / 1_000_000
                        );
                        for (k, per) in [
                            ("recv", rx),
                            ("open", rx),
                            ("rx_lane_wait", rx),
                            ("rx_aead", rx),
                            ("rx_lane_hold", rx),
                            ("rx_core_hold", rx),
                            ("deliver", rx),
                            ("output", rx),
                            ("write", rx),
                            ("lock", rx + tx),
                            ("timers", rx + tx),
                            ("tun_read", tx),
                            ("split", tx),
                            ("classify", tx),
                            ("route", tx),
                            ("seal", tx),
                            ("train", tx),
                            ("send", tx),
                        ] {
                            let v = d(&format!("stage_{k}_ns"));
                            line += &format!(
                                " {k}_ns_pkt={:.0} {k}_cpu={:.3}",
                                v as f64 / per as f64,
                                v as f64 / cpu_ns as f64
                            );
                        }
                        println!("{line}");
                    }
                }
            }
            if c.neck != Neck::None {
                println!("end tc k5va: {}", self.tc_line("k5va"));
            }
            let _ = echo.kill();
            let _ = sink.kill();
            let _ = echo.wait();
            let _ = sink.wait();
            for (d, n) in daemons.iter_mut().zip([&self.a, &self.b]) {
                let code = stop(d);
                if code != Some(0) {
                    println!(
                        "FAIL {}: {}'s daemon exit {code:?}; log:\n{}",
                        c.name,
                        n.name,
                        std::fs::read_to_string(&n.log).unwrap_or_default()
                    );
                    self.failed = true;
                }
            }
            self.set_neck(Neck::None);
            let echoed = num(&line, "echoed=");
            let gbps = num(&line, "bulk_gbps=");
            if !ok || (c.echo && missing(echoed)) || missing(gbps) {
                println!("FAIL {}: the run gave no result: {out}", c.name);
                self.failed = true;
                return String::new();
            }
            line
        }
    }

    fn orchestrate(only: Option<&[String]>) -> i32 {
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
        for tool in ["ip", "tc", "nsenter", "unshare", "kill"] {
            assert!(on_path(tool), "`{tool}` is not on PATH");
        }
        let all = cases();
        let picked: Vec<Case> = match only {
            Some(names) => {
                for n in names {
                    assert!(all.iter().any(|c| &c.name == n), "no case named {n}");
                }
                all.into_iter()
                    .filter(|c| names.contains(&c.name))
                    .collect()
            }
            None => all,
        };
        // The programs the picked cases need, beside this one.
        let mut need = vec!["k5net-ctl", "perf-host", "k5net"];
        need.extend(picked.iter().filter_map(|c| c.daemon));
        for b in need {
            assert!(bin.join(b).exists(), "{b} is not beside this program");
        }
        println!("== host: {}", host_line());
        println!(
            "numbers are indicative only: one machine, veth links; each case {SECS} s; the echo a 64-byte UDP datagram every 10 ms from second 1 to {}",
            SECS - 1
        );
        let root = scratch();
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
        let mut env = Env {
            bin: bin.clone(),
            pa: pids[0].clone(),
            pb: pids[1].clone(),
            a: Node::new(&root, "a"),
            b: Node::new(&root, "b"),
            failed: false,
            keys: (String::new(), String::new()),
        };
        must(
            "ip",
            &[
                "link", "add", "k5va", "type", "veth", "peer", "name", "k5vb",
            ],
        );
        must("ip", &["link", "set", "k5va", "netns", &env.pa]);
        must("ip", &["link", "set", "k5vb", "netns", &env.pb]);
        for (pid, dev, v4) in [
            (env.pa.clone(), "k5va", "198.19.10.1/24"),
            (env.pb.clone(), "k5vb", "198.19.10.2/24"),
        ] {
            for args in [
                vec!["ip", "link", "set", "lo", "up"],
                vec!["ip", "addr", "add", v4, "dev", dev],
                vec!["ip", "link", "set", dev, "up"],
            ] {
                let (ok, out) = env.ns(&pid, &args);
                assert!(ok, "{args:?}: {out}");
            }
        }
        env.a.write_config("198.18.0.1", "");
        env.b.write_config("198.18.0.2", "");
        let (ka, kb) = (env.a.key(&bin), env.b.key(&bin));
        env.keys = (ka, kb);
        let mut bare: Vec<(String, f64)> = Vec::new();
        let mut verdicts: Vec<(String, bool, String)> = Vec::new();
        let mut table: Vec<String> = Vec::new();
        for c in &picked {
            let line = env.run(c);
            if line.is_empty() {
                continue;
            }
            let p99 = num(&line, "p99_ms=");
            table.push(format!(
                "{:<28} gbps {:>6.2}  p50 {:>7.3}  p99 {:>7.3}  fwd p99 {:>7.3}  rev p99 {:>7.3}",
                c.name,
                num(&line, "bulk_gbps="),
                num(&line, "p50_ms="),
                p99,
                num(&line, "fwd_p99_ms="),
                num(&line, "rev_p99_ms="),
            ));
            if c.daemon.is_none() {
                bare.push((neck_name(c.neck), p99));
            }
            if c.daemon.is_some()
                && c.echo
                && let Some((_, b)) = bare.iter().rev().find(|(n, _)| *n == neck_name(c.neck))
            {
                let limit = b + 1.0 + 0.1 * b;
                let pass = p99 <= limit;
                let what = format!(
                    "tunnel p99 {p99:.3} ms vs bare p99 {b:.3} ms under bottleneck {}: limit {limit:.3} ms (bare + 1 ms + 10%)",
                    neck_name(c.neck)
                );
                println!(
                    "compare {}: {} {what}",
                    c.name,
                    if pass { "within" } else { "over" }
                );
                if c.verdict {
                    verdicts.push((c.name.clone(), pass, what));
                }
            }
        }
        for h in &mut holders {
            let _ = h.kill();
            let _ = h.wait();
        }
        let _ = std::fs::remove_dir_all(&root);
        println!("== summary");
        for t in &table {
            println!("{t}");
        }
        println!("== the pass mark");
        let mut ok = !env.failed;
        for (name, pass, what) in &verdicts {
            println!("{} {name}: {what}", if *pass { "PASS" } else { "FAIL" });
            ok &= pass;
        }
        println!("perf-host: {}", if ok { "PASSED" } else { "FAILED" });
        i32::from(!ok)
    }
}
