//! The two-Mac test's helper: the traffic and the measurements between two k5net daemons,
//! one on each of two Macs on one LAN, each started by the real `k5net` binary from a
//! configuration file (the package's `run.sh` does that;
//! says how the two runs are started together). A program of its own (no test harness),
//! built with the `host-tests` feature, shipped in the two-Mac package. macOS only.
//!
//! ```text
//!   Mac a: utun 198.18.0.1   UDP <a's LAN address>:51820 ─┐ the office LAN: ordinary
//!   Mac b: utun 198.18.0.2   UDP <b's LAN address>:51820 ─┘ UDP between the two Macs
//! ```
//!
//! Subcommands:
//! - `swap a|b <my LAN ip> <peer's LAN ip> <my line file> <timeout s>`: the two machines'
//!   public static-peer lines, swapped over one TCP connection on the LAN (port 5299):
//!   b listens on its LAN address and takes a connection from the peer's address only;
//!   a connects, retrying, until the timeout. Prints the peer's line. Public keys only.
//! - `serve <bind ip> <ctl> <socket> <pid> <deadline s> <LAN ip> <peer's LAN ip>` (b):
//!   on the LAN address, the baseline's TCP sink (5310) and source (5311) for the peer's
//!   LAN address only; in the tunnel, a TCP sink
//!   (5301), a TCP source (5302), a UDP echo (5300), a UDP counter (5303), and a control
//!   port (5304) on which a marks each phase's start and end; at each mark b reads its
//!   own daemon's counters and CPU, and at the end prints the cost of each phase on b.
//!   Ends at `done` from a, or at the deadline.
//! - `drive <peer ip> <ctl> <socket> <pid> <peer's LAN ip>` (a): the phases, each marked
//!   on both ends:
//!   ping; the bare LAN's ping and bulk TCP between the LAN addresses (the baseline, to
//!   b's LAN sink and source on ports 5310 and 5311); bulk TCP a to b and b to a, 1 and
//!   4 streams; UDP at 200 and 800 Mbit/s with loss counted by b; the 64-byte echo every
//!   10 ms under 4 streams of bulk, and idle. Prints each phase's numbers and its cost on
//!   a.
//! - `pacing <peer ip> <ctl> <socket> <pid> <peer's LAN ip> <settings> <rounds> <secs>`
//!   (a): for each round and each pacer setting (`k5net-ctl dev-pacing`, on both ends;
//!   the order reversed on even rounds), the bare LAN then the tunnel under the same load:
//!   bulk TCP a to b 1 stream, b to a 1 stream, a to b 4 streams, and the echo under 4
//!   streams (on b's LAN echo, 5312, for the bare LAN); `secs` each. b answers `pacing
//!   <setting>` on the control port by setting its own pacer.
//!
//! **The cost of a phase on one end** (from the daemon's `status --all --json`, before and
//! after): the lane thread's CPU time and the process's, as a share of the phase; packets
//! per utun read (packets read over read calls that found one) and per `sendmsg_x` (UDP
//! packets over send calls); and system calls per packet: every utun read and write call,
//! every UDP send and receive call, and every wait, over the packets the lane moved
//! (read from the utun plus written to it).
//!
//! Each cost line also has the drops in the sender's queues, the TCP data packets the
//! whole machine retransmitted (`netstat -s -p tcp`), and the pacer's counters; each
//! `PACER` line is one interval between two lane records the pacer took on that end
//! during the phase.
//!
//! The last line of `drive` (and `pacing`) is `two-mac: PASSED` or `FAILED` (no control connection, a
//! phase with no traffic, or a counter that did not move).

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("two_mac runs on macOS only");
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = mac::main(&args);
    std::process::exit(code);
}

#[cfg(target_os = "macos")]
mod mac {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const SWAP_PORT: u16 = 5299;
    const ECHO_PORT: u16 = 5300;
    const SINK_PORT: u16 = 5301;
    const SOURCE_PORT: u16 = 5302;
    const COUNT_PORT: u16 = 5303;
    const CTL_PORT: u16 = 5304;
    /// The bare LAN's own sink and source, on b's LAN address: the baseline.
    const LAN_SINK_PORT: u16 = 5310;
    const LAN_SOURCE_PORT: u16 = 5311;
    /// The bare LAN's echo, on b's LAN address.
    const LAN_ECHO_PORT: u16 = 5312;
    const BULK_SECS: u64 = 8;
    const UDP_SECS: u64 = 5;
    const UDP_LEN: usize = 1200;

    pub fn main(a: &[String]) -> i32 {
        match a.first().map(String::as_str) {
            Some("swap") if a.len() == 6 => swap(a),
            Some("serve") if a.len() == 8 => serve(a),
            Some("drive") if a.len() == 6 => drive(a),
            Some("pacing") if a.len() == 9 => pacing(a),
            _ => {
                eprintln!(
                    "usage: two-mac swap a|b <me> <peer> <line file> <timeout s> | \
                     serve <bind> <ctl> <socket> <pid> <deadline s> <lan ip> <peer lan ip> | \
                     drive <peer ip> <ctl> <socket> <pid> <peer lan ip> | \
                     pacing <peer ip> <ctl> <socket> <pid> <peer lan ip> <modes> <rounds> <secs>"
                );
                2
            }
        }
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse()
            .unwrap_or_else(|_| panic!("not an IPv4 address: {s:?}"))
    }

    // ---- swap ---------------------------------------------------------------------------

    fn read_line(s: &mut TcpStream) -> Option<String> {
        s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
        let mut r = BufReader::new(s.take(16 * 1024));
        let mut l = String::new();
        r.read_line(&mut l).ok()?;
        let l = l.trim().to_string();
        // A public static-peer line: `peer id=… key=… kem=…`, nothing else.
        let ok = l.starts_with("peer id=")
            && l.contains(" key=")
            && l.contains(" kem=")
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" =".contains(&b));
        ok.then_some(l)
    }

    fn swap(a: &[String]) -> i32 {
        let (role, me, peer) = (a[1].as_str(), ip(&a[2]), ip(&a[3]));
        let mine = std::fs::read_to_string(&a[4]).expect("my line");
        let mine = mine.trim();
        let deadline = Instant::now() + Duration::from_secs(a[5].parse().expect("a timeout"));
        let theirs = match role {
            "b" => {
                let l = TcpListener::bind((me, SWAP_PORT)).expect("listen for the swap");
                l.set_nonblocking(true).unwrap();
                loop {
                    if Instant::now() > deadline {
                        eprintln!("swap: no connection from {peer} in time");
                        return 1;
                    }
                    match l.accept() {
                        Ok((mut s, from)) if from.ip() == IpAddr::V4(peer) => {
                            s.set_nonblocking(false).unwrap();
                            let Some(t) = read_line(&mut s) else {
                                eprintln!("swap: the peer's line was not a public key line");
                                return 1;
                            };
                            let _ = writeln!(s, "{mine}");
                            break t;
                        }
                        Ok((s, from)) => {
                            eprintln!("swap: refused a connection from {from}");
                            drop(s);
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(100)),
                    }
                }
            }
            "a" => loop {
                if Instant::now() > deadline {
                    eprintln!("swap: {peer} never answered");
                    return 1;
                }
                let to = SocketAddr::new(IpAddr::V4(peer), SWAP_PORT);
                match TcpStream::connect_timeout(&to, Duration::from_secs(2)) {
                    Ok(mut s) => {
                        let _ = writeln!(s, "{mine}");
                        match read_line(&mut s) {
                            Some(t) => break t,
                            None => {
                                eprintln!("swap: the peer's line was not a public key line");
                                return 1;
                            }
                        }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(500)),
                }
            },
            _ => {
                eprintln!("swap: role a or b");
                return 2;
            }
        };
        println!("{theirs}");
        0
    }

    // ---- the daemon's counters ------------------------------------------------------------

    /// The counters a phase's cost is made of, then the pacer's (of the one peer).
    const KEYS: [&str; 37] = [
        "lane_records_sent",
        "lane_records_taken",
        "lane_intervals",
        "lane_intervals_no_loss",
        "lane_records_stale",
        "lane_records_ahead",
        "lane_records_more",
        "idle_wakes",
        "no_buffers",
        "queue_dropped",
        "reports",
        "lossy",
        "turned_on",
        "on_ms",
        "earned",
        "spent",
        "forfeited",
        "trains_cut",
        "dropped_stale",
        "lane_cpu_ms",
        "tun_packets",
        "tun_reads",
        "tun_read_calls",
        "tun_empty_reads",
        "tun_write_calls",
        "tun_writes",
        "tun_written",
        "udp_send_calls",
        "udp_sent",
        "udp_recv_calls",
        "udp_received",
        "waits",
        "passes",
        "dropped_datagrams",
        "blocked_waits",
        "zero_waits",
        "paced",
    ];

    #[derive(Clone)]
    struct Snap {
        at: Instant,
        vals: Vec<u64>,
        /// The daemon process's CPU time, milliseconds.
        proc_ms: u64,
        /// TCP data packets retransmitted, the whole machine (`netstat -s -p tcp`).
        rexmt: u64,
        /// The pacer's last intervals (lane records, by counter): `[seq, at_ms, sent, rx,
        /// sent_now, loss_ppm (-1: none), rx_rate, on, rate]`.
        log: Vec<[i64; 9]>,
    }

    /// The pacer's interval log from `status --all --json` (`"log":[[…],…]`).
    fn pacer_log(text: &str) -> Vec<[i64; 9]> {
        let Some(at) = text.find("\"log\":[") else {
            return Vec::new();
        };
        let rest = &text[at + 7..];
        if rest.starts_with(']') {
            return Vec::new();
        }
        let Some(end) = rest
            .find("]]")
            .map(|e| e + 2)
            .or_else(|| rest.find(']').map(|e| e + 1))
        else {
            return Vec::new();
        };
        rest[..end]
            .split('[')
            .filter_map(|e| {
                let v: Vec<i64> = e
                    .split([',', ']'])
                    .filter_map(|n| n.trim().parse().ok())
                    .collect();
                <[i64; 9]>::try_from(v).ok()
            })
            .collect()
    }

    /// `netstat -s -p tcp`: "N data packets (M bytes) retransmitted", the whole machine.
    fn tcp_rexmt() -> u64 {
        let out = Command::new("netstat")
            .args(["-s", "-p", "tcp"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        out.lines()
            .find(|l| l.contains("data packets") && l.contains("retransmitted"))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    }

    fn json_num(text: &str, key: &str) -> Option<u64> {
        let at = text.find(&format!("\"{key}\":"))? + key.len() + 3;
        let d: String = text[at..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        d.parse().ok()
    }

    /// `ps -o time=`: `[[dd-]hh:]mm:ss.cc`, in milliseconds.
    fn proc_ms(pid: &str) -> u64 {
        let out = Command::new("ps")
            .args(["-o", "time=", "-p", pid])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        let mut ms = 0f64;
        for part in out.split(':') {
            ms = ms * 60.0 + part.parse::<f64>().unwrap_or(0.0);
        }
        (ms * 1000.0) as u64
    }

    fn snap(ctl: &str, sock: &str, pid: &str) -> Snap {
        let out = Command::new(ctl)
            .args(["--socket", sock, "status", "--all", "--json"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        Snap {
            at: Instant::now(),
            vals: KEYS
                .iter()
                .map(|k| json_num(&out, k).unwrap_or(0))
                .collect(),
            proc_ms: proc_ms(pid),
            rexmt: tcp_rexmt(),
            log: pacer_log(&out),
        }
    }

    /// The pacer's intervals taken during a phase on this end, one line each.
    fn pacer_lines(who: &str, name: &str, s0: &Snap, s1: &Snap) -> Vec<String> {
        let first = s0.log.last().map_or(0, |r| r[0]);
        s1.log
            .iter()
            .filter(|r| r[0] > first)
            .map(|r| {
                format!(
                    "PACER {who} phase={name} seq={} at_ms={} sent={} rx={} sent_now={} \
                     loss_ppm={} rx_rate_mbit={:.1} on={} rate_mbit={:.1}",
                    r[0],
                    r[1],
                    r[2],
                    r[3],
                    r[4],
                    r[5],
                    r[6] as f64 * 8.0 / 1e6,
                    r[7],
                    r[8] as f64 * 8.0 / 1e6,
                )
            })
            .collect()
    }

    fn per(n: f64, d: f64) -> f64 {
        if d > 0.0 { n / d } else { 0.0 }
    }

    /// One phase's cost on this end, as one line.
    fn cost(who: &str, name: &str, s0: &Snap, s1: &Snap) -> String {
        let d = |k: &str| {
            let i = KEYS.iter().position(|x| *x == k).expect("a key");
            s1.vals[i].saturating_sub(s0.vals[i]) as f64
        };
        let secs = (s1.at - s0.at).as_secs_f64();
        let out_pkts = d("tun_packets");
        let in_pkts = d("tun_written");
        let moved = out_pkts + in_pkts;
        let calls = d("tun_read_calls")
            + d("tun_write_calls")
            + d("udp_send_calls")
            + d("udp_recv_calls")
            + d("waits");
        let full_reads = d("tun_read_calls") - d("tun_empty_reads");
        let on_s = d("on_ms") / 1000.0;
        let pacer = format!(
            " queue_dropped={} dropped_stale={} tcp_rexmt_machine={} pacer_reports={} \
             pacer_lossy={} pacer_turned_on={} pacer_on_ms={} pacer_trains_cut={} \
             pacer_earned_mbit={:.1} pacer_spent_mbit={:.1} pacer_forfeited_pct={:.1} \
             lane_records_sent={} lane_records_taken={} lane_intervals={} \
             lane_intervals_no_loss={} lane_records_stale={} lane_records_ahead={} \
             lane_records_more={}",
            d("queue_dropped"),
            d("dropped_stale"),
            s1.rexmt.saturating_sub(s0.rexmt),
            d("reports"),
            d("lossy"),
            d("turned_on"),
            d("on_ms"),
            d("trains_cut"),
            per(d("earned") * 8.0 / 1e6, on_s),
            per(d("spent") * 8.0 / 1e6, on_s),
            per(100.0 * d("forfeited"), d("earned")),
            d("lane_records_sent"),
            d("lane_records_taken"),
            d("lane_intervals"),
            d("lane_intervals_no_loss"),
            d("lane_records_stale"),
            d("lane_records_ahead"),
            d("lane_records_more"),
        );
        format!(
            "COST {who} phase={name} secs={secs:.2} lane_cpu={:.3} process_cpu={:.3} \
             utun_out_pkts={out_pkts} utun_in_pkts={in_pkts} pkts_per_utun_read={:.2} \
             empty_utun_reads={} pkts_per_utun_write={:.2} udp_sent={} pkts_per_sendmsg_x={:.2} \
             udp_received={} pkts_per_recv={:.2} waits={} passes={} syscalls={calls} \
             syscalls_per_pkt={:.2} lane_cpu_us_per_pkt={:.2} dropped_datagrams={} \
             blocked_waits={} zero_waits={} idle_wakes={} no_buffers={} paced={}{pacer}",
            per(d("lane_cpu_ms") / 1000.0, secs),
            per(
                (s1.proc_ms.saturating_sub(s0.proc_ms)) as f64 / 1000.0,
                secs
            ),
            per(out_pkts, full_reads),
            d("tun_empty_reads"),
            per(in_pkts, d("tun_write_calls")),
            d("udp_sent"),
            per(d("udp_sent"), d("udp_send_calls")),
            d("udp_received"),
            per(d("udp_received"), d("udp_recv_calls")),
            d("waits"),
            d("passes"),
            per(calls, moved),
            per(d("lane_cpu_ms") * 1000.0, moved),
            d("dropped_datagrams"),
            d("blocked_waits"),
            d("zero_waits"),
            d("idle_wakes"),
            d("no_buffers"),
            d("paced"),
        )
    }

    // ---- serve (b) --------------------------------------------------------------------------

    fn serve(a: &[String]) -> i32 {
        let bind = ip(&a[1]);
        let (ctl, sock, pid) = (a[2].clone(), a[3].clone(), a[4].clone());
        let deadline = Instant::now() + Duration::from_secs(a[5].parse().expect("a deadline"));
        let (lan, peer_lan) = (ip(&a[6]), ip(&a[7]));
        let stop = Arc::new(AtomicBool::new(false));
        let sink = TcpListener::bind((bind, SINK_PORT)).expect("the sink");
        let source = TcpListener::bind((bind, SOURCE_PORT)).expect("the source");
        // The bare LAN's baseline: the same sink and source on the LAN address, for the
        // driver's connections from the peer's LAN address only.
        for (port, send) in [(LAN_SINK_PORT, false), (LAN_SOURCE_PORT, true)] {
            let l = TcpListener::bind((lan, port)).expect("the LAN baseline");
            std::thread::spawn(move || {
                for s in l.incoming() {
                    let Ok(mut s) = s else { continue };
                    if s.peer_addr().ok().map(|a| a.ip()) != Some(IpAddr::V4(peer_lan)) {
                        continue;
                    }
                    std::thread::spawn(move || {
                        let mut buf = vec![0x5au8; 1 << 18];
                        if send {
                            while s.write_all(&buf).is_ok() {}
                        } else {
                            while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
                        }
                    });
                }
            });
        }
        // The bare LAN's echo: the same echo on the LAN address, for the peer's LAN
        // address only.
        let lan_echo = UdpSocket::bind((lan, LAN_ECHO_PORT)).expect("the LAN echo");
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut got = 0u64;
            while let Ok((n, from)) = lan_echo.recv_from(&mut buf) {
                if from.ip() != IpAddr::V4(peer_lan) {
                    continue;
                }
                got += 1;
                if n >= 32 {
                    buf[24..32].copy_from_slice(&got.to_be_bytes());
                }
                let _ = lan_echo.send_to(&buf[..n], from);
            }
        });
        let echo = UdpSocket::bind((bind, ECHO_PORT)).expect("the echo");
        let counter = UdpSocket::bind((bind, COUNT_PORT)).expect("the counter");
        let ctl_l = TcpListener::bind((bind, CTL_PORT)).expect("the control port");
        let counts: Arc<Mutex<std::collections::BTreeMap<u32, u64>>> = Arc::default();
        std::thread::spawn(move || {
            for s in sink.incoming() {
                let Ok(mut s) = s else { continue };
                std::thread::spawn(move || {
                    let mut buf = vec![0u8; 1 << 20];
                    while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
                });
            }
        });
        std::thread::spawn(move || {
            for s in source.incoming() {
                let Ok(mut s) = s else { continue };
                std::thread::spawn(move || {
                    let buf = vec![0x5au8; 1 << 18];
                    while s.write_all(&buf).is_ok() {}
                });
            }
        });
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut got = 0u64;
            while let Ok((n, from)) = echo.recv_from(&mut buf) {
                got += 1;
                if n >= 32 {
                    buf[24..32].copy_from_slice(&got.to_be_bytes());
                }
                let _ = echo.send_to(&buf[..n], from);
            }
        });
        {
            let counts = counts.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while let Ok(n) = counter.recv(&mut buf) {
                    if n >= 4 {
                        let run = u32::from_be_bytes(buf[..4].try_into().unwrap());
                        *counts.lock().unwrap().entry(run).or_default() += 1;
                    }
                }
            });
        }
        ctl_l.set_nonblocking(true).unwrap();
        let mut lines = Vec::new();
        let mut open: std::collections::BTreeMap<String, Snap> = Default::default();
        println!("serve: listening in the tunnel on {bind}");
        'outer: while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
            let s = match ctl_l.accept() {
                Ok((s, _)) => s,
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
            };
            s.set_nonblocking(false).unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(120)));
            let mut w = s.try_clone().unwrap();
            for l in BufReader::new(s).lines() {
                let Ok(l) = l else { break };
                let w2: Vec<&str> = l.split_whitespace().collect();
                let reply = match w2.as_slice() {
                    ["start", name] => {
                        open.insert(name.to_string(), snap(&ctl, &sock, &pid));
                        "ok".to_string()
                    }
                    ["end", name] => {
                        let s1 = snap(&ctl, &sock, &pid);
                        match open.remove(*name) {
                            Some(s0) => {
                                lines.push(cost("b", name, &s0, &s1));
                                lines.extend(pacer_lines("b", name, &s0, &s1));
                                "ok".to_string()
                            }
                            None => "no such phase".to_string(),
                        }
                    }
                    ["pacing", mode] => set_pacing(&ctl, &sock, mode),
                    ["count", run] => {
                        let r: u32 = run.parse().unwrap_or(0);
                        counts
                            .lock()
                            .unwrap()
                            .get(&r)
                            .copied()
                            .unwrap_or(0)
                            .to_string()
                    }
                    ["done"] => {
                        let _ = writeln!(w, "ok");
                        break 'outer;
                    }
                    _ => "unknown".to_string(),
                };
                if writeln!(w, "{reply}").is_err() {
                    break;
                }
            }
        }
        for l in &lines {
            println!("{l}");
        }
        let phases = lines.iter().filter(|l| l.starts_with("COST ")).count();
        println!("serve: {phases} phases measured on b");
        i32::from(phases == 0)
    }

    // ---- drive (a) --------------------------------------------------------------------------

    struct Ctl {
        w: TcpStream,
        r: BufReader<TcpStream>,
    }

    impl Ctl {
        fn ask(&mut self, l: &str) -> String {
            writeln!(self.w, "{l}").expect("the control port");
            let mut s = String::new();
            self.r.read_line(&mut s).expect("the control port");
            s.trim().to_string()
        }
    }

    fn bulk(to: SocketAddr, streams: usize, secs: u64, down: bool) -> f64 {
        let bytes = Arc::new(AtomicU64::new(0));
        let t0 = Instant::now();
        let ts: Vec<_> = (0..streams)
            .map(|_| {
                let bytes = bytes.clone();
                std::thread::spawn(move || {
                    let Ok(mut s) = TcpStream::connect_timeout(&to, Duration::from_secs(5)) else {
                        return;
                    };
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = vec![0x5au8; 1 << 18];
                    while t0.elapsed() < Duration::from_secs(secs) {
                        let n = if down {
                            match s.read(&mut buf) {
                                Ok(n) if n > 0 => n,
                                _ => break,
                            }
                        } else {
                            if s.write_all(&buf).is_err() {
                                break;
                            }
                            buf.len()
                        };
                        bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    let _ = s.shutdown(Shutdown::Both);
                })
            })
            .collect();
        for t in ts {
            let _ = t.join();
        }
        bytes.load(Ordering::Relaxed) as f64 * 8.0 / t0.elapsed().as_secs_f64() / 1e9
    }

    /// UDP at `mbit` for `secs`, run `run`: returns (sent, send errors).
    fn udp(to: SocketAddr, mbit: u64, secs: u64, run: u32) -> (u64, u64) {
        let s = UdpSocket::bind("0.0.0.0:0").unwrap();
        let mut buf = [0u8; UDP_LEN];
        buf[..4].copy_from_slice(&run.to_be_bytes());
        let gap_ns = (UDP_LEN as u64 * 8 * 1000) / mbit.max(1);
        let t0 = Instant::now();
        let (mut sent, mut errs) = (0u64, 0u64);
        while t0.elapsed() < Duration::from_secs(secs) {
            let due = Duration::from_nanos(sent.saturating_add(errs) * gap_ns);
            let now = t0.elapsed();
            if now < due {
                let left = due - now;
                if left > Duration::from_micros(200) {
                    std::thread::sleep(left - Duration::from_micros(100));
                }
                continue;
            }
            buf[4..12].copy_from_slice(&sent.to_be_bytes());
            match s.send_to(&buf, to) {
                Ok(_) => sent += 1,
                Err(_) => errs += 1,
            }
        }
        (sent, errs)
    }

    fn pct(v: &mut [u64], p: f64) -> f64 {
        if v.is_empty() {
            return f64::NAN;
        }
        v.sort_unstable();
        v[((v.len() as f64 * p) as usize).min(v.len() - 1)] as f64 / 1e6
    }

    /// The echo every 10 ms for `secs`: (sent, p50 ms, p99 ms, max ms, lost there, lost
    /// back).
    fn echo(to: SocketAddr, secs: u64) -> (u64, f64, f64, f64, u64, u64) {
        let s = UdpSocket::bind("0.0.0.0:0").unwrap();
        s.set_read_timeout(Some(Duration::from_millis(1))).unwrap();
        let total = secs * 100;
        let t0 = Instant::now();
        let mut count = vec![0u64; total as usize];
        let mut rtt = Vec::new();
        let mut buf = [0u8; 64];
        let mut next = 0u64;
        while t0.elapsed() < Duration::from_millis(secs * 1000 + 500) {
            if next < total && t0.elapsed() >= Duration::from_millis(next * 10) {
                let mut out = [0u8; 64];
                out[..8].copy_from_slice(&next.to_be_bytes());
                out[8..16].copy_from_slice(&(t0.elapsed().as_nanos() as u64).to_be_bytes());
                let _ = s.send_to(&out, to);
                next += 1;
            }
            if let Ok(n) = s.recv(&mut buf)
                && n >= 32
            {
                let seq = u64::from_be_bytes(buf[..8].try_into().unwrap()) as usize;
                let sent = u64::from_be_bytes(buf[8..16].try_into().unwrap());
                let got = u64::from_be_bytes(buf[24..32].try_into().unwrap());
                if let Some(c) = count.get_mut(seq)
                    && *c == 0
                {
                    *c = got;
                    rtt.push((t0.elapsed().as_nanos() as u64).saturating_sub(sent));
                }
            }
        }
        let (mut there, mut back) = (0u64, 0u64);
        let mut i = 0;
        while i < count.len() {
            if count[i] > 0 {
                i += 1;
                continue;
            }
            let j = (i..count.len())
                .find(|k| count[*k] > 0)
                .unwrap_or(count.len());
            let run = (j - i) as u64;
            if j < count.len() {
                let before = if i == 0 { 0 } else { count[i - 1] };
                let reached = (count[j].saturating_sub(before)).saturating_sub(1).min(run);
                back += reached;
                there += run - reached;
            } else {
                there += run;
            }
            i = j;
        }
        let max = rtt.iter().max().map_or(f64::NAN, |v| *v as f64 / 1e6);
        (
            total,
            pct(&mut rtt.clone(), 0.5),
            pct(&mut rtt, 0.99),
            max,
            there,
            back,
        )
    }

    /// This end's pacer setting (`k5net-ctl dev-pacing <mode>`): "ok", or what failed.
    fn set_pacing(ctl: &str, sock: &str, mode: &str) -> String {
        match Command::new(ctl)
            .args(["--socket", sock, "dev-pacing", mode])
            .output()
        {
            Ok(o) if o.status.success() => "ok".to_string(),
            Ok(o) => format!(
                "dev-pacing {mode} failed: {}",
                String::from_utf8_lossy(&o.stderr).trim().replace('\n', " ")
            ),
            Err(e) => format!("dev-pacing {mode}: {e}"),
        }
    }

    /// The control connection to b, through the tunnel (b's servers are up when it
    /// answers).
    fn connect_ctl(at: SocketAddr) -> Option<Ctl> {
        let t0 = Instant::now();
        let c = loop {
            match TcpStream::connect_timeout(&at, Duration::from_secs(2)) {
                Ok(s) => break s,
                Err(e) if t0.elapsed() > Duration::from_secs(60) => {
                    println!("FAIL: no control connection to b in 60 s: {e}");
                    return None;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(500)),
            }
        };
        c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        Some(Ctl {
            w: c.try_clone().unwrap(),
            r: BufReader::new(c),
        })
    }

    /// The pacing plan (a): for each round, for each pacer setting in `modes` (in order on
    /// odd rounds, reversed on even ones, so no setting always runs first), both ends'
    /// pacers set to it, then the bare LAN and the tunnel under the same load, back to
    /// back: bulk TCP a to b 1 stream, b to a 1 stream, a to b 4 streams, and the echo
    /// under 4 streams a to b; `secs` each. Each phase's numbers and cost on a, and each
    /// pacer report taken on the sending end.
    fn pacing(a: &[String]) -> i32 {
        let peer = ip(&a[1]);
        let (ctl, sock, pid) = (a[2].clone(), a[3].clone(), a[4].clone());
        let peer_lan = ip(&a[5]);
        let modes: Vec<String> = a[6].split(',').map(String::from).collect();
        let rounds: usize = a[7].parse().expect("rounds");
        let secs: u64 = a[8].parse().expect("seconds");
        let at = |p: u16| SocketAddr::new(IpAddr::V4(peer), p);
        let lan_at = |p: u16| SocketAddr::new(IpAddr::V4(peer_lan), p);
        let Some(mut ctlc) = connect_ctl(at(CTL_PORT)) else {
            println!("two-mac: FAILED");
            return 1;
        };
        let mut ok = true;
        let mut costs = Vec::new();
        let mut phase = |name: &str, f: &mut dyn FnMut() -> String, ctlc: &mut Ctl| -> String {
            let r = ctlc.ask(&format!("start {name}"));
            assert_eq!(r, "ok", "b's mark: {r}");
            let s0 = snap(&ctl, &sock, &pid);
            let res = f();
            let s1 = snap(&ctl, &sock, &pid);
            let r = ctlc.ask(&format!("end {name}"));
            assert_eq!(r, "ok", "b's mark: {r}");
            costs.push(cost("a", name, &s0, &s1));
            costs.extend(pacer_lines("a", name, &s0, &s1));
            println!("RESULT phase={name} {res}");
            res
        };
        for round in 1..=rounds {
            let order: Vec<&String> = if round % 2 == 1 {
                modes.iter().collect()
            } else {
                modes.iter().rev().collect()
            };
            for mode in order {
                let here = set_pacing(&ctl, &sock, mode);
                let there = ctlc.ask(&format!("pacing {mode}"));
                println!("== round {round}, pacing {mode}: a {here}, b {there}");
                if here != "ok" || there != "ok" {
                    ok = false;
                    continue;
                }
                // Both lanes take it within 100 ms.
                std::thread::sleep(Duration::from_millis(300));
                let tag = format!("r{round}-{}", mode.replace(':', ""));
                for (what, lan_port, port, streams, down) in [
                    ("tcp-a-to-b-1", LAN_SINK_PORT, SINK_PORT, 1, false),
                    ("tcp-b-to-a-1", LAN_SOURCE_PORT, SOURCE_PORT, 1, true),
                    ("tcp-a-to-b-4", LAN_SINK_PORT, SINK_PORT, 4, false),
                ] {
                    for (lan, to) in [(true, lan_at(lan_port)), (false, at(port))] {
                        let name = format!("{tag}-{}{what}", if lan { "lan-" } else { "" });
                        let res = phase(
                            &name,
                            &mut || {
                                let g = bulk(to, streams, secs, down);
                                format!("gbps={g:.3} streams={streams} pacing={mode}")
                            },
                            &mut ctlc,
                        );
                        ok &= !res.contains("gbps=0.000");
                    }
                }
                for (lan, sink, echo_to) in [
                    (true, lan_at(LAN_SINK_PORT), lan_at(LAN_ECHO_PORT)),
                    (false, at(SINK_PORT), at(ECHO_PORT)),
                ] {
                    let name = format!("{tag}-{}echo-under-bulk-4", if lan { "lan-" } else { "" });
                    let res = phase(
                        &name,
                        &mut || {
                            let bulk_t = std::thread::spawn(move || bulk(sink, 4, secs + 1, false));
                            std::thread::sleep(Duration::from_millis(500));
                            let (n, p50, p99, max, there, back) = echo(echo_to, secs - 1);
                            let g = bulk_t.join().unwrap_or(0.0);
                            format!(
                                "echoes={n} lost_there={there} lost_back={back} p50_ms={p50:.3} \
                                 p99_ms={p99:.3} max_ms={max:.3} bulk_gbps={g:.3} pacing={mode}"
                            )
                        },
                        &mut ctlc,
                    );
                    ok &= !res.contains("p50_ms=NaN");
                }
            }
        }
        // Back to the build's own setting.
        let _ = set_pacing(&ctl, &sock, "on");
        let _ = ctlc.ask("pacing on");
        let r = ctlc.ask("done");
        ok &= r == "ok";
        for l in &costs {
            println!("{l}");
        }
        ok &= costs
            .iter()
            .filter(|l| l.starts_with("COST ") && !l.contains("-lan-"))
            .all(|l| !l.contains("utun_out_pkts=0 utun_in_pkts=0"));
        println!("two-mac: {}", if ok { "PASSED" } else { "FAILED" });
        i32::from(!ok)
    }

    fn drive(a: &[String]) -> i32 {
        let peer = ip(&a[1]);
        let (ctl, sock, pid) = (a[2].clone(), a[3].clone(), a[4].clone());
        let peer_lan = ip(&a[5]);
        let at = |p: u16| SocketAddr::new(IpAddr::V4(peer), p);
        let lan_at = |p: u16| SocketAddr::new(IpAddr::V4(peer_lan), p);
        // The control port, through the tunnel: b's servers are up when it answers.
        let t0 = Instant::now();
        let c = loop {
            match TcpStream::connect_timeout(&at(CTL_PORT), Duration::from_secs(2)) {
                Ok(s) => break s,
                Err(e) if t0.elapsed() > Duration::from_secs(60) => {
                    println!("FAIL: no control connection to b in 60 s: {e}");
                    println!("two-mac: FAILED");
                    return 1;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(500)),
            }
        };
        c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let mut ctlc = Ctl {
            w: c.try_clone().unwrap(),
            r: BufReader::new(c),
        };
        let mut ok = true;
        let mut costs = Vec::new();
        let mut phase = |name: &str, f: &mut dyn FnMut() -> String, ctlc: &mut Ctl| -> String {
            let r = ctlc.ask(&format!("start {name}"));
            assert_eq!(r, "ok", "b's mark: {r}");
            let s0 = snap(&ctl, &sock, &pid);
            let res = f();
            let s1 = snap(&ctl, &sock, &pid);
            let r = ctlc.ask(&format!("end {name}"));
            assert_eq!(r, "ok", "b's mark: {r}");
            costs.push(cost("a", name, &s0, &s1));
            println!("RESULT phase={name} {res}");
            res
        };
        // Ping through the tunnel.
        let res = phase(
            "ping",
            &mut || {
                let out = Command::new("ping")
                    .args(["-c", "20", "-i", "0.2", "-t", "10", &peer.to_string()])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                    .unwrap_or_default();
                let loss = out
                    .lines()
                    .find(|l| l.contains("packet loss"))
                    .unwrap_or("no summary")
                    .trim()
                    .replace(' ', "_");
                let rtt = out
                    .lines()
                    .find(|l| l.contains("min/avg/max"))
                    .and_then(|l| l.split('=').nth(1))
                    .unwrap_or("none")
                    .trim()
                    .replace(' ', "");
                format!("summary={loss} min/avg/max/stddev_ms={rtt}")
            },
            &mut ctlc,
        );
        ok &= res.contains("0.0%_packet_loss");
        // The bare LAN under the same phases: the baseline the tunnel is judged against.
        phase(
            "lan-ping",
            &mut || {
                let out = Command::new("ping")
                    .args(["-c", "20", "-i", "0.2", "-t", "10", &peer_lan.to_string()])
                    .output()
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                    .unwrap_or_default();
                let rtt = out
                    .lines()
                    .find(|l| l.contains("min/avg/max"))
                    .and_then(|l| l.split('=').nth(1))
                    .unwrap_or("none")
                    .trim()
                    .replace(' ', "");
                format!("min/avg/max/stddev_ms={rtt}")
            },
            &mut ctlc,
        );
        for (name, port, streams, down) in [
            ("lan-tcp-a-to-b-1", LAN_SINK_PORT, 1, false),
            ("lan-tcp-a-to-b-4", LAN_SINK_PORT, 4, false),
            ("lan-tcp-b-to-a-4", LAN_SOURCE_PORT, 4, true),
        ] {
            phase(
                name,
                &mut || {
                    let g = bulk(lan_at(port), streams, BULK_SECS, down);
                    format!("gbps={g:.3} streams={streams}")
                },
                &mut ctlc,
            );
        }
        for (name, port, streams, down) in [
            ("tcp-a-to-b-1", SINK_PORT, 1, false),
            ("tcp-a-to-b-4", SINK_PORT, 4, false),
            ("tcp-b-to-a-1", SOURCE_PORT, 1, true),
            ("tcp-b-to-a-4", SOURCE_PORT, 4, true),
        ] {
            let res = phase(
                name,
                &mut || {
                    let g = bulk(at(port), streams, BULK_SECS, down);
                    format!("gbps={g:.3} streams={streams}")
                },
                &mut ctlc,
            );
            ok &= !res.contains("gbps=0.000");
        }
        for (run, mbit) in [(1u32, 200u64), (2, 800)] {
            let name = format!("udp-{mbit}m");
            let mut sent = (0, 0);
            phase(
                &name,
                &mut || {
                    sent = udp(at(COUNT_PORT), mbit, UDP_SECS, run);
                    // What is still in flight arrives in 0.5 s.
                    std::thread::sleep(Duration::from_millis(500));
                    format!("sent={} send_errors={}", sent.0, sent.1)
                },
                &mut ctlc,
            );
            let got: u64 = ctlc.ask(&format!("count {run}")).parse().unwrap_or(0);
            let lost = sent.0.saturating_sub(got);
            println!(
                "RESULT phase={name} rate_mbit={mbit} sent={} received={got} lost={lost} loss_pct={:.3} delivered_gbps={:.3}",
                sent.0,
                100.0 * lost as f64 / sent.0.max(1) as f64,
                got as f64 * UDP_LEN as f64 * 8.0 / UDP_SECS as f64 / 1e9
            );
            ok &= got > 0;
        }
        let res = phase(
            "echo-under-bulk-4",
            &mut || {
                let bulk_t = std::thread::spawn({
                    let to = at(SINK_PORT);
                    move || bulk(to, 4, BULK_SECS + 1, false)
                });
                std::thread::sleep(Duration::from_millis(500));
                let (n, p50, p99, max, there, back) = echo(at(ECHO_PORT), BULK_SECS - 1);
                let g = bulk_t.join().unwrap_or(0.0);
                format!(
                    "echoes={n} lost_there={there} lost_back={back} p50_ms={p50:.3} p99_ms={p99:.3} max_ms={max:.3} bulk_gbps={g:.3}"
                )
            },
            &mut ctlc,
        );
        ok &= !res.contains("p50_ms=NaN");
        let res = phase(
            "echo-idle",
            &mut || {
                let (n, p50, p99, max, there, back) = echo(at(ECHO_PORT), 3);
                format!(
                    "echoes={n} lost_there={there} lost_back={back} p50_ms={p50:.3} p99_ms={p99:.3} max_ms={max:.3}"
                )
            },
            &mut ctlc,
        );
        ok &= !res.contains("p50_ms=NaN");
        let r = ctlc.ask("done");
        ok &= r == "ok";
        for l in &costs {
            println!("{l}");
        }
        // Every phase in the tunnel moved packets through a's lane (the bare LAN's moved
        // none, as they should).
        ok &= costs
            .iter()
            .filter(|l| !l.contains("phase=lan-"))
            .all(|l| !l.contains("utun_out_pkts=0 utun_in_pkts=0"));
        println!("two-mac: {}", if ok { "PASSED" } else { "FAILED" });
        i32::from(!ok)
    }
}
