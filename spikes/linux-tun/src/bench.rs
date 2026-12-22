//! An indicative TUN -> UDP forwarding loop, all inside the namespace:
//!
//!   generator (UDP socket) -> kernel routes 198.18.x.2 -> TUN
//!   forwarder: read the TUN, wrap each inner packet as k5net would (16-byte
//!              header + packet + 16-byte tag stand-in; no crypto), send it
//!              on an "underlay" UDP socket to 127.0.0.1
//!   sink:      receive on loopback, check every segment, count
//!
//! Mode A: one packet per syscall everywhere (no vnet header, no GSO).
//! Mode B: USO on the TUN (one read = up to 32 inner packets), one UDP_SEGMENT
//!         send per read, UDP_GRO + recvmmsg at the sink.
//! Mode C: as B, but the forwarder sends with sendmmsg (one message per
//!         packet, no GSO) and the sink uses recvmmsg without GRO.
//!
//! Loopback numbers: no NIC, no wire, no interrupts, no crypto. They show the
//! syscall and per-packet kernel cost of each shape, not real throughput.

use crate::Report;
use crate::pkt::*;
use crate::probes::*;
use crate::sys::*;
use std::os::raw::{c_int, c_void};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

const PAY: usize = 1372; // inner UDP payload: inner IPv4 packet = 1400 B
const BATCH: usize = 32; // inner packets per generator send in modes B/C
const HDR: usize = 16;
const TAG: usize = 16;
const OUTER: usize = HDR + 28 + PAY + TAG; // 1432 B on the underlay

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    A,
    B,
    C,
}

#[derive(Default)]
struct Counters {
    gen_pkts: AtomicU64,
    fwd_reads: AtomicU64,
    fwd_pkts: AtomicU64,
    fwd_sends: AtomicU64,
    fwd_drops: AtomicU64,
    sink_pkts: AtomicU64,
    sink_calls: AtomicU64,
    bad: AtomicU64,
}

#[derive(Clone, Copy, Default)]
struct Snap {
    gen_pkts: u64,
    fwd_reads: u64,
    fwd_pkts: u64,
    fwd_sends: u64,
    fwd_drops: u64,
    sink_pkts: u64,
    sink_calls: u64,
}

impl Counters {
    fn snap(&self) -> Snap {
        Snap {
            gen_pkts: self.gen_pkts.load(Relaxed),
            fwd_reads: self.fwd_reads.load(Relaxed),
            fwd_pkts: self.fwd_pkts.load(Relaxed),
            fwd_sends: self.fwd_sends.load(Relaxed),
            fwd_drops: self.fwd_drops.load(Relaxed),
            sink_pkts: self.sink_pkts.load(Relaxed),
            sink_calls: self.sink_calls.load(Relaxed),
        }
    }
}

fn e2s(what: &str) -> impl Fn(Errno) -> String + '_ {
    move |e| format!("{what}: {e}")
}

fn generator(fd: c_int, mode: Mode, stop: &AtomicBool, c: &Counters) -> Result<(), String> {
    let n = if mode == Mode::A { 1 } else { BATCH };
    let buf = vec![0x42u8; n * PAY];
    while !stop.load(Relaxed) {
        match send(fd, &buf, 0) {
            Ok(_) => {
                c.gen_pkts.fetch_add(n as u64, Relaxed);
            }
            Err(e) if e.0 == libc::EAGAIN || e.0 == libc::ENOBUFS || e.0 == libc::EINTR => {}
            Err(e) => return Err(format!("generator send: {e}")),
        }
    }
    Ok(())
}

fn forwarder(
    tun: &Tun,
    u: c_int,
    mode: Mode,
    stop: &AtomicBool,
    c: &Counters,
) -> Result<(), String> {
    let mut buf = vec![0u8; 65536 + VNET_LEN + 64];
    let mut out: Vec<u8> = Vec::with_capacity(256 * 1024);
    let mut seq: u64 = 0;
    let mut iov: Vec<libc::iovec> = Vec::with_capacity(64);
    let mut msgs: Vec<libc::mmsghdr> = Vec::with_capacity(64);
    while !stop.load(Relaxed) {
        if !poll_in(tun.fd.0, 50).map_err(e2s("poll TUN"))? {
            continue;
        }
        let n = match read(tun.fd.0, &mut buf) {
            Ok(n) => n,
            Err(e) if e.0 == libc::EAGAIN || e.0 == libc::EINTR => continue,
            Err(e) => return Err(format!("read TUN: {e}")),
        };
        c.fwd_reads.fetch_add(1, Relaxed);
        let (vh, inner) = tun.split(&buf[..n]);
        let Some(ip) = parse_ip(inner) else { continue };
        if ip.proto != 17 {
            continue; // IPv6 router solicitations, MLD: not ours
        }
        let hl = ip.l4 + 8;
        let payload = &inner[hl..];
        let seg = if vh.gso_type == GSO_UDP_L4 {
            vh.gso_size as usize
        } else {
            payload.len()
        };
        if seg == 0 {
            c.bad.fetch_add(1, Relaxed);
            continue;
        }
        out.clear();
        let mut segs = 0usize;
        for chunk in payload.chunks(seg) {
            out.extend_from_slice(b"K5\0\0\0\0\0\0");
            out.extend_from_slice(&seq.to_be_bytes());
            seq += 1;
            out.extend_from_slice(&inner[..hl]);
            out.extend_from_slice(chunk);
            out.extend_from_slice(&[0u8; TAG]);
            segs += 1;
        }
        let oseg = HDR + hl + seg + TAG;
        match mode {
            Mode::A => {
                for one in out.chunks(oseg) {
                    match send(u, one, 0) {
                        Ok(_) => {}
                        Err(e) if e.0 == libc::ENOBUFS || e.0 == libc::EAGAIN => {
                            c.fwd_drops.fetch_add(1, Relaxed);
                        }
                        Err(e) => return Err(format!("underlay send: {e}")),
                    }
                    c.fwd_sends.fetch_add(1, Relaxed);
                }
            }
            Mode::B => {
                let per = (65000 / oseg).min(64);
                for group in out.chunks(per * oseg) {
                    match send_gso(u, group, oseg as u16, None) {
                        Ok(_) => {}
                        Err(e) if e.0 == libc::ENOBUFS || e.0 == libc::EAGAIN => {
                            c.fwd_drops
                                .fetch_add(group.len().div_ceil(oseg) as u64, Relaxed);
                        }
                        Err(e) => {
                            return Err(format!(
                                "underlay GSO send ({} B, gso {oseg}): {e}",
                                group.len()
                            ));
                        }
                    }
                    c.fwd_sends.fetch_add(1, Relaxed);
                }
            }
            Mode::C => {
                iov.clear();
                msgs.clear();
                for one in out.chunks(oseg) {
                    iov.push(libc::iovec {
                        iov_base: one.as_ptr() as *mut c_void,
                        iov_len: one.len(),
                    });
                }
                for i in 0..iov.len() {
                    let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
                    m.msg_hdr.msg_iov = unsafe { iov.as_mut_ptr().add(i) };
                    m.msg_hdr.msg_iovlen = 1;
                    msgs.push(m);
                }
                let mut done = 0;
                while done < msgs.len() {
                    let r = unsafe {
                        libc::sendmmsg(u, msgs.as_mut_ptr().add(done), (msgs.len() - done) as _, 0)
                    };
                    c.fwd_sends.fetch_add(1, Relaxed);
                    if r < 0 {
                        let e = Errno::last();
                        if e.0 == libc::ENOBUFS || e.0 == libc::EAGAIN {
                            c.fwd_drops.fetch_add((msgs.len() - done) as u64, Relaxed);
                            break;
                        }
                        return Err(format!("underlay sendmmsg: {e}"));
                    }
                    done += r as usize;
                }
            }
        }
        c.fwd_pkts.fetch_add(segs as u64, Relaxed);
    }
    Ok(())
}

fn check_segment(s: &[u8], c: &Counters) {
    if s.len() != OUTER || &s[..2] != b"K5" {
        c.bad.fetch_add(1, Relaxed);
    }
}

fn sink(fd: c_int, mode: Mode, stop: &AtomicBool, c: &Counters) -> Result<(), String> {
    if mode == Mode::A {
        let mut b = vec![0u8; 4096];
        while !stop.load(Relaxed) {
            match recv(fd, &mut b, 0) {
                Ok(n) => {
                    check_segment(&b[..n], c);
                    c.sink_pkts.fetch_add(1, Relaxed);
                    c.sink_calls.fetch_add(1, Relaxed);
                }
                Err(e) if e.0 == libc::EAGAIN || e.0 == libc::EINTR => {}
                Err(e) => return Err(format!("sink recv: {e}")),
            }
        }
        return Ok(());
    }
    let gro = mode == Mode::B;
    let (slots, bsz) = if gro {
        (16usize, 65536usize)
    } else {
        (64, 2048)
    };
    let mut bufs = vec![0u8; slots * bsz];
    let mut ctl = vec![0u64; slots * 8];
    let base = bufs.as_mut_ptr();
    let mut iov: Vec<libc::iovec> = (0..slots)
        .map(|i| libc::iovec {
            iov_base: unsafe { base.add(i * bsz) } as *mut c_void,
            iov_len: bsz,
        })
        .collect();
    let mut msgs: Vec<libc::mmsghdr> = (0..slots)
        .map(|i| {
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            m.msg_hdr.msg_iov = unsafe { iov.as_mut_ptr().add(i) };
            m.msg_hdr.msg_iovlen = 1;
            m
        })
        .collect();
    while !stop.load(Relaxed) {
        for (i, m) in msgs.iter_mut().enumerate() {
            m.msg_len = 0;
            if gro {
                m.msg_hdr.msg_control = unsafe { ctl.as_mut_ptr().add(i * 8) } as *mut c_void;
                m.msg_hdr.msg_controllen = 64;
            }
        }
        let r = unsafe {
            libc::recvmmsg(
                fd,
                msgs.as_mut_ptr(),
                slots as _,
                libc::MSG_WAITFORONE as _,
                std::ptr::null_mut(),
            )
        };
        if r < 0 {
            let e = Errno::last();
            if e.0 == libc::EAGAIN || e.0 == libc::EINTR {
                continue;
            }
            return Err(format!("sink recvmmsg: {e}"));
        }
        c.sink_calls.fetch_add(1, Relaxed);
        for (i, m) in msgs.iter().take(r as usize).enumerate() {
            let len = m.msg_len as usize;
            let data = unsafe { std::slice::from_raw_parts(base.add(i * bsz), len) };
            let seg = if gro {
                gro_size(&m.msg_hdr).map(|g| g as usize).unwrap_or(len)
            } else {
                len
            };
            if seg == 0 {
                c.bad.fetch_add(1, Relaxed);
                continue;
            }
            for s in data.chunks(seg) {
                check_segment(s, c);
            }
            c.sink_pkts.fetch_add(len.div_ceil(seg) as u64, Relaxed);
        }
    }
    Ok(())
}

fn join(h: std::thread::ScopedJoinHandle<'_, Result<(), String>>, who: &str) -> Result<(), String> {
    h.join().map_err(|_| format!("{who} thread panicked"))?
}

pub struct Result1 {
    pub mode: Mode,
    pub gen_pps: f64,
    pub fwd_pps: f64,
    pub sink_pps: f64,
    pub fwd_reads_per_pkt: f64,
    pub fwd_sends_per_pkt: f64,
    pub sink_calls_per_pkt: f64,
    pub fwd_drops: u64,
    pub secs: f64,
}

fn run_one(mode: Mode, idx: u8) -> Result<Result1, String> {
    let (flags, off) = match mode {
        Mode::A => (IFF_TUN | IFF_NO_PI, None),
        _ => (
            IFF_TUN | IFF_NO_PI | IFF_VNET_HDR,
            Some(TUN_F_CSUM | TUN_F_USO4 | TUN_F_USO6),
        ),
    };
    let tun = Tun::new(idx, flags)?;
    if let Some(f) = off {
        set_offload(tun.fd.0, f).map_err(e2s("TUNSETOFFLOAD"))?;
    }
    tun.configure4()?;

    let lo = [127u8, 0, 0, 1];
    let k = socket(libc::AF_INET, libc::SOCK_DGRAM).map_err(e2s("sink socket"))?;
    bind(k.0, Addr::of(&lo, 0)).map_err(e2s("sink bind"))?;
    let kport = local_port(k.0).map_err(e2s("getsockname"))?;
    setsockopt_int(k.0, libc::SOL_SOCKET, libc::SO_RCVBUF, 8 << 20).map_err(e2s("SO_RCVBUF"))?;
    set_timeouts(k.0, 100).map_err(e2s("sink timeouts"))?;
    if mode == Mode::B {
        setsockopt_int(k.0, SOL_UDP, UDP_GRO, 1).map_err(e2s("UDP_GRO"))?;
    }
    let u = socket(libc::AF_INET, libc::SOCK_DGRAM).map_err(e2s("underlay socket"))?;
    connect(u.0, Addr::of(&lo, kport)).map_err(e2s("underlay connect"))?;
    setsockopt_int(u.0, libc::SOL_SOCKET, libc::SO_SNDBUF, 8 << 20).map_err(e2s("SO_SNDBUF"))?;
    let g = socket(libc::AF_INET, libc::SOCK_DGRAM).map_err(e2s("generator socket"))?;
    connect(g.0, Addr::of(&tun.peer4(), 9000)).map_err(e2s("generator connect"))?;
    set_timeouts(g.0, 100).map_err(e2s("generator timeouts"))?;
    if mode != Mode::A {
        setsockopt_int(g.0, SOL_UDP, UDP_SEGMENT, PAY as c_int)
            .map_err(e2s("generator UDP_SEGMENT"))?;
    }
    let rcvbuf = getsockopt_int(k.0, libc::SOL_SOCKET, libc::SO_RCVBUF).unwrap_or(-1);
    println!("BENCH {mode:?}: sink SO_RCVBUF effective {rcvbuf} B");

    let stop = AtomicBool::new(false);
    let c = Counters::default();
    let (s0, s1, dt, results) = std::thread::scope(|sc| {
        let hs = sc.spawn(|| sink(k.0, mode, &stop, &c));
        let hf = sc.spawn(|| forwarder(&tun, u.0, mode, &stop, &c));
        let hg = sc.spawn(|| generator(g.0, mode, &stop, &c));
        std::thread::sleep(Duration::from_millis(500));
        let s0 = c.snap();
        let t0 = Instant::now();
        std::thread::sleep(Duration::from_millis(2000));
        let s1 = c.snap();
        let dt = t0.elapsed().as_secs_f64();
        stop.store(true, Relaxed);
        let results = [
            join(hg, "generator"),
            join(hf, "forwarder"),
            join(hs, "sink"),
        ];
        (s0, s1, dt, results)
    });
    for r in results {
        r?;
    }
    let bad = c.bad.load(Relaxed);
    if bad != 0 {
        return Err(format!("{bad} malformed segments at the sink or forwarder"));
    }
    let d = |a: u64, b: u64| (b - a) as f64;
    let fwd = d(s0.fwd_pkts, s1.fwd_pkts);
    let sinkp = d(s0.sink_pkts, s1.sink_pkts);
    if fwd == 0.0 || sinkp == 0.0 {
        return Err(format!("nothing moved: forwarded {fwd}, sink {sinkp}"));
    }
    Ok(Result1 {
        mode,
        gen_pps: d(s0.gen_pkts, s1.gen_pkts) / dt,
        fwd_pps: fwd / dt,
        sink_pps: sinkp / dt,
        fwd_reads_per_pkt: d(s0.fwd_reads, s1.fwd_reads) / fwd,
        fwd_sends_per_pkt: d(s0.fwd_sends, s1.fwd_sends) / fwd,
        sink_calls_per_pkt: d(s0.sink_calls, s1.sink_calls) / sinkp,
        fwd_drops: s1.fwd_drops - s0.fwd_drops,
        secs: dt,
    })
}

pub fn run_all(rep: &mut Report, uso: bool) {
    let modes: &[(Mode, &str)] = &[
        (Mode::A, "A: 1 pkt per syscall (read TUN, send, recv)"),
        (
            Mode::B,
            "B: USO TUN read + UDP_SEGMENT send + UDP_GRO/recvmmsg",
        ),
        (
            Mode::C,
            "C: USO TUN read + sendmmsg + recvmmsg (no GSO/GRO)",
        ),
    ];
    for (i, (mode, label)) in modes.iter().enumerate() {
        if *mode != Mode::A && !uso {
            rep.row(
                "Bench",
                label,
                "skipped",
                "TUN USO not accepted on this kernel",
            );
            continue;
        }
        match run_one(*mode, 200 + i as u8) {
            Ok(r) => {
                let d = format!(
                    "sink {:.0} pkt/s ({:.2} Gbit/s of 1400 B inner pkts); forwarder {:.0} pkt/s, {:.3} TUN reads + {:.3} sends per pkt; sink {:.3} calls per pkt; generator {:.0} pkt/s; forwarder drops {}; {:.2} s window",
                    r.sink_pps,
                    r.sink_pps * 1400.0 * 8.0 / 1e9,
                    r.fwd_pps,
                    r.fwd_reads_per_pkt,
                    r.fwd_sends_per_pkt,
                    r.sink_calls_per_pkt,
                    r.gen_pps,
                    r.fwd_drops,
                    r.secs
                );
                println!("BENCH {:?}: {d}", r.mode);
                rep.row("Bench", label, "ran", &d);
            }
            Err(e) => {
                rep.row("Bench", label, "error", &e);
                rep.unexpected(format!("bench {label}: {e}"));
            }
        }
    }
}
