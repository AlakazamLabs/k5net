//! Target 24: `k5-net-traffic`'s classifier, queues and pacer under arbitrary sequences
//! of packets, trains, commits, reports and times; and its ECN functions on arbitrary
//! bytes. Plain code, so the target runs on every platform.
//!
//! The input is a list of operations, each an opcode byte and three argument bytes:
//! - `0` enqueue: flow (template and port), length, TOS, time step;
//! - `1` a train of up to `max` and a commit of some of it;
//! - `2` a path report: the share of what was sent that arrived, the delivery rate, the
//!   round-trip time;
//! - `3` take the dropped handles back; `4` the path is relayed or not, or changed;
//! - `5` a long step of time.
//!
//! Besides the driver's oracles (no panic, no slow input, an allocation bound for the
//! set-up):
//! - **nothing is allocated after set-up**, whatever the operations;
//! - **no flow is ever reordered**: each committed handle's sequence number is above the
//!   last committed one of its flow;
//! - **the queues stay within their bounds**, and every handle given is accounted for
//!   (queued, dropped, refused or sent), never twice;
//! - **nothing is held for time alone**: with the pacer off, a train shorter than its
//!   limit takes every queued packet, and says no wake time;
//! - decapsulation follows RFC 6040's table and leaves an IPv4 header's checksum valid.

use k5net_traffic::ecn::{self, Decap, Ecn, EcnCounts};
use k5net_traffic::{Class, Config, FlowConfig, Interval, PacerConfig, Pick, Traffic, train_limit};

use crate::Target;
use crate::alloc;
use crate::mutate::Shape;
use crate::reach::{Reached, hit};

const MS: u64 = 1_000_000;
/// Handle slots: more than the module can hold (queued and dropped) at once.
const SLOTS: usize = 1024;
const NONE: u16 = u16::MAX;

/// Writes the packet of flow `flow` (template `flow % 8`, port `flow`), `len` bytes
/// (clamped to the template's least), with `tos`, into `buf`; returns its length.
fn packet(buf: &mut [u8; 1500], flow: u8, len: usize, tos: u8) -> usize {
    buf.fill(0);
    let port = u16::from(flow);
    match flow % 8 {
        // IPv4 UDP, TCP, ICMP, and a fragment.
        t @ (0..=2 | 7) => {
            let len = len.clamp(28, 1500);
            buf[0] = 0x45;
            buf[1] = tos;
            buf[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            buf[8] = 64;
            buf[9] = [17, 6, 1, 0, 0, 0, 0, 17][usize::from(t)];
            if t == 7 {
                buf[6] = 0x20;
            }
            buf[12..16].copy_from_slice(&[198, 18, 0, 1]);
            buf[16..20].copy_from_slice(&[198, 18, 1, flow]);
            buf[20..22].copy_from_slice(&port.to_be_bytes());
            buf[22..24].copy_from_slice(&53u16.to_be_bytes());
            len
        }
        // IPv6 UDP, and UDP behind a hop-by-hop header.
        t @ (3 | 4) => {
            let len = len.clamp(56, 1500);
            buf[0] = 0x60 | (tos >> 4);
            buf[1] = tos << 4;
            buf[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
            buf[6] = if t == 3 { 17 } else { 0 };
            buf[7] = 64;
            buf[8..10].copy_from_slice(&[0x20, 0x01]);
            buf[10..12].copy_from_slice(&[0x00, 0x02]);
            buf[39] = flow;
            let at = if t == 3 {
                40
            } else {
                buf[40] = 17;
                48
            };
            buf[at..at + 2].copy_from_slice(&port.to_be_bytes());
            buf[at + 2..at + 4].copy_from_slice(&443u16.to_be_bytes());
            len
        }
        // Not IP: every such packet is one flow, whatever its "port".
        5 => {
            let len = len.clamp(1, 1500);
            buf[..len].fill(0x5a);
            len
        }
        // IPv4 with options, TCP.
        _ => {
            let len = len.clamp(44, 1500);
            buf[0] = 0x46;
            buf[1] = tos;
            buf[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            buf[9] = 6;
            buf[12..16].copy_from_slice(&[198, 18, 0, 2]);
            buf[16..20].copy_from_slice(&[198, 18, 2, flow]);
            buf[24..26].copy_from_slice(&port.to_be_bytes());
            buf[26..28].copy_from_slice(&80u16.to_be_bytes());
            len
        }
    }
}

/// The flow a template's packets are in, for the reordering oracle: the non-IP template
/// is one flow whatever the port byte.
fn oracle_flow(flow: u8) -> usize {
    if flow % 8 == 5 { 5 } else { usize::from(flow) }
}

struct World {
    t: Traffic,
    /// Per handle slot: its flow (for the oracle) and sequence number, or `NONE`.
    flow_of: [u16; SLOTS],
    seq_of: [u64; SLOTS],
    free: [u16; SLOTS],
    nfree: usize,
    next_seq: [u64; 256],
    last_sent: [Option<u64>; 256],
    live: usize,
    sent: u64,
    rx: u64,
    now: u64,
    relayed: bool,
}

impl World {
    fn take_dropped(&mut self) {
        while let Some(h) = self.t.pop_dropped() {
            hit(Reached::TrafficDropped);
            self.release(h);
        }
    }

    fn release(&mut self, h: u32) {
        let h = h as usize;
        assert!(
            h < SLOTS && self.flow_of[h] != NONE,
            "a handle given back twice or never given"
        );
        self.flow_of[h] = NONE;
        self.free[self.nfree] = h as u16;
        self.nfree += 1;
        self.live -= 1;
    }

    fn check_bounds(&self) {
        let cfg = self.t.config();
        let (lat, bulk) = self.t.queued();
        assert!(
            lat <= cfg.latency_cap && bulk <= cfg.bulk_cap,
            "a queue past its bound"
        );
        assert!(self.t.dropped_waiting() <= cfg.latency_cap + cfg.bulk_cap);
        assert_eq!(
            lat + bulk + self.t.dropped_waiting(),
            self.live,
            "a handle lost or made up"
        );
    }
}

fn traffic(data: &[u8]) {
    ecn_part(data);
    let cfg = Config {
        flows: FlowConfig {
            entries: 16,
            ..FlowConfig::default()
        },
        latency_cap: 16,
        bulk_cap: 32,
        // Pacing on the evidence, so the target reaches what it holds back (the default
        // only logs).
        pacer: PacerConfig::ON,
        ..Config::default()
    };
    let mut w = World {
        t: Traffic::new(cfg, [0x24; 16]),
        flow_of: [NONE; SLOTS],
        seq_of: [0; SLOTS],
        free: [0; SLOTS],
        nfree: SLOTS,
        next_seq: [0; 256],
        last_sent: [None; 256],
        live: 0,
        sent: 0,
        rx: 0,
        now: 0,
        relayed: false,
    };
    for (k, f) in w.free.iter_mut().enumerate() {
        *f = (SLOTS - 1 - k) as u16;
    }
    let mut buf = [0u8; 1500];
    let mut picks = [Pick::EMPTY; 72];
    let set_up = alloc::taken();
    for &[code, a, b, c] in data.as_chunks::<4>().0 {
        match code % 6 {
            0 => {
                w.now += u64::from(c) * u64::from(c) * 10_000;
                let len = packet(&mut buf, a, usize::from(b) * 6, c.rotate_left(3));
                if w.nfree == 0 {
                    continue;
                }
                w.nfree -= 1;
                let h = w.free[w.nfree];
                let of = oracle_flow(a);
                match w.t.enqueue(w.now, &buf[..len], u32::from(h)) {
                    Ok(_) => {
                        w.flow_of[usize::from(h)] = of as u16;
                        w.seq_of[usize::from(h)] = w.next_seq[of];
                        w.next_seq[of] += 1;
                        w.live += 1;
                    }
                    Err(_) => {
                        // Refused: the handle stays ours.
                        w.nfree += 1;
                    }
                }
            }
            1 => {
                let max = usize::from(a % 72);
                let tr = w.t.train(w.now, max, &mut picks);
                let limit = train_limit(w.relayed, max).min(picks.len());
                assert!(tr.picks <= limit);
                let all = b & 1 == 0;
                let k = if all {
                    tr.picks
                } else {
                    usize::from(c) % (tr.picks + 1)
                };
                for p in &picks[..k] {
                    let h = p.handle as usize;
                    assert_ne!(w.flow_of[h], NONE, "a handle picked that isn't queued");
                    let f = usize::from(w.flow_of[h]);
                    let seq = w.seq_of[h];
                    if let Some(last) = w.last_sent[f] {
                        assert!(seq > last, "flow {f} reordered: {seq} after {last}");
                    }
                    w.last_sent[f] = Some(seq);
                    if p.class == Class::Latency {
                        hit(Reached::TrafficLatency);
                    }
                }
                w.t.commit(w.now, k);
                for p in &picks[..k] {
                    w.release(p.handle);
                }
                w.sent += k as u64;
                if !w.t.pacer().is_on() && tr.picks < limit {
                    assert_eq!(tr.wake, None, "a wake time with the pacer off");
                    if all {
                        assert_eq!(w.t.queued(), (0, 0), "held for time alone");
                    }
                }
                if tr.wake.is_some() {
                    hit(Reached::TrafficPaced);
                }
            }
            2 => {
                // A lane record's interval: `a` / 255 of what was sent since the last one
                // delivered (and `c` > 200: more delivered than sent, which the pacer
                // takes as no loss).
                let since = w.sent.saturating_sub(w.rx);
                w.rx = w.sent;
                let delivered = if c > 200 {
                    since + u64::from(c)
                } else {
                    since * u64::from(a) / 255
                };
                w.t.on_rate(w.now, u32::from(b) * 10_000);
                w.t.on_interval(
                    w.now,
                    Interval {
                        sent: since,
                        delivered,
                    },
                );
                if w.t.pacer().is_on() {
                    hit(Reached::TrafficPaced);
                }
            }
            3 => w.take_dropped(),
            4 => {
                w.relayed = a & 1 == 1;
                if a & 2 == 2 {
                    w.t.path_changed(w.relayed);
                } else {
                    w.t.set_relayed(w.relayed);
                }
            }
            _ => w.now += u64::from(a) * 10 * MS,
        }
        w.check_bounds();
    }
    w.take_dropped();
    w.check_bounds();
    if w.t.flow_stats().evicted > 0 {
        hit(Reached::TrafficEvicted);
    }
    assert!(w.t.flow_stats().probes <= w.t.flow_stats().packets * 8);
    assert_eq!(alloc::taken(), set_up, "allocated after set-up");
}

/// The ECN functions on the input as a packet: decapsulation under every outer field.
fn ecn_part(data: &[u8]) {
    let mut p = [0u8; 64];
    let n = data.len().min(64);
    p[..n].copy_from_slice(&data[..n]);
    let mut counts = EcnCounts::default();
    let _ = ecn::outer_tos(&p[..n]);
    let Some(inner) = ecn::ip_ecn(&p[..n]) else {
        for o in 0..4 {
            assert_eq!(
                ecn::decapsulate(o, &mut p[..n], &mut counts),
                Decap::Forward
            );
        }
        assert_eq!(counts.not_ip, 4);
        return;
    };
    for o in Ecn::ALL {
        let mut q = p;
        let d = ecn::decapsulate(o.bits(), &mut q[..n], &mut counts);
        match ecn::decap_ecn(inner, o) {
            None => assert_eq!((d, q), (Decap::Drop, p)),
            Some(e) => {
                assert_eq!(d, Decap::Forward);
                assert_eq!(ecn::ip_ecn(&q[..n]), Some(e));
                if e != inner {
                    hit(Reached::TrafficEcnChanged);
                }
                // An IPv4 header whose checksum was valid stays valid.
                if q[0] >> 4 == 4 {
                    let ihl = usize::from(q[0] & 15) * 4;
                    if sum(&p[..ihl]) == 0xffff {
                        assert_eq!(sum(&q[..ihl]), 0xffff, "the checksum broke");
                    }
                }
            }
        }
    }
}

/// The one's-complement sum of `b`, folded.
fn sum(b: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for c in b.chunks(2) {
        s += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

fn op(code: u8, a: u8, b: u8, c: u8) -> [u8; 4] {
    [code, a, b, c]
}

/// An IPv4 header with a valid checksum and ECT(0), as the first op's bytes are read by
/// the ECN part: a seed that starts with it reaches the checksum fix.
fn ecn_head() -> Vec<u8> {
    let mut h = vec![0x45, 0xb8 | 2, 0, 20, 0, 0, 0x40, 0, 64, 17, 0, 0];
    h.extend_from_slice(&[198, 18, 0, 1, 198, 18, 0, 2]);
    let c = !sum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h
}

fn seeds() -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    // Latency and bulk flows, trains of every size: latency picks, no reordering.
    let mut s = Vec::new();
    for k in 0..40u8 {
        s.extend_from_slice(&op(0, k % 4, if k % 2 == 0 { 15 } else { 230 }, 3));
        if k % 5 == 4 {
            s.extend_from_slice(&op(1, 64, 0, 0));
        }
    }
    all.push(s);
    // Loss reported for over a second: the pacer turns on and holds bulk back. Each
    // report's interval has 210 packets sent: an interval counts toward pacing only with
    // at least 200 (`pacer::MIN_EVIDENCE`).
    let mut s = Vec::new();
    for _ in 0..4 {
        for _ in 0..7 {
            for _ in 0..30 {
                s.extend_from_slice(&op(0, 1, 230, 1));
            }
            s.extend_from_slice(&op(1, 70, 0, 0));
            s.extend_from_slice(&op(3, 0, 0, 0));
        }
        s.extend_from_slice(&op(5, 50, 0, 0));
        s.extend_from_slice(&op(2, 200, 50, 10));
    }
    for _ in 0..40 {
        s.extend_from_slice(&op(0, 1, 230, 0));
    }
    s.extend_from_slice(&op(1, 70, 0, 0));
    all.push(s);
    // Overflow and stale bulk: many packets, a long wait, trains cut short.
    let mut s = Vec::new();
    for _ in 0..60 {
        s.extend_from_slice(&op(0, 2, 200, 0));
    }
    s.extend_from_slice(&op(5, 10, 0, 0));
    s.extend_from_slice(&op(1, 10, 1, 3));
    s.extend_from_slice(&op(3, 0, 0, 0));
    all.push(s);
    // Many flows into a small table: evictions; relayed trains; a path change.
    let mut s = Vec::new();
    s.extend_from_slice(&op(4, 1, 0, 0));
    for k in 0..=255u8 {
        s.extend_from_slice(&op(0, k, 20, 1));
        if k % 16 == 15 {
            s.extend_from_slice(&op(1, 64, 0, 0));
        }
    }
    s.extend_from_slice(&op(4, 2, 0, 0));
    all.push(s);
    // The ECN part: a valid IPv4 header first.
    let mut s = ecn_head();
    s.extend_from_slice(&op(0, 3, 10, 0));
    s.extend_from_slice(&op(1, 8, 0, 0));
    all.push(s);
    all
}

/// Target 24.
pub fn targets() -> Vec<Target> {
    vec![Target {
        name: "traffic",
        what: "k5-net-traffic: classifier, queues and pacer under arbitrary packets and times; no reordering, bounded queues, no allocation after set-up, nothing held unpaced; RFC 6040",
        run: traffic,
        seeds,
        shape: Shape {
            fields: &[(0, 1), (1, 1), (2, 1), (3, 1), (4, 4), (8, 4)],
            lengths: &[4, 8, 20, 64, 400, 1200],
            max_len: 4096,
        },
        max_alloc: 256 * 1024,
    }]
}
