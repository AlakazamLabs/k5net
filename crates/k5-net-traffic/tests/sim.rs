//! Deterministic simulations (a hand-rolled PRNG, fixed seeds): a bottleneck link with a
//! drop-tail FIFO, a bulk sender with a TCP-like window (additive increase, halving on
//! loss, once per round trip), and a latency flow of small packets at a low rate; with
//! the module in front of the link and without it ("bare").
//!
//! What each run shows and doesn't is said beside it. The numbers are printed (run with
//! `--nocapture` to see them) and the claims are asserted. These are models: no kernel,
//! no NIC, no real TCP. The design's own pass mark is measured on real hosts (§5.4, §11).

use std::collections::VecDeque;

use k5net_traffic::evidence::{Judge, Ledger, MarkClock, MarkRead, Verdict};
use k5net_traffic::pacer::{HOLD_NS, Interval, Pacer, PacerConfig};
use k5net_traffic::{Class, Config, FlowConfig, FlowTable, Pick, Traffic, parse};

const US: u64 = 1_000;
const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;

/// xorshift64*: the simulation's only randomness.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// True with probability `ppm` in a million.
    fn chance_ppm(&mut self, ppm: u64) -> bool {
        self.next() % 1_000_000 < ppm
    }
}

/// An IPv4 packet of `len` bytes: TCP for the bulk flow, UDP otherwise.
fn packet(flow: u16, tos: u8, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[1] = tos;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[8] = 64;
    p[9] = if flow == BULK as u16 { 6 } else { 17 };
    p[12..16].copy_from_slice(&[198, 18, 0, 1]);
    p[16..20].copy_from_slice(&[198, 19, 0, 1]);
    p[20..22].copy_from_slice(&(40_000 + flow).to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    p
}

const BULK: usize = 0;
const LATENCY: usize = 1;
const FLOOD: usize = 2;
const FLOWS: usize = 3;

#[derive(Clone, Copy, Debug)]
struct Pkt {
    flow: usize,
    seq: u64,
    len: u32,
    born: u64,
    /// Its counter on the lane, once the module put it on the wire.
    ctr: u64,
}

/// A lane record: (`settled`, `count`).
type LaneRec = (u64, u64);

/// Lane records (`spec/k5p-paths-v1.md` §7.3, draft 14) between the two ends of a
/// simulation: the sender's ledger and judge, the receiver's counters (each accepted
/// once), its marks of the highest (as K5P's replay window keeps them: at most 8, final
/// once the highest is 8192 above) and their clock, all in milliseconds.
#[derive(Default)]
struct Lanes {
    next: u64,
    ledger: Ledger,
    judge: Judge,
    got: Vec<u64>,
    marks: Vec<u64>,
    clock: MarkClock,
    next_mark: u64,
}

impl Lanes {
    /// The sender puts a packet on the wire: its counter.
    fn put(&mut self) -> u64 {
        let c = self.next;
        self.next += 1;
        self.ledger.mark(c);
        c
    }

    /// The sender reserves `n` counters and never sends them.
    fn skip(&mut self, n: u64) {
        self.next += n;
    }

    /// The receiver accepts counter `c`.
    fn accept(&mut self, c: u64) {
        let i = self.got.partition_point(|x| *x < c);
        if self.got.get(i) != Some(&c) {
            self.got.insert(i, c);
        }
    }

    /// The receiver marks the highest, every 50 ms.
    fn sample(&mut self, now_ms: u64) {
        if now_ms >= self.next_mark {
            self.next_mark = now_ms + 50;
            let hi = self.got.last().copied();
            if let Some(h) = hi
                && self.marks.last() != Some(&h)
            {
                if self.marks.len() == 8 {
                    self.marks.remove(0);
                }
                self.marks.push(h);
            }
            self.clock.marked(now_ms, hi, self.got.len() as u64);
        }
    }

    /// The lane record a report made at `now_ms` carries: (`settled`, `count`).
    fn record(&self, now_ms: u64) -> Option<(u64, u64)> {
        let hi = *self.got.last()?;
        let reads: Vec<Option<MarkRead>> = self
            .marks
            .iter()
            .map(|&c| {
                Some(MarkRead {
                    counter: c,
                    count: self.got.partition_point(|x| *x <= c) as u64,
                    is_final: hi - c >= 8192,
                })
            })
            .collect();
        self.clock.settled(now_ms, &reads)
    }

    /// The sender takes a lane record: the interval, if it gives one.
    fn take(&mut self, r: (u64, u64)) -> Option<Interval> {
        match self.judge.judge(r.0, r.1, &mut self.ledger) {
            Verdict::Interval(i) => Some(i),
            Verdict::First | Verdict::NoLoss => None,
            v => panic!("a lane record ignored: {v:?} for {r:?}"),
        }
    }
}

/// A link: a drop-tail FIFO of `cap` bytes, sent at `rate` bits a second.
struct Fifo {
    rate: u64,
    cap: usize,
    q: VecDeque<(Pkt, u64)>,
    bytes: usize,
    busy_until: u64,
    drops: [u64; FLOWS],
}

impl Fifo {
    fn new(rate: u64, cap: usize) -> Fifo {
        Fifo {
            rate,
            cap,
            q: VecDeque::new(),
            bytes: 0,
            busy_until: 0,
            drops: [0; FLOWS],
        }
    }

    fn room(&self, len: u32) -> bool {
        self.bytes + len as usize <= self.cap
    }

    fn push(&mut self, p: Pkt, now: u64) -> bool {
        if !self.room(p.len) {
            self.drops[p.flow] += 1;
            return false;
        }
        self.bytes += p.len as usize;
        self.q.push_back((p, now));
        true
    }

    /// Every packet whose sending ends by `now`, with that time.
    fn run(&mut self, now: u64, out: &mut Vec<(Pkt, u64)>) {
        while let Some(&(p, at)) = self.q.front() {
            let start = self.busy_until.max(at);
            let end = start + u64::from(p.len) * 8 * SEC / self.rate;
            if end > now {
                break;
            }
            self.q.pop_front();
            self.bytes -= p.len as usize;
            self.busy_until = end;
            out.push((p, end));
        }
    }
}

/// A window-based sender, TCP-like: one more packet a round trip, half on a loss (once
/// a round trip), a 200 ms timeout.
struct Window {
    cwnd: f64,
    inflight: u64,
    next: u64,
    recover_until: u64,
    last_ack: u64,
    halvings: u64,
}

impl Window {
    fn new() -> Window {
        Window {
            cwnd: 10.0,
            inflight: 0,
            next: 0,
            recover_until: 0,
            last_ack: 0,
            halvings: 0,
        }
    }

    fn on_ack(&mut self, now: u64, seq: u64, lost: u64) {
        self.last_ack = now;
        self.inflight = self.inflight.saturating_sub(1 + lost);
        if lost > 0 && seq >= self.recover_until {
            self.cwnd = (self.cwnd / 2.0).max(2.0);
            self.recover_until = self.next;
            self.halvings += 1;
        } else if lost == 0 {
            self.cwnd += 1.0 / self.cwnd;
        }
    }
}

/// How the sender's packets reach the link.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Bare,
    Module,
    /// The module with its latency queue first in, first out (no round robin by flow).
    ModuleFifo,
}

struct Setup {
    /// The sender's own link (rate, FIFO bytes).
    host: (u64, usize),
    /// A bottleneck after it, if any (rate, FIFO bytes).
    bottleneck: Option<(u64, usize)>,
    /// One-way propagation delay, each way.
    prop: u64,
    /// Simulated time, and the warm-up left out of the numbers.
    run: u64,
    warm: u64,
    /// The flood: packets a second of 1400 bytes marked EF (0 = none).
    flood_pps: u64,
    /// Random loss on the far link, in parts per million.
    loss_ppm: u64,
}

#[derive(Debug, Default)]
struct Outcome {
    latency_delays: Vec<u64>,
    latency_sent: u64,
    reordered: u64,
    delivered_bytes: [u64; FLOWS],
    drops_link: [u64; FLOWS],
    dropped_module: u64,
    halvings: u64,
    paced_ever: bool,
    latency_classified: bool,
}

impl Outcome {
    /// The latency flow's p99 delay; a lost packet counts as forever.
    fn p99(&self) -> u64 {
        let mut d = self.latency_delays.clone();
        let lost = self.latency_sent as usize - d.len();
        d.extend(std::iter::repeat_n(u64::MAX, lost));
        d.sort_unstable();
        d[(d.len() * 99).div_ceil(100) - 1]
    }
}

fn simulate(s: &Setup, mode: Mode, seed: u64) -> Outcome {
    let tick = 20 * US;
    let mut rng = Rng(seed);
    let mut host = Fifo::new(s.host.0, s.host.1);
    let mut far = s.bottleneck.map(|(r, c)| Fifo::new(r, c));
    let mut wire: VecDeque<(u64, Pkt)> = VecDeque::new();
    let mut acks: VecDeque<(u64, u64, u64)> = VecDeque::new();
    // Reports: (arrival, `rx_rate`, the lane record).
    let mut reports: VecDeque<(u64, u32, Option<LaneRec>)> = VecDeque::new();
    let mut lanes = Lanes::default();
    let mut win = Window::new();
    // Pacing on the evidence, as these runs were made (the module's default only logs).
    let cfg = Config {
        latency_round_robin: mode != Mode::ModuleFifo,
        pacer: PacerConfig::ON,
        ..Config::default()
    };
    let mut traffic = Traffic::new(cfg, [5; 16]);
    let templates = [
        packet(BULK as u16, 0, 1400),
        packet(LATENCY as u16, 0, 120),
        packet(FLOOD as u16, 46 << 2, 1400),
    ];
    // The module's handles index this slab.
    let mut slab: Vec<Option<Pkt>> = Vec::new();
    let mut free: Vec<u32> = Vec::new();
    let mut picks = [Pick::EMPTY; 64];
    let mut out = Vec::new();
    let mut o = Outcome::default();
    let mut next_seq = [0u64; FLOWS];
    let mut max_seen = [None::<u64>; FLOWS];
    let mut expect_bulk = 0u64;
    let mut rx_half = [0u64; 2];
    let mut next_report = 500 * MS;
    let mut next_latency = 0;
    let mut flood_due = 0u64;
    let mut now = 0;
    while now < s.run {
        now += tick;
        // Sources.
        let mut born: Vec<Pkt> = Vec::new();
        while win.inflight < win.cwnd as u64 {
            born.push(Pkt {
                flow: BULK,
                seq: win.next,
                len: 1400,
                born: now,
                ctr: 0,
            });
            win.next += 1;
            win.inflight += 1;
        }
        if now >= next_latency {
            next_latency += 20 * MS;
            born.push(Pkt {
                flow: LATENCY,
                seq: next_seq[LATENCY],
                len: 120,
                born: now,
                ctr: 0,
            });
            next_seq[LATENCY] += 1;
            // Counted from the warm-up to 200 ms before the end (so none is still on its
            // way when the run stops).
            if now >= s.warm && now + 200 * MS < s.run {
                o.latency_sent += 1;
            }
        }
        if s.flood_pps > 0 {
            flood_due += s.flood_pps * tick;
            while flood_due >= SEC {
                flood_due -= SEC;
                born.push(Pkt {
                    flow: FLOOD,
                    seq: next_seq[FLOOD],
                    len: 1400,
                    born: now,
                    ctr: 0,
                });
                next_seq[FLOOD] += 1;
            }
        }
        // Into the host's link, directly or through the module.
        match mode {
            Mode::Bare => {
                for p in born {
                    host.push(p, now);
                }
            }
            Mode::Module | Mode::ModuleFifo => {
                for p in born {
                    let h = free.pop().unwrap_or_else(|| {
                        slab.push(None);
                        (slab.len() - 1) as u32
                    });
                    slab[h as usize] = Some(p);
                    match traffic.enqueue(now, &templates[p.flow], h) {
                        Ok(class) => {
                            if p.flow == LATENCY && class == Class::Latency {
                                o.latency_classified = true;
                            }
                        }
                        Err(_) => {
                            // Refused: only a flood past its flow's cap may be.
                            assert_eq!(p.flow, FLOOD, "the module refused {p:?}");
                            slab[h as usize] = None;
                            free.push(h);
                            o.dropped_module += 1;
                        }
                    }
                }
                loop {
                    let tr = traffic.train(now, picks.len(), &mut picks);
                    let mut sent = 0;
                    for pick in &picks[..tr.picks] {
                        let p = slab[pick.handle as usize].expect("a live handle");
                        if !host.room(p.len) {
                            break;
                        }
                        let p = Pkt {
                            ctr: lanes.put(),
                            ..p
                        };
                        host.push(p, now);
                        slab[pick.handle as usize] = None;
                        free.push(pick.handle);
                        sent += 1;
                    }
                    traffic.commit(now, sent);
                    if sent < tr.picks || tr.picks == 0 {
                        break;
                    }
                }
                while let Some(h) = traffic.pop_dropped() {
                    slab[h as usize] = None;
                    free.push(h);
                    o.dropped_module += 1;
                }
                o.paced_ever |= traffic.pacer().is_on();
            }
        }
        // The links.
        out.clear();
        host.run(now, &mut out);
        if let Some(f) = far.as_mut() {
            for (p, t) in out.drain(..) {
                f.push(p, t);
            }
            f.run(now, &mut out);
        }
        for (p, t) in out.drain(..) {
            if !rng.chance_ppm(s.loss_ppm) {
                wire.push_back((t + s.prop, p));
            }
        }
        // The receiver.
        while let Some(&(at, p)) = wire.front() {
            if at > now {
                break;
            }
            wire.pop_front();
            match max_seen[p.flow] {
                Some(m) if p.seq < m => o.reordered += 1,
                _ => max_seen[p.flow] = Some(p.seq),
            }
            if mode != Mode::Bare {
                lanes.accept(p.ctr);
            }
            rx_half[1] += u64::from(p.len);
            if at >= s.warm {
                o.delivered_bytes[p.flow] += u64::from(p.len);
            }
            match p.flow {
                BULK => {
                    let lost = p.seq.saturating_sub(expect_bulk);
                    expect_bulk = expect_bulk.max(p.seq + 1);
                    acks.push_back((at + s.prop, p.seq, lost));
                }
                LATENCY if p.born >= s.warm && p.born + 200 * MS < s.run => {
                    o.latency_delays.push(at - p.born)
                }
                _ => {}
            }
        }
        lanes.sample(now / MS);
        if now >= next_report {
            next_report += 500 * MS;
            let rate = (rx_half[0] + rx_half[1]) as u32;
            rx_half = [rx_half[1], 0];
            reports.push_back((now + s.prop, rate, lanes.record(now / MS)));
        }
        // Back at the sender.
        while let Some(&(at, seq, lost)) = acks.front() {
            if at > now {
                break;
            }
            acks.pop_front();
            win.on_ack(now, seq, lost);
        }
        while let Some(&(at, rate, rec)) = reports.front() {
            if at > now {
                break;
            }
            reports.pop_front();
            if mode != Mode::Bare {
                traffic.on_rate(now, rate);
                if let Some(i) = rec.and_then(|r| lanes.take(r)) {
                    traffic.on_interval(now, i);
                }
            }
        }
        if win.inflight > 0 && now - win.last_ack > 200 * MS {
            win.inflight = 0;
            win.cwnd = (win.cwnd / 2.0).max(2.0);
            win.last_ack = now;
        }
    }
    o.drops_link = host.drops;
    if let Some(f) = far {
        for (d, fd) in o.drops_link.iter_mut().zip(f.drops) {
            *d += fd;
        }
    }
    o.halvings = win.halvings;
    o
}

fn ms(ns: u64) -> String {
    if ns == u64::MAX {
        "lost".into()
    } else {
        format!("{:.3} ms", ns as f64 / MS as f64)
    }
}

fn report(name: &str, mode: Mode, o: &Outcome, run_s: f64) {
    println!(
        "sim {name} {mode:?}: latency p99 {} over {} packets ({} lost), reordered {}, \
         bulk {:.1} Mbit/s, link drops {:?}, module drops {}, halvings {}, paced {}",
        ms(o.p99()),
        o.latency_sent,
        o.latency_sent as usize - o.latency_delays.len(),
        o.reordered,
        o.delivered_bytes[BULK] as f64 * 8.0 / run_s / 1e6,
        o.drops_link,
        o.dropped_module,
        o.halvings,
        o.paced_ever,
    );
}

/// The design's pass mark where the bottleneck is in the network (its netem test): the
/// sender's link is 1 Gbit/s with a 256 KB queue, then a 50 Mbit/s bottleneck with one
/// round trip of drop-tail buffer, 10 ms each way. The module's queues stay empty here
/// (the sender's link is never the limit), so this shows that the module adds no delay
/// and no reordering; it can't show a gain.
#[test]
fn the_pass_mark_with_the_bottleneck_in_the_network() {
    let s = Setup {
        host: (1_000_000_000, 256 * 1024),
        bottleneck: Some((50_000_000, 125_000)),
        prop: 10 * MS,
        run: 30 * SEC,
        warm: 5 * SEC,
        flood_pps: 0,
        loss_ppm: 0,
    };
    let bare = simulate(&s, Mode::Bare, 1);
    let on = simulate(&s, Mode::Module, 1);
    report("network-bottleneck", Mode::Bare, &bare, 25.0);
    report("network-bottleneck", Mode::Module, &on, 25.0);
    assert!(
        on.latency_classified,
        "the latency flow was classified latency"
    );
    assert_eq!(on.reordered, 0, "no reordering inside any flow");
    assert_eq!(bare.reordered, 0);
    assert!(
        on.p99() <= bare.p99(),
        "p99 with the module {} is worse than bare {}",
        ms(on.p99()),
        ms(bare.p99())
    );
    assert!(on.halvings > 0, "the bulk sender saturated the bottleneck");
    assert!(on.delivered_bytes[BULK] * 10 >= bare.delivered_bytes[BULK] * 9);
}

/// Where the sender's own link is the bottleneck: 50 Mbit/s, 10 ms each way, with a
/// 64 KB device queue (about 10 ms) in front of it in both runs. Bare, senders put
/// packets straight into that queue, which drops what doesn't fit; with the module, the
/// module feeds the queue as it has room and holds the rest, latency first.
///
/// What it shows: with the same device queue below it, the latency flow still waits
/// behind whatever is in that queue, and the module keeps it full while it has a
/// backlog; so its p99 is about the queue's drain time either way. The latency queue
/// can't beat a queue below it. A third run keeps the device
/// queue to 3000 bytes under the module (what a small socket send buffer would do; not
/// built): then packets wait in the module, where latency goes first. The numbers are
/// printed; asserted are what the module guarantees here (no reordering, nothing
/// dropped below it, no latency packet lost, the link full) and the third run's gain.
#[test]
fn with_the_bottleneck_at_the_sender_the_latency_queue_needs_a_short_queue_below_it() {
    let s = Setup {
        host: (50_000_000, 64 * 1024),
        bottleneck: None,
        prop: 10 * MS,
        run: 30 * SEC,
        warm: 5 * SEC,
        flood_pps: 0,
        loss_ppm: 0,
    };
    let bare = simulate(&s, Mode::Bare, 2);
    let on = simulate(&s, Mode::Module, 2);
    let short = Setup {
        host: (50_000_000, 3000),
        ..s
    };
    let on_short = simulate(&short, Mode::Module, 2);
    report("sender-bottleneck", Mode::Bare, &bare, 25.0);
    report("sender-bottleneck", Mode::Module, &on, 25.0);
    report(
        "sender-bottleneck-short-queue",
        Mode::Module,
        &on_short,
        25.0,
    );
    for o in [&on, &on_short] {
        assert!(o.latency_classified);
        assert_eq!(o.reordered, 0, "no reordering inside any flow");
        assert_eq!(
            o.drops_link, [0; FLOWS],
            "the module never overfills the queue"
        );
        assert_eq!(
            o.latency_delays.len() as u64,
            o.latency_sent,
            "no latency packet lost"
        );
        assert!(
            o.delivered_bytes[BULK] * 8 / 25 >= 45_000_000,
            "the link is full"
        );
    }
    assert!(
        bare.delivered_bytes[BULK] * 8 / 25 >= 45_000_000,
        "bare fills it too"
    );
    assert!(
        on_short.p99() < bare.p99(),
        "with a short queue below it the module's p99 {} is not below bare's {}",
        ms(on_short.p99()),
        ms(bare.p99())
    );
}

/// The latency bucket: a flow that marks every packet EF but sends 50 Mbit/s, against
/// a saturating bulk flow, on a 100 Mbit/s link at the sender. It gets the bucket's
/// share (10% of throughput), and bulk keeps the rest.
#[test]
fn a_flow_that_claims_latency_at_bulk_rates_is_capped_and_bulk_is_not_starved() {
    let s = Setup {
        host: (100_000_000, 3000),
        bottleneck: None,
        prop: 5 * MS,
        run: 12 * SEC,
        warm: 2 * SEC,
        flood_pps: 50_000_000 / 8 / 1400,
        loss_ppm: 0,
    };
    let on = simulate(&s, Mode::Module, 3);
    report("ef-flood", Mode::Module, &on, 10.0);
    let total: u64 = on.delivered_bytes.iter().sum();
    let flood = on.delivered_bytes[FLOOD] as f64 / total as f64;
    let bulk = on.delivered_bytes[BULK] as f64 / total as f64;
    println!("sim ef-flood: flood share {flood:.3}, bulk share {bulk:.3}");
    assert!(flood <= 0.12, "the EF flood took {flood:.3} of the link");
    assert!(bulk >= 0.85, "bulk kept only {bulk:.3}");
    assert_eq!(on.reordered, 0);
    // With the latency queue served round robin by flow, the honest latency
    // flow no longer waits behind the flood's backlog; first in, first out, it does.
    let fifo = simulate(&s, Mode::ModuleFifo, 3);
    report("ef-flood", Mode::ModuleFifo, &fifo, 10.0);
    println!(
        "sim ef-flood: honest latency p99 {} round robin, {} first in first out",
        ms(on.p99()),
        ms(fifo.p99())
    );
    assert_eq!(
        on.latency_sent - on.latency_delays.len() as u64,
        0,
        "none lost"
    );
    assert!(
        on.p99() < fifo.p99(),
        "round robin must lower the honest flow's p99: {} against {}",
        ms(on.p99()),
        ms(fifo.p99())
    );
    assert_eq!(fifo.reordered, 0);
    // Bare, the flood takes what it sends.
    let bare = simulate(&s, Mode::Bare, 3);
    let total: u64 = bare.delivered_bytes.iter().sum();
    println!(
        "sim ef-flood bare: flood share {:.3}",
        bare.delivered_bytes[FLOOD] as f64 / total as f64
    );
}

/// One random loss in a million on a 10 Gbit/s link: 1500-byte packets at line rate for
/// 10 s (8.3 million), reports twice a second. Pacing never turns on, and the sender
/// moves exactly as many packets as with no loss at all. (The pacer is the only part of
/// the module that can hold bulk back; with it off a train takes every queued packet,
/// which `sched`'s tests and fuzz target 24 check.)
#[test]
fn one_loss_in_a_million_on_a_fast_link_changes_nothing() {
    let run = |ppm: u64| {
        let mut rng = Rng(4);
        let mut p = Pacer::with_config(PacerConfig::ON);
        let per_ms = 10_000_000_000 / 8 / 1500 / 1000; // 833 packets a millisecond
        let (mut sent, mut lost, mut rx_bytes) = (0u64, 0u64, 0u64);
        // What the interval since the last report sent and delivered (lane records with
        // no delay: exact by counter).
        let (mut i_sent, mut i_rx) = (0u64, 0u64);
        let mut held = 0u64;
        for t in 1..=10_000u64 {
            let now = t * MS;
            let can = match p.allowance(now) {
                k5net_traffic::Allowance::Unlimited => per_ms,
                k5net_traffic::Allowance::Bytes(b) => (b / 1500 + 1).min(per_ms),
                k5net_traffic::Allowance::WaitUntil(_) => 0,
            };
            held += per_ms - can;
            for _ in 0..can {
                if rng.chance_ppm(ppm) {
                    lost += 1;
                } else {
                    i_rx += 1;
                    rx_bytes += 1500;
                }
            }
            p.on_sent(now, can);
            p.spend(can * 1500);
            sent += can;
            i_sent += can;
            if t.is_multiple_of(500) {
                p.on_rate(now, (rx_bytes * 2).min(u64::from(u32::MAX)) as u32);
                p.on_interval(
                    now,
                    Interval {
                        sent: i_sent,
                        delivered: i_rx,
                    },
                );
                (i_sent, i_rx, rx_bytes) = (0, 0, 0);
            }
            assert!(!p.is_on(), "pacing turned on at {t} ms with {lost} lost");
        }
        (sent, lost, held, p.stats())
    };
    let (clean_sent, _, clean_held, _) = run(0);
    let (sent, lost, held, st) = run(1);
    println!(
        "sim one-in-a-million: sent {sent}, lost {lost}, held {held}, lossy reports {}, clean sent {clean_sent}",
        st.lossy
    );
    assert!(lost > 0, "the run had losses to ignore");
    assert_eq!((sent, held), (clean_sent, clean_held));
    assert_eq!(held, 0);
    assert_eq!(st.turned_on, 0);
}

/// (b) Sustained 1% random loss from t = 1 s on a 100 Mbit/s constant-rate sender
/// (10,000 packets a second), pacing on the evidence: it turns on at the first report at
/// which a full second of reports was lossy (within [`HOLD_NS`] plus one report interval
/// of the loss beginning, so within 1.5 s), at twice the largest delivery rate reported
/// in the last 10 s, which is above what the sender sends, so it isn't slowed.
#[test]
fn sustained_one_percent_loss_turns_pacing_on_at_twice_the_best_delivery_rate() {
    let mut rng = Rng(5);
    let mut p = Pacer::with_config(PacerConfig::ON);
    let per_ms = 100_000_000 / 8 / 1250 / 1000; // 10 packets of 1250 bytes a millisecond
    let (mut i_sent, mut i_rx, mut rx_bytes) = (0u64, 0u64, [0u64; 2]);
    let mut reported: Vec<(u64, u64)> = Vec::new();
    let mut on_at = None;
    let mut held = 0;
    for t in 1..=5_000u64 {
        let now = t * MS;
        let can = match p.allowance(now) {
            k5net_traffic::Allowance::Unlimited => per_ms,
            k5net_traffic::Allowance::Bytes(b) => (b / 1250 + 1).min(per_ms),
            k5net_traffic::Allowance::WaitUntil(_) => 0,
        };
        held += per_ms - can;
        for _ in 0..can {
            if now <= SEC || !rng.chance_ppm(10_000) {
                i_rx += 1;
                rx_bytes[1] += 1250;
            }
        }
        i_sent += can;
        p.on_sent(now, can);
        p.spend(can * 1250);
        if t.is_multiple_of(500) {
            let rate = rx_bytes[0] + rx_bytes[1];
            rx_bytes = [rx_bytes[1], 0];
            reported.push((now, rate));
            p.on_rate(now, rate as u32);
            p.on_interval(
                now,
                Interval {
                    sent: i_sent,
                    delivered: i_rx,
                },
            );
            (i_sent, i_rx) = (0, 0);
            let best = reported
                .iter()
                .filter(|(at, _)| now - at <= 10 * SEC)
                .map(|(_, r)| *r)
                .max()
                .unwrap();
            if p.is_on() {
                assert_eq!(p.rate(), Some(2 * best), "twice the best of 10 s");
            }
            if p.is_on() && on_at.is_none() {
                on_at = Some(now);
                println!(
                    "sim one-percent: pacing on at {} ms at {} bytes/s (latest delivery {} bytes/s, best {})",
                    now / MS,
                    2 * best,
                    rate,
                    best
                );
            }
        }
    }
    let on_at = on_at.expect("pacing turned on");
    assert!(on_at > SEC + HOLD_NS - 500 * MS && on_at <= SEC + HOLD_NS + 500 * MS);
    assert!(p.is_on());
    assert_eq!(held, 0, "twice the delivery rate never slows this sender");
}

/// (a) No loss, and a round trip that swings between 28 and 59 ms (a sine of 3.7 s), as
/// on an office Wi-Fi, judged by lane records (paths draft 10). The sender
/// sends 10,000 packets a second, each with the next counter, and reserves 100 counters
/// it never sends; the far side receives each half a round trip later, samples its
/// highest counter every 50 ms, and every 500 ms reports a lane record (`settled` 250 to
/// 500 ms old, `count` at or below it), which reaches the sender half a round trip later.
/// Every interval's loss is 0 and pacing never turns on; a trickle (100 packets a second)
/// the same.
///
/// Beside it, draft 9's comparison by time on the same run, with the `srtt` the real loop
/// gives it: one probe's, measured every 5 s, so it lags the delay. It shows loss above
/// 0.5% with nothing lost, which is what turned pacing on between two Macs; the
/// lane records don't use the round trip at all.
#[test]
fn a_swinging_delay_with_no_loss_shows_no_loss_and_a_trickle_never_paces() {
    let rtt = |t: u64| -> u64 {
        let x = (t as f64 / (3_700.0 * MS as f64)) * std::f64::consts::TAU;
        (43.5e6 + 15.5e6 * x.sin()) as u64
    };
    // (packets a millisecond, every this many milliseconds)
    let run = |per_ms: u64, every_ms: u64| {
        let mut p = Pacer::with_config(PacerConfig::ON);
        let mut lanes = Lanes::default();
        // In flight: (arrival, counter).
        let mut flight: VecDeque<(u64, u64)> = VecDeque::new();
        // Reports on their way back: (arrival, the lane record, the far side's total
        // received then).
        let mut reports: VecDeque<(u64, Option<LaneRec>, u64)> = VecDeque::new();
        // For draft 9's comparison: what had been sent by each millisecond.
        let mut sent_by: Vec<u64> = vec![0];
        let mut total = 0u64;
        let mut lag_srtt = rtt(0);
        let mut prev_time: Option<(u64, u64)> = None;
        let (mut intervals, mut lane_max, mut time_max) = (0u64, 0u64, 0u64);
        for t in 1..=20_000u64 {
            let now = t * MS;
            if t.is_multiple_of(every_ms) {
                for _ in 0..per_ms {
                    let c = lanes.put();
                    flight.push_back((now + rtt(now) / 2, c));
                }
                total += per_ms;
            }
            // 100 counters reserved and never sent, in two blocks.
            if t == 3_000 || t == 11_000 {
                lanes.skip(50);
            }
            sent_by.push(total);
            // The real loop measures the path once every 5 s.
            if t.is_multiple_of(5_000) {
                lag_srtt = rtt(now);
            }
            while flight.front().is_some_and(|f| f.0 <= now) {
                let (_, c) = flight.pop_front().unwrap();
                lanes.accept(c);
            }
            lanes.sample(t);
            if (t + 250).is_multiple_of(500) {
                reports.push_back((now + rtt(now) / 2, lanes.record(t), lanes.got.len() as u64));
            }
            while reports.front().is_some_and(|r| r.0 <= now) {
                let (_, rec, rx) = reports.pop_front().unwrap();
                p.on_rate(now, 1_000_000);
                if let Some(i) = rec.and_then(|r| lanes.take(r)) {
                    intervals += 1;
                    let ppm = i.sent.saturating_sub(i.delivered) * 1_000_000 / i.sent.max(1);
                    lane_max = lane_max.max(ppm);
                    p.on_interval(now, i);
                }
                // Draft 9: sent one (lagging) round trip back, against the count by time.
                let back = sent_by[((now - lag_srtt) / MS) as usize];
                if let Some((s0, r0)) = prev_time.replace((back, rx))
                    && back > s0
                {
                    let (ds, dr) = (back - s0, rx - r0);
                    time_max = time_max.max(ds.saturating_sub(dr) * 1_000_000 / ds);
                }
            }
        }
        (p.stats(), intervals, lane_max, time_max)
    };
    let (bulk, n, lane_max, time_max) = run(10, 1);
    println!(
        "sim swinging delay: bulk {n} intervals, {} lossy, largest loss {lane_max} ppm by \
         counter, {time_max} ppm by time with a lagging srtt",
        bulk.lossy
    );
    assert!(n >= 38, "{n} intervals");
    assert_eq!(lane_max, 0, "no interval shows loss by counter");
    assert_eq!((bulk.lossy, bulk.turned_on), (0, 0));
    assert!(
        time_max > k5net_traffic::pacer::LOSS_PPM,
        "by time, the same run shows loss: {time_max} ppm"
    );
    let (trickle, n, lane_max, _) = run(1, 10);
    println!("sim swinging delay: trickle {n} intervals, largest loss {lane_max} ppm");
    assert!(n >= 38);
    assert_eq!(lane_max, 0);
    assert_eq!((trickle.lossy, trickle.turned_on), (0, 0));
}

/// (c) A transfer that starts after a quiet second, with pacing on from the loss before
/// it (1% from 1 s): in its first second the sender is not held below half its bare rate
/// (10,000 packets a second), because the rate is twice the best delivery of the last
/// 10 s and not of the quiet second's report.
#[test]
fn a_transfer_after_a_quiet_second_is_not_held_below_half_its_rate() {
    let mut rng = Rng(11);
    let mut p = Pacer::with_config(PacerConfig::ON);
    let per_ms = 10u64;
    let (mut i_sent, mut i_rx) = (0u64, 0u64);
    let mut window = [0u64; 1000]; // bytes received in each of the last 1000 ms
    let (mut moved, mut on_before) = (0u64, false);
    for t in 1..=7_000u64 {
        let now = t * MS;
        let quiet = (5_000..6_000).contains(&t);
        let want = if quiet { 0 } else { per_ms };
        let can = match p.allowance(now) {
            k5net_traffic::Allowance::Unlimited => want,
            k5net_traffic::Allowance::Bytes(b) => (b / 1250 + 1).min(want),
            k5net_traffic::Allowance::WaitUntil(_) => 0,
        };
        let mut got = 0;
        for _ in 0..can {
            if now <= SEC || !rng.chance_ppm(10_000) {
                i_rx += 1;
                got += 1250;
            }
        }
        i_sent += can;
        window[(t % 1000) as usize] = got;
        p.on_sent(now, can);
        p.spend(can * 1250);
        if t > 6_000 {
            moved += can;
        }
        if t.is_multiple_of(500) {
            let rate: u64 = window.iter().sum();
            p.on_rate(now, rate as u32);
            p.on_interval(
                now,
                Interval {
                    sent: i_sent,
                    delivered: i_rx,
                },
            );
            (i_sent, i_rx) = (0, 0);
            if t == 6_000 {
                on_before = p.is_on();
                println!(
                    "sim after a quiet second: on {} at {:?} bytes/s, latest delivery {rate} bytes/s",
                    on_before,
                    p.rate()
                );
            }
        }
    }
    println!(
        "sim after a quiet second: {moved} of {} packets in its first second",
        per_ms * 1000
    );
    assert!(on_before, "pacing was on when the transfer started");
    assert!(moved * 2 >= per_ms * 1000, "{moved} packets");
}

/// A caller that comes back late. The data loop's clock and its waits are whole
/// milliseconds: a wake asked for at the next millisecond is a poll(2) of 1 ms from a
/// clock that read the start of the current one, so it comes 1 to 2 ms later, plus up to
/// half a millisecond of scheduling here. With pacing on and the sender always holding
/// packets back, the credit of a late wake beyond the bucket is lost: a 1 ms bucket gives
/// well under the rate, and a 4 ms one all of it. Each case's share of the rate and the
/// credit lost are printed.
#[test]
fn a_late_caller_gets_the_whole_rate_only_from_a_deep_enough_bucket() {
    let run = |bucket_ns: u64| {
        let mut rng = Rng(9);
        let mut p = Pacer::with_config(PacerConfig {
            enabled: true,
            bucket_ns,
        });
        // 10% loss in every report, the far side delivering 15 MB/s: on at 30 MB/s.
        let (mut real, mut next_report) = (0u64, 0u64);
        let (mut i_sent, mut i_rx) = (0u64, 0u64);
        let mut s_on = None;
        while real < 10 * SEC {
            let now = real / MS * MS;
            if real >= next_report {
                p.on_rate(now, 15_000_000);
                p.on_interval(
                    now,
                    Interval {
                        sent: i_sent,
                        delivered: i_rx,
                    },
                );
                (i_sent, i_rx) = (0, 0);
                next_report += 500 * MS;
                if p.is_on() && s_on.is_none() {
                    s_on = Some(p.stats());
                }
            }
            let n = match p.allowance(now) {
                k5net_traffic::Allowance::Unlimited => 20,
                k5net_traffic::Allowance::Bytes(b) => b.div_ceil(1400),
                k5net_traffic::Allowance::WaitUntil(_) => 0,
            };
            p.on_sent(now, n);
            p.spend(n * 1400);
            i_sent += n;
            i_rx += n - n / 10;
            p.held(p.is_on());
            let wake = if p.is_on() {
                p.wake_after(now, 0).div_ceil(MS) * MS
            } else {
                now + MS
            };
            // poll(2) for the whole milliseconds left, from the real time now.
            real += wake.saturating_sub(now).max(MS) + rng.next() % (500 * US);
        }
        let (s0, s1) = (s_on.expect("pacing turned on"), p.stats());
        let share = (s1.spent - s0.spent) as f64 * 1e9
            / (s1.on_ns - s0.on_ns) as f64
            / p.rate().unwrap() as f64;
        let lost = (s1.forfeited - s0.forfeited) as f64 / (s1.earned - s0.earned) as f64;
        println!(
            "sim late caller: bucket {} ms, {:.3} of the rate, {:.3} of the credit lost",
            bucket_ns / MS,
            share,
            lost
        );
        (share, lost)
    };
    let (one, one_lost) = run(MS);
    let (four, four_lost) = run(4 * MS);
    assert!(one < 0.9 && one_lost > 0.1, "1 ms: {one} {one_lost}");
    assert!(four > 0.98 && four_lost < 0.01, "4 ms: {four} {four_lost}");
}

/// Flow-table exhaustion: a million packets, each of a new flow, against a 1024-entry
/// table, while one flow keeps a packet queued and another sends every 20 ms. Memory
/// stays what it was at set-up, each packet reads at most `WINDOW` entries, the held
/// flow is never evicted and keeps its class, and every eviction took an entry with
/// nothing queued.
#[test]
fn flow_table_exhaustion_is_bounded_and_the_eviction_rule_holds() {
    use k5net_traffic::flow::WINDOW;
    let mut t = FlowTable::new(FlowConfig::default(), [6; 16]);
    let memory = t.memory();
    let held_pkt = packet(9, 46 << 2, 120);
    let (held, class) = t.classify(0, &parse(&held_pkt), held_pkt.len(), false);
    assert_eq!(class, Class::Latency);
    t.hold(held);
    let mut p = packet(0, 0, 60);
    let start = std::time::Instant::now();
    for k in 0..1_000_000u32 {
        let now = u64::from(k) * US;
        p[12..16].copy_from_slice(&k.to_be_bytes());
        let (r, _) = t.classify(now, &parse(&p), p.len(), false);
        assert_ne!(r, None, "a window is never all held here");
        if k.is_multiple_of(20_000) {
            assert_eq!(
                t.classify(now, &parse(&held_pkt), 120, false),
                (held, Class::Latency)
            );
        }
    }
    let took = start.elapsed();
    let st = t.stats();
    println!(
        "sim exhaustion: {} packets, {} new flows, {} evicted, {} probes, {:?}, memory {} bytes",
        st.packets,
        st.new_flows,
        st.evicted,
        st.probes,
        took,
        t.memory()
    );
    assert_eq!(t.memory(), memory);
    assert!(st.probes <= st.packets * WINDOW as u64);
    assert!(st.evicted >= 1_000_000 - 1024);
    assert_eq!(t.queued(held), 1);
    assert_eq!(st.no_entry, 0);
}
