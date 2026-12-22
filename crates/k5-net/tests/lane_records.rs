//! `spec/k5p-paths-v1.md` §11, PN41, PN42 and PN48 (draft 14): pacing loss by counter,
//! from lane records, with the parts the data loop uses: the receiver's K5P replay window
//! (`k5p::lane::ReplayWindow`, whose marks give `settled` and its count) and the clock of
//! its marks (`lanerec::Clocks`), and the sender's ledger and judge (`lanerec::Ledgers`),
//! feeding the pacer (`k5net_traffic::Pacer`). The wire between them is simulated: each
//! packet's delay, and when each report is made and arrives. (The data loop end to end,
//! over loopback, is `tests/dataplane.rs`, `lane_records_flow_and_show_no_loss_on_a_clean_path`.)

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use k5net_daemon::lanerec::{Clocks, Ledgers, Mark};
use k5net_traffic::{Interval, Pacer, PacerConfig, Verdict};
use k5p::lane::ReplayWindow;

const SESSION: u32 = 0x100;

/// A lane record as a report carries it: (`settled`, `count`, whether its mark was final).
type Rec = (u64, u64, bool);

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// The receiver: one lane's replay window and the clock of its marks.
struct Far {
    window: ReplayWindow,
    clocks: Clocks,
}

impl Far {
    fn new() -> Far {
        Far {
            window: ReplayWindow::new(),
            clocks: Clocks::new(),
        }
    }

    /// The data loop's pass at `now_ms`: the lane is marked when due (every 50 ms).
    fn pass(&mut self, now_ms: u64) {
        if self.clocks.due(now_ms) {
            self.clocks.marked_all(now_ms);
            let total = self.window.accepted(None).total;
            let marked = self.window.mark();
            self.clocks.marked(SESSION, 0, marked, total, now_ms);
        }
    }

    /// The lane record of a report made at `now_ms`, as the data loop makes it, and
    /// whether its mark was final.
    fn record(&self, now_ms: u64) -> Option<Rec> {
        let marks = self.window.marks();
        let (settled, count) = self.clocks.settled(SESSION, 0, &marks, now_ms)?;
        let fin = marks
            .iter()
            .flatten()
            .any(|m| m.counter == settled && m.is_final);
        Some((settled, count, fin))
    }
}

/// One lane's run: `pps` packets a second for `ms` milliseconds, each delayed by
/// `delay(t)` microseconds one way plus up to `jitter_us` (so packets overtake each
/// other); counters reserved and never sent in blocks (`skips`: at which millisecond,
/// how many); a report every 500 ms (at 250, 750, …), arriving one way later. Nothing is
/// lost on the wire.
struct Lane<'a> {
    pps: u64,
    ms: u64,
    delay: &'a dyn Fn(u64) -> u64,
    jitter_us: u64,
    skips: &'a [(u64, u64)],
}

/// What a [`Lane`] run showed.
#[derive(Default, Debug)]
struct Seen {
    reports: usize,
    /// Reports made with no lane record: (when, the highest then).
    without: Vec<(u64, Option<u64>)>,
    /// Records whose mark was final.
    finals: usize,
    /// Each record's `settled` below the highest at its report, the least.
    least_below: Option<u64>,
    intervals: Vec<Interval>,
    firsts: usize,
    reserved: u64,
    pacer_lossy: u64,
    pacer_on: u64,
    loss_ppm: Option<u64>,
}

fn run(lane: &Lane<'_>, seed: u64) -> Seen {
    let mut rng = Rng(seed);
    let mut ledgers = Ledgers::new();
    let mut far = Far::new();
    let mut pacer = Pacer::with_config(PacerConfig::ON);
    let mut seen = Seen::default();
    let mut next = 0u64;
    // In flight: (arrival in microseconds, counter); reports: (arrival in ms, record).
    let mut flight: BinaryHeap<Reverse<(u64, u64)>> = BinaryHeap::new();
    let mut reports: Vec<(u64, Option<Rec>)> = Vec::new();
    // Packets are sent evenly: the k-th at k * 1e6 / pps microseconds.
    let mut sent = 0u64;
    let mut marks = Vec::new();
    for t in 1..=lane.ms {
        marks.clear();
        let due = t * lane.pps / 1000;
        while sent < due {
            let c = next;
            next += 1;
            marks.push(Mark {
                session: SESSION,
                lane: 0,
                counter: c,
                path: Some(1),
            });
            let at_us = sent * 1_000_000 / lane.pps;
            let jitter = if lane.jitter_us > 0 {
                rng.next() % lane.jitter_us
            } else {
                0
            };
            flight.push(Reverse((at_us + (lane.delay)(t) + jitter, c)));
            sent += 1;
        }
        ledgers.mark(&marks, t);
        for &(at, n) in lane.skips {
            if at == t {
                next += n;
                seen.reserved += n;
            }
        }
        // Arrivals by the end of this millisecond, in arrival order.
        while flight.peek().is_some_and(|f| f.0.0 < (t + 1) * 1000) {
            let Reverse((_, c)) = flight.pop().expect("peeked");
            assert!(far.window.accept(c), "counter {c} refused: lost");
        }
        far.pass(t);
        // A report every 500 ms; it reaches the sender one way later.
        if t % 500 == 250 {
            seen.reports += 1;
            let rec = far.record(t);
            let hi = far.window.highest();
            match rec {
                None => seen.without.push((t, hi)),
                Some((settled, _, fin)) => {
                    let below = hi.expect("a record has a highest") - settled;
                    seen.least_below = Some(seen.least_below.map_or(below, |b| b.min(below)));
                    seen.finals += usize::from(fin);
                }
            }
            reports.push((t + (lane.delay)(t) / 1000, rec));
        }
        let back = reports.partition_point(|r| r.0 <= t);
        for (_, rec) in reports.drain(..back) {
            let Some((settled, count, _)) = rec else {
                continue;
            };
            let taken = ledgers.take(SESSION, 0, settled, count);
            match taken.verdict {
                Verdict::Interval(i) => {
                    pacer.on_rate(t * 1_000_000, 12_500_000);
                    pacer.on_interval(t * 1_000_000, i);
                    seen.intervals.push(i);
                }
                Verdict::First => seen.firsts += 1,
                v => panic!("at {t} ms a lane record was {v:?}: ({settled}, {count})"),
            }
        }
    }
    seen.pacer_lossy = pacer.stats().lossy;
    seen.pacer_on = pacer.stats().turned_on;
    seen.loss_ppm = pacer.last_loss_ppm();
    seen
}

fn lossy(seen: &Seen) -> Vec<&Interval> {
    seen.intervals
        .iter()
        .filter(|i| i.sent != i.delivered)
        .collect()
}

/// One way: half of a round trip of 28 to 59 ms, a sine of 1 s; in microseconds.
fn swinging(t: u64) -> u64 {
    let x = (t as f64 / 1000.0) * std::f64::consts::TAU;
    ((43.5 + 15.5 * x.sin()) / 2.0 * 1000.0) as u64
}

/// PN41: 10,000 packets a second on one lane for 10 seconds with nothing lost, the
/// path's delay moving between 28 and 59 ms within each second (and up to 3 ms of
/// jitter, so packets overtake each other); in that time 100 counters are reserved and
/// never sent. The loss from the lane records is 0 in every interval, no record is
/// ignored, and the pacer never sees a lossy interval.
#[test]
fn pn41_a_swinging_delay_and_unused_counters_give_no_loss() {
    let seen = run(
        &Lane {
            pps: 10_000,
            ms: 10_000,
            delay: &swinging,
            jitter_us: 3_000,
            // 100 counters reserved and never sent: a block of 60 and one of 40.
            skips: &[(2_500, 60), (7_000, 40)],
        },
        41,
    );
    println!(
        "PN41: {} intervals (and {} first), {} counters reserved and unused, sent {} in \
         all, every interval's loss 0: {}; {} of {} records by a final mark",
        seen.intervals.len(),
        seen.firsts,
        seen.reserved,
        seen.intervals.iter().map(|i| i.sent).sum::<u64>(),
        lossy(&seen).is_empty(),
        seen.finals,
        seen.reports - seen.without.len(),
    );
    assert_eq!(seen.reserved, 100);
    assert_eq!(seen.firsts, 1);
    assert!(
        seen.intervals.len() >= 18,
        "{} intervals",
        seen.intervals.len()
    );
    assert!(lossy(&seen).is_empty(), "loss in {:?}", lossy(&seen));
    assert!(
        seen.intervals.iter().all(|i| i.sent >= 4_000),
        "{:?}",
        seen.intervals
    );
    assert_eq!((seen.pacer_lossy, seen.pacer_on), (0, 0));
    assert_eq!(seen.loss_ppm, Some(0));
}

/// PN48 (§7.3, draft 14): one lane at 100,000 packets a second for 10 seconds, nothing
/// lost (the delay of PN41, and 3 ms of jitter: 300 packets overtaken at a time). A lane
/// record is in every `REPORT`; the loss from them is 0 in every interval; and each
/// `settled` is at least 8192 below the highest counter at the moment of its report (the
/// replay window has moved past it: draft 10's rule gave this lane no record at all).
#[test]
fn pn48_a_lane_at_100000_packets_a_second_has_a_record_in_every_report() {
    let seen = run(
        &Lane {
            pps: 100_000,
            ms: 10_000,
            delay: &swinging,
            jitter_us: 3_000,
            skips: &[],
        },
        48,
    );
    println!(
        "PN48: {} reports, {} without a lane record; {} intervals (and {} first), sent {} \
         in all, every interval's loss 0: {}; the least settled below the highest: {:?}; \
         {} records by a final mark",
        seen.reports,
        seen.without.len(),
        seen.intervals.len(),
        seen.firsts,
        seen.intervals.iter().map(|i| i.sent).sum::<u64>(),
        lossy(&seen).is_empty(),
        seen.least_below,
        seen.finals,
    );
    assert_eq!(seen.reports, 20);
    assert!(
        seen.without.is_empty(),
        "reports without a record: {:?}",
        seen.without
    );
    assert!(
        seen.least_below.is_some_and(|b| b >= 8192),
        "{:?}",
        seen.least_below
    );
    assert_eq!(seen.finals, seen.reports, "a fast lane's records are final");
    assert_eq!(seen.firsts, 1);
    assert!(
        seen.intervals.len() >= 18,
        "{} intervals",
        seen.intervals.len()
    );
    assert!(lossy(&seen).is_empty(), "loss in {:?}", lossy(&seen));
    // About 50,000 packets an interval of 500 ms.
    assert!(
        seen.intervals.iter().all(|i| i.sent >= 40_000),
        "{:?}",
        seen.intervals
    );
    assert_eq!((seen.pacer_lossy, seen.pacer_on), (0, 0));
    assert_eq!(seen.loss_ppm, Some(0));
}

/// §7.3, draft 14, both rules on lanes of other speeds: 40,000 packets a second (above
/// the 33,000 at which draft 10 gave no record; 250 ms of it is 10,000 packets, so both
/// rules can name a mark) and a slow lane of 10 packets a second (no mark is ever final:
/// the 250 ms alone gives its records). Each has a record in every report but the first,
/// and no loss.
#[test]
fn a_medium_and_a_slow_lane_have_records_by_either_rule() {
    let fixed = |_: u64| 15_000u64;
    for (pps, jitter_us, finals_too) in [(40_000, 3_000, true), (10, 0, false)] {
        let seen = run(
            &Lane {
                pps,
                ms: 10_000,
                delay: &fixed,
                jitter_us,
                skips: &[],
            },
            pps,
        );
        println!(
            "{pps} packets a second: {} reports, {} without a lane record {:?}; {} intervals; \
             loss 0: {}; {} records by a final mark",
            seen.reports,
            seen.without.len(),
            seen.without,
            seen.intervals.len(),
            lossy(&seen).is_empty(),
            seen.finals,
        );
        // At the first report (250 ms) no mark is 250 ms old yet, and at these speeds
        // none is final either (at 40,000 a second one is final some 205 ms after it is
        // made); every later report has a record.
        assert_eq!(seen.without.len(), 1, "{pps}: {:?}", seen.without);
        assert_eq!(seen.without[0].0, 250, "{pps}");
        assert!(lossy(&seen).is_empty(), "{pps}: loss in {:?}", lossy(&seen));
        assert!(
            seen.intervals.len() >= 17,
            "{pps}: {} intervals",
            seen.intervals.len()
        );
        if finals_too {
            assert!(seen.finals > 0, "{pps}");
        } else {
            assert_eq!(seen.finals, 0, "{pps}: nothing slow is final");
        }
        assert_eq!((seen.pacer_lossy, seen.pacer_on), (0, 0));
    }
}

/// §7.3: the 250 ms are the allowance for packets that were overtaken. 10,000 packets a
/// second with up to 120 ms of jitter (each packet overtaken by up to 1,200 others, all
/// inside the replay window): no mark is final at this speed, every record is a mark at
/// least 250 ms old, and no interval shows loss. A mark used sooner would count packets
/// still on the way as lost, and the next interval as more than was sent.
#[test]
fn overtaken_packets_get_their_250_ms() {
    let fixed = |_: u64| 20_000u64;
    let seen = run(
        &Lane {
            pps: 10_000,
            ms: 10_000,
            delay: &fixed,
            jitter_us: 120_000,
            skips: &[],
        },
        250,
    );
    println!(
        "overtaken by up to 120 ms: {} reports, {} without; {} intervals; loss 0: {}; {} \
         records by a final mark",
        seen.reports,
        seen.without.len(),
        seen.intervals.len(),
        lossy(&seen).is_empty(),
        seen.finals,
    );
    assert_eq!(seen.finals, 0);
    assert!(
        seen.intervals.len() >= 17,
        "{} intervals",
        seen.intervals.len()
    );
    assert!(lossy(&seen).is_empty(), "loss in {:?}", lossy(&seen));
    assert_eq!((seen.pacer_lossy, seen.pacer_on), (0, 0));
}

/// PN42 (a) to (c): lane records with a `settled` below the last one taken, a `settled`
/// at or above the sender's next counter, and a `count` grown by more than was sent in
/// that range are each ignored (the data loop counts each by its verdict: Stale,
/// AheadOfSent, MoreThanSent), and none moves the judge: the next good record is judged
/// against the last one taken. (d), a lane the session doesn't have, is the path
/// manager's: `k5-net-path`'s `pn42d_…`.
#[test]
fn pn42_bad_lane_records_are_ignored_and_change_nothing() {
    let mut l = Ledgers::new();
    let marks: Vec<Mark> = (0..1_000)
        .filter(|c| c % 100 != 7)
        .map(|c| Mark {
            session: SESSION,
            lane: 0,
            counter: c,
            path: Some(1),
        })
        .collect();
    l.mark(&marks, 0);
    assert_eq!(l.take(SESSION, 0, 200, 199).verdict, Verdict::First);
    // 201..=500 holds 297 sent (207, 307 and 407 never went); 290 delivered.
    let good = Verdict::Interval(Interval {
        sent: 297,
        delivered: 290,
    });
    assert_eq!(l.take(SESSION, 0, 500, 489).verdict, good);
    // (a) A late report.
    assert_eq!(l.take(SESSION, 0, 400, 395).verdict, Verdict::Stale);
    // (b) At or above the next counter (999 was the last sent).
    assert_eq!(l.take(SESSION, 0, 1_000, 900).verdict, Verdict::AheadOfSent);
    assert_eq!(l.take(SESSION, 0, 5_000, 900).verdict, Verdict::AheadOfSent);
    // (c) More delivered than sent in 501..=800 (297 sent there), or a count that fell.
    assert_eq!(
        l.take(SESSION, 0, 800, 489 + 298).verdict,
        Verdict::MoreThanSent
    );
    assert_eq!(l.take(SESSION, 0, 800, 488).verdict, Verdict::MoreThanSent);
    // (d') A lane or session nothing was sent on: no ledger, more than can be true.
    assert_eq!(l.take(SESSION, 1, 10, 10).verdict, Verdict::AheadOfSent);
    assert_eq!(l.take(SESSION + 1, 0, 10, 10).verdict, Verdict::AheadOfSent);
    // The next good record is judged from (500, 489), as if none of those had come.
    assert_eq!(
        l.take(SESSION, 0, 800, 489 + 297).verdict,
        Verdict::Interval(Interval {
            sent: 297,
            delivered: 297
        })
    );
}
