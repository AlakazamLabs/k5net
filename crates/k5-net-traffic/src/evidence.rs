//! The evidence for pacing, by counter: paths draft 10's lane records
//! (`spec/k5p-paths-v1.md` §7.3), with no I/O. Three parts, each for one lane of one
//! session and one direction:
//!
//! - **[`MarkClock`], at the receiver:** the times of the marks K5P's replay window keeps
//!   on the lane (paths draft 14). The caller marks the lane's highest counter at least
//!   every [`MARK_MS`] while it has traffic (K5P's `mark`), and tells the clock what that
//!   gave; K5P reads no clock, so the clock keeps each mark's time. A report's `settled`
//!   is the newest mark that is final (the window has moved past it, so its count can't
//!   change) or was made at least [`SETTLE_MS`] ago, and its `count` is that mark's
//!   (K5P's `marks`: counted then for a final one, now for the other).
//! - **[`Ledger`], at the sender:** which counters it actually put on the wire (a socket
//!   took the packet). A counter that was reserved and never sent, or whose send failed
//!   here, is not on the wire. It answers how many packets went on the wire with counters
//!   in a range, and the counter after the highest that did. It also keeps where the path
//!   in use changed, by counter.
//! - **[`Judge`], at the sender:** takes each lane record against the last one taken for
//!   that lane and session and against the ledger, and gives the interval's
//!   [`Interval`] for the pacer, or says why the record is ignored: stale (`settled`
//!   below the last one taken), or more than can be true (`settled` at or above the
//!   sender's next counter, or `count` grown by more than was sent in that range). Each
//!   ignored record is counted by the caller. If the path in use changed inside the
//!   interval, the interval gives no loss.
//!
//! Nothing here reads a clock or depends on the path's delay: the loss of an interval is
//! the packets put on the wire with counters above the first `settled` and up to the
//! second, less the growth of `count` (§7.3).

use std::collections::VecDeque;

use crate::pacer::Interval;

/// A `settled` that is not final is at least this old (§7.3): packets that were overtaken
/// get this long to arrive before they count as missing.
pub const SETTLE_MS: u64 = 250;
/// The receiver marks each lane's highest counter this often while it has traffic (§7.3:
/// at least every 50 ms). Not more often: K5P keeps [`MARKS`] marks a lane, and at this
/// rate they reach back 350 ms, past [`SETTLE_MS`].
pub const MARK_MS: u64 = 50;
/// The marks K5P keeps a lane (`k5p::lane::MARKS`), and so the times a [`MarkClock`]
/// keeps.
pub const MARKS: usize = 8;
/// A lane is reported only if something was accepted on it in this long (§7.3).
pub const ACTIVE_MS: u64 = 1_000;
/// The most runs of counters a [`Ledger`] keeps; beyond, the oldest are forgotten (an
/// interval that reaches below what is kept gives no loss).
pub const RUNS_MAX: usize = 4096;
/// The most changes of path a [`Ledger`] keeps.
pub const PATHS_MAX: usize = 64;

/// A mark as K5P's replay window gives it (`k5p::lane::Mark`; this crate depends on
/// nothing): a counter that was once the lane's highest, how many counters at or below
/// it have been accepted, and whether that count is final.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarkRead {
    /// The counter that was the highest when the mark was made.
    pub counter: u64,
    /// How many counters at or below it have been accepted: frozen when the window moved
    /// past it, else as it stands now.
    pub count: u64,
    /// Whether the window has moved past it.
    pub is_final: bool,
}

/// The receiver's clock for one lane's marks: when each was made, and when the lane last
/// accepted something. Fixed size; nothing allocates after it is made.
#[derive(Clone, Copy, Debug, Default)]
pub struct MarkClock {
    /// (counter, when it was first marked), oldest first; `len` of them.
    times: [(u64, u64); MARKS],
    len: usize,
    /// The total accepted at the last mark, and when it last grew.
    total: u64,
    grew_at: Option<u64>,
}

impl MarkClock {
    /// A clock with nothing yet.
    pub fn new() -> MarkClock {
        MarkClock::default()
    }

    /// The lane was marked at `now`: `marked` is what the mark returned (the highest
    /// counter, `None` if nothing was accepted yet) and `total` the count accepted in all.
    /// A mark at the counter of the last one keeps the first time (K5P adds no mark
    /// then): the counter was the highest from that moment on. Beyond [`MARKS`], the
    /// oldest goes, as in K5P.
    pub fn marked(&mut self, now: u64, marked: Option<u64>, total: u64) {
        if total != self.total || (self.grew_at.is_none() && total > 0) {
            self.total = total;
            self.grew_at = Some(now);
        }
        let Some(c) = marked else {
            return;
        };
        if self.len > 0 && self.times[self.len - 1].0 == c {
            return;
        }
        if self.len == MARKS {
            self.times.rotate_left(1);
            self.times[MARKS - 1] = (c, now);
        } else {
            self.times[self.len] = (c, now);
            self.len += 1;
        }
    }

    /// Whether something was accepted on the lane in the last [`ACTIVE_MS`], as far as
    /// the marks saw.
    pub fn active(&self, now: u64) -> bool {
        self.grew_at
            .is_some_and(|t| now.saturating_sub(t) <= ACTIVE_MS)
    }

    /// When the mark at `counter` was made, if this clock has it.
    pub fn made_at(&self, counter: u64) -> Option<u64> {
        self.times[..self.len]
            .iter()
            .find(|&&(c, _)| c == counter)
            .map(|&(_, t)| t)
    }

    /// The lane record of a report made at `now`, from the lane's marks (oldest first, as
    /// K5P gives them): (`settled`, `count`) of the newest mark that is final or was made
    /// at least [`SETTLE_MS`] ago. `None` if none is. A mark this clock has no time for
    /// counts only if it is final.
    pub fn settled(&self, now: u64, marks: &[Option<MarkRead>]) -> Option<(u64, u64)> {
        marks
            .iter()
            .rev()
            .flatten()
            .find(|m| {
                m.is_final
                    || self
                        .made_at(m.counter)
                        .is_some_and(|t| t <= now && now - t >= SETTLE_MS)
            })
            .map(|m| (m.counter, m.count))
    }
}

/// The sender's record of one lane of one session: the counters it put on the wire, as
/// runs, and where the path in use changed. See the module documentation.
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    /// Disjoint, non-adjacent runs of counters put on the wire, `(first, last)`, in order.
    runs: VecDeque<(u64, u64)>,
    /// Counters at or below this are forgotten.
    floor: Option<u64>,
    /// (the first counter sent on it, a path) at each change of the path in use, in
    /// counter order.
    paths: VecDeque<(u64, u64)>,
    /// The highest counter put on the wire.
    top: Option<u64>,
}

impl Ledger {
    /// A ledger with nothing on the wire yet.
    pub fn new() -> Ledger {
        Ledger::default()
    }

    /// Counter `c` was put on the wire. Twice (a copy during failover) counts once.
    pub fn mark(&mut self, c: u64) {
        if self.floor.is_some_and(|f| c <= f) {
            return;
        }
        self.top = Some(self.top.map_or(c, |t| t.max(c)));
        // The common case: next after the last run.
        if let Some(last) = self.runs.back_mut() {
            if c == last.1 + 1 {
                last.1 = c;
                return;
            }
            if c > last.1 + 1 {
                self.push_run(c);
                return;
            }
        } else {
            self.push_run(c);
            return;
        }
        // Out of order: find the first run that ends at or after c - 1.
        let i = self.runs.partition_point(|r| r.1 + 1 < c);
        let (lo, hi) = self.runs[i];
        if c >= lo && c <= hi {
            return;
        }
        if c + 1 == lo {
            self.runs[i].0 = c;
        } else if c == hi + 1 {
            self.runs[i].1 = c;
        } else {
            self.runs.insert(i, (c, c));
            self.trim();
            return;
        }
        // Merge with the next run if they now touch.
        if i + 1 < self.runs.len() && self.runs[i].1 + 1 == self.runs[i + 1].0 {
            self.runs[i].1 = self.runs[i + 1].1;
            self.runs.remove(i + 1);
        }
    }

    fn push_run(&mut self, c: u64) {
        self.runs.push_back((c, c));
        self.trim();
    }

    fn trim(&mut self) {
        while self.runs.len() > RUNS_MAX {
            if let Some((_, hi)) = self.runs.pop_front() {
                self.floor = Some(self.floor.map_or(hi, |f| f.max(hi)));
            }
        }
    }

    /// The path in use for packets from counter `c` on is `path` (the caller's name for
    /// it). Recorded only when it differs from the last.
    pub fn note_path(&mut self, c: u64, path: u64) {
        if self.paths.back().is_some_and(|&(_, p)| p == path) {
            return;
        }
        if self.paths.len() == PATHS_MAX {
            self.paths.pop_front();
        }
        self.paths.push_back((c, path));
    }

    /// The counter after the highest one put on the wire (0 if none was): no lane record
    /// can truthfully name a `settled` at or above it.
    pub fn next(&self) -> u64 {
        self.top.map_or(0, |t| t + 1)
    }

    /// How many packets went on the wire with counters above `lo` and up to `hi`. `None`
    /// if part of that range is forgotten.
    pub fn sent_between(&self, lo: u64, hi: u64) -> Option<u64> {
        if hi <= lo {
            return Some(0);
        }
        if self.floor.is_some_and(|f| lo < f) {
            return None;
        }
        let mut n = 0;
        let start = self.runs.partition_point(|r| r.1 <= lo);
        for &(a, b) in self.runs.iter().skip(start) {
            if a > hi {
                break;
            }
            let (a, b) = (a.max(lo + 1), b.min(hi));
            if b >= a {
                n += b - a + 1;
            }
        }
        Some(n)
    }

    /// The path in use for counter `c`, as far as the ledger knows it.
    pub fn path_at(&self, c: u64) -> Option<u64> {
        self.paths
            .iter()
            .rev()
            .find(|&&(from, _)| from <= c)
            .map(|&(_, p)| p)
    }

    /// Whether the path in use changed for a counter above `lo` and up to `hi`.
    pub fn path_changed(&self, lo: u64, hi: u64) -> bool {
        // The first change recorded is where the path began, not a change.
        self.paths.iter().skip(1).any(|&(c, _)| c > lo && c <= hi)
    }

    /// Forgets every counter at or below `c` (nothing below it will be asked about).
    pub fn forget_to(&mut self, c: u64) {
        while self.runs.front().is_some_and(|r| r.1 <= c) {
            self.runs.pop_front();
        }
        if let Some(r) = self.runs.front_mut()
            && r.0 <= c
        {
            r.0 = c + 1;
        }
        self.floor = Some(self.floor.map_or(c, |f| f.max(c)));
        // Keep the change in force at `c`, as the start.
        while self.paths.len() > 1 && self.paths[1].0 <= c {
            self.paths.pop_front();
        }
    }

    /// How many runs it keeps (a measure of its memory).
    pub fn runs(&self) -> usize {
        self.runs.len()
    }
}

/// What a [`Judge`] made of a lane record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The first record taken for the lane: a starting point, no interval.
    First,
    /// An interval for the pacer.
    Interval(Interval),
    /// Taken as the new starting point, with no loss: the path in use changed inside the
    /// interval, or the ledger no longer covers it.
    NoLoss,
    /// Ignored: `settled` below the last one taken (a late report).
    Stale,
    /// Ignored: `settled` at or above the sender's next counter.
    AheadOfSent,
    /// Ignored: `count` grew by more than was put on the wire in the range (or went
    /// down).
    MoreThanSent,
}

/// The sender's judge of one lane of one session. See the module documentation.
#[derive(Clone, Copy, Debug, Default)]
pub struct Judge {
    /// The last record taken: (`settled`, `count`).
    last: Option<(u64, u64)>,
}

impl Judge {
    /// A judge that has taken nothing.
    pub fn new() -> Judge {
        Judge::default()
    }

    /// The last record taken: (`settled`, `count`).
    pub fn last(&self) -> Option<(u64, u64)> {
        self.last
    }

    /// Takes a lane record (`settled`, `count`) against `ledger`. A record that is taken
    /// lets the ledger forget what lies at or below the previous `settled`.
    pub fn judge(&mut self, settled: u64, count: u64, ledger: &mut Ledger) -> Verdict {
        if self.last.is_some_and(|(s, _)| settled < s) {
            return Verdict::Stale;
        }
        if settled >= ledger.next() {
            return Verdict::AheadOfSent;
        }
        let Some((s0, c0)) = self.last else {
            self.last = Some((settled, count));
            return Verdict::First;
        };
        let Some(delivered) = count.checked_sub(c0) else {
            return Verdict::MoreThanSent;
        };
        let Some(sent) = ledger.sent_between(s0, settled) else {
            self.last = Some((settled, count));
            ledger.forget_to(s0);
            return Verdict::NoLoss;
        };
        if delivered > sent {
            return Verdict::MoreThanSent;
        }
        let changed = ledger.path_changed(s0, settled);
        self.last = Some((settled, count));
        ledger.forget_to(s0);
        if changed {
            Verdict::NoLoss
        } else {
            Verdict::Interval(Interval { sent, delivered })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ledger against a set kept beside it: marks in order, out of order and twice,
    /// ranges anywhere, and what is forgotten.
    #[test]
    fn the_ledger_counts_what_went_on_the_wire() {
        let mut l = Ledger::new();
        let mut set = std::collections::BTreeSet::new();
        let mut g: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = 0u64;
        for _ in 0..20_000 {
            g ^= g << 13;
            g ^= g >> 7;
            g ^= g << 17;
            let c = match g % 20 {
                // Skipped: reserved and unused, or a send that failed.
                0 => {
                    next += 1 + (g >> 8) % 5;
                    continue;
                }
                // Out of order (another lane's batch), or a copy.
                1 | 2 => next.saturating_sub((g >> 8) % 40),
                _ => {
                    next += 1;
                    next - 1
                }
            };
            l.mark(c);
            set.insert(c);
        }
        assert_eq!(l.next(), set.iter().max().unwrap() + 1);
        for (lo, hi) in [
            (0, 10),
            (5, 5),
            (100, 4000),
            (0, next),
            (17, 18),
            (9000, 9001),
        ] {
            let want = if hi > lo {
                set.range(lo + 1..=hi).count() as u64
            } else {
                0
            };
            assert_eq!(l.sent_between(lo, hi), Some(want), "({lo}, {hi}]");
        }
        l.forget_to(5000);
        assert_eq!(l.sent_between(4999, 6000), None);
        let want = set.range(5001..=6000).count() as u64;
        assert_eq!(l.sent_between(5000, 6000), Some(want));
        l.mark(10);
        assert_eq!(l.sent_between(5000, 6000), Some(want), "below the floor");
    }

    fn read(counter: u64, count: u64, is_final: bool) -> Option<MarkRead> {
        Some(MarkRead {
            counter,
            count,
            is_final,
        })
    }

    /// §7.3, draft 14: the newest mark that is final or at least 250 ms old.
    #[test]
    fn settled_is_the_newest_mark_final_or_250_ms_old() {
        let mut k = MarkClock::new();
        // Marks every 50 ms from 0 to 350 (eight), counters 10 a millisecond.
        for t in (0..=350).step_by(50) {
            k.marked(t, Some(t * 10), t * 10 + 1);
        }
        let marks: Vec<Option<MarkRead>> = (0..=350)
            .step_by(50)
            .map(|t| read(t * 10, t * 10 + 1, false))
            .collect();
        // At 400: the marks at 0..=150 are 250 ms old or more; the newest is 150's.
        assert_eq!(k.settled(400, &marks), Some((1500, 1501)));
        assert_eq!(k.settled(449, &marks), Some((1500, 1501)));
        assert_eq!(k.settled(450, &marks), Some((2000, 2001)));
        // A final mark is taken however new: the newest final one, or a newer one 250 ms
        // old if there is one.
        let mut fin = marks.clone();
        fin[6] = read(3000, 2990, true);
        assert_eq!(k.settled(400, &fin), Some((3000, 2990)));
        // Too soon after the first mark, unless it is final.
        let mut k = MarkClock::new();
        k.marked(0, Some(1), 2);
        assert_eq!(k.settled(249, &[read(1, 2, false)]), None);
        assert_eq!(k.settled(250, &[read(1, 2, false)]), Some((1, 2)));
        assert_eq!(k.settled(10, &[read(1, 2, true)]), Some((1, 2)));
        // A mark this clock never timed counts only if final.
        assert_eq!(k.settled(1000, &[read(7, 8, false)]), None);
        assert_eq!(k.settled(1000, &[read(7, 8, true)]), Some((7, 8)));
        assert!(k.active(1000) && !k.active(1001));
    }

    /// A slow lane: the same highest marked again keeps its first time, so it settles
    /// 250 ms after it was first the highest; beyond eight marks the oldest goes.
    #[test]
    fn a_repeated_mark_keeps_its_first_time_and_eight_are_kept() {
        let mut k = MarkClock::new();
        k.marked(0, Some(5), 6);
        for t in (50..=300).step_by(50) {
            k.marked(t, Some(5), 6);
        }
        assert_eq!(k.made_at(5), Some(0));
        assert_eq!(k.settled(260, &[read(5, 6, false)]), Some((5, 6)));
        assert!(k.active(1000) && !k.active(1001), "nothing grew after 0");
        for (i, t) in (400..800).step_by(50).enumerate() {
            k.marked(t, Some(6 + i as u64), 7 + i as u64);
        }
        assert_eq!(k.made_at(5), None, "the oldest went");
        assert_eq!(k.made_at(6), Some(400));
        assert_eq!(k.made_at(13), Some(750));
        k.marked(800, None, 0);
        assert_eq!(k.made_at(13), Some(750), "nothing accepted: no mark");
    }

    /// Each rule of the judge: the first record, an interval, the three ignored kinds
    /// (stale, ahead of what was sent, more than was sent), a path change, a forgotten
    /// range.
    #[test]
    fn the_judge_takes_and_ignores_as_section_7_3_says() {
        let mut l = Ledger::new();
        for c in 0..=1000 {
            if c != 500 {
                l.mark(c);
            }
        }
        l.note_path(0, 1);
        let mut j = Judge::new();
        assert_eq!(j.judge(1001, 900, &mut l), Verdict::AheadOfSent);
        assert_eq!(j.judge(100, 101, &mut l), Verdict::First);
        // 101..=600 holds 499 on the wire (500 never went); 495 delivered.
        assert_eq!(
            j.judge(600, 596, &mut l),
            Verdict::Interval(Interval {
                sent: 499,
                delivered: 495
            })
        );
        assert_eq!(j.judge(599, 596, &mut l), Verdict::Stale);
        assert_eq!(j.judge(700, 697, &mut l), Verdict::MoreThanSent);
        assert_eq!(j.judge(700, 595, &mut l), Verdict::MoreThanSent);
        assert_eq!(j.last(), Some((600, 596)), "nothing ignored was taken");
        assert_eq!(
            j.judge(600, 596, &mut l),
            Verdict::Interval(Interval::default())
        );
        l.note_path(800, 2);
        assert_eq!((l.path_at(799), l.path_at(800)), (Some(1), Some(2)));
        assert_eq!(j.judge(900, 896, &mut l), Verdict::NoLoss);
        assert_eq!(
            j.judge(1000, 996, &mut l),
            Verdict::Interval(Interval {
                sent: 100,
                delivered: 100
            })
        );
    }
}
