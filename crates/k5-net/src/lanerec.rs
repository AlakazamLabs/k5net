//! Lane records in the data loop (`spec/k5p-paths-v1.md` §7.3, draft 14): the receiver
//! adds them to each `REPORT` it sends, and the sender takes them against what it put
//! on the wire, by counter, for its pacers. The rules themselves are
//! `k5net_traffic::evidence`'s; this is where the loop keeps them.
//!
//! - **What was put on the wire.** Every transport packet a socket took is marked in the
//!   [`Ledgers`] by (this machine's index of its session, its lane, its counter): IP
//!   packets from the batch once the socket took them (`TxBatch::is_sent`), and every
//!   datagram sent on its own (a probe, a control frame, an empty packet, a failover
//!   copy, a held packet), its counter read from its clear header. Relayed sends are
//!   marked the same way, the header read behind the envelope's (relay §1). A counter whose send
//!   failed here is not marked, nor one that was never sent. The ledgers are shared by
//!   every lane (two lanes may seal on one K5P lane), under a lock of their own taken
//!   once a batch.
//! - **The far side's `settled`.** Each receiving lane of a normal session is marked
//!   every [`MARK_MS`] while packets come in (K5P's `Endpoint::mark`: the lane's highest
//!   counter, whose count K5P's replay window freezes when it moves past it), and
//!   [`Clocks`] keeps when each mark was made, K5P reading no clock. When a `REPORT` is
//!   made, each lane record is the newest of the lane's marks (`Endpoint::marks`) that is
//!   final or was made at least 250 ms ago, with that mark's count (draft 14). So a lane
//!   of any speed has a record: a slow one by the 250 ms, a fast one by the window.

use std::collections::HashMap;

use k5net_path::wire::LaneRecord;
use k5net_traffic::evidence::{Judge, Ledger, MARK_MS, MarkClock, MarkRead, Verdict};

/// A ledger, its judge and its samples are forgotten this long after their session last
/// had anything (K5P's `REJECT_AFTER` is 180 s).
pub const IDLE_MS: u64 = 200_000;

/// The transport packet type byte (K5P §6).
const TRANSPORT: u8 = 0x06;

/// One transport packet put on the wire, or to be: its session (this machine's index),
/// its lane and counter, and the path in use it went on (none for a packet that is not
/// data: a probe or a control frame says nothing of the path in use).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mark {
    /// This machine's index of the session.
    pub session: u32,
    /// The K5P lane.
    pub lane: u8,
    /// The counter.
    pub counter: u64,
    /// The path in use, for data.
    pub path: Option<u32>,
}

impl Mark {
    /// The mark of a sealed transport packet of `session`, read from its clear header,
    /// behind a relay envelope's header if `bytes` begins with one (relay §1: the same
    /// packet, 10 bytes more); `None` if `bytes` is not one.
    pub fn of(session: u32, bytes: &[u8]) -> Option<Mark> {
        use k5net_relay::envelope::{HEADER, TYPE};
        let bytes = match bytes.first() {
            Some(&TYPE) if bytes.len() >= HEADER => &bytes[HEADER..],
            _ => bytes,
        };
        if bytes.len() < 32 || bytes[0] != TRANSPORT {
            return None;
        }
        let mut c = [0u8; 8];
        c.copy_from_slice(&bytes[8..16]);
        Some(Mark {
            session,
            lane: bytes[2],
            counter: u64::from_le_bytes(c),
            path: None,
        })
    }
}

struct Sent {
    ledger: Ledger,
    judge: Judge,
    last_ms: u64,
}

/// The sender's side, for every session and lane: what was put on the wire, and the last
/// lane record taken. See the module documentation.
#[derive(Default)]
pub struct Ledgers {
    map: HashMap<(u32, u8), Sent>,
}

/// What came of a lane record at the sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taken {
    /// The judge's verdict.
    pub verdict: Verdict,
    /// The path in use for the record's `settled`, if the ledger knows it.
    pub path: Option<u32>,
}

impl Ledgers {
    /// Ledgers with nothing yet.
    pub fn new() -> Ledgers {
        Ledgers::default()
    }

    /// Packets put on the wire at `now_ms`.
    pub fn mark(&mut self, marks: &[Mark], now_ms: u64) {
        let mut i = 0;
        while i < marks.len() {
            let key = (marks[i].session, marks[i].lane);
            let e = self.map.entry(key).or_insert_with(|| Sent {
                ledger: Ledger::new(),
                judge: Judge::new(),
                last_ms: now_ms,
            });
            e.last_ms = now_ms;
            while let Some(m) = marks.get(i).filter(|m| (m.session, m.lane) == key) {
                if let Some(p) = m.path {
                    e.ledger.note_path(m.counter, u64::from(p));
                }
                e.ledger.mark(m.counter);
                i += 1;
            }
        }
    }

    /// A lane record of the far side, for lane `lane` of session `session`. A session or
    /// lane on which nothing was put on the wire has no ledger: the record says more than
    /// can be true.
    pub fn take(&mut self, session: u32, lane: u8, settled: u64, count: u64) -> Taken {
        let Some(e) = self.map.get_mut(&(session, lane)) else {
            return Taken {
                verdict: Verdict::AheadOfSent,
                path: None,
            };
        };
        let verdict = e.judge.judge(settled, count, &mut e.ledger);
        let path = e.ledger.path_at(settled).map(|p| p as u32);
        Taken { verdict, path }
    }

    /// Forgets what has had nothing for [`IDLE_MS`].
    pub fn expire(&mut self, now_ms: u64) {
        self.map
            .retain(|_, e| now_ms.saturating_sub(e.last_ms) < IDLE_MS);
    }

    /// Forgets every lane of `session`, whose keys were erased: no lane record of it can
    /// come any more. (Kept for [`IDLE_MS`] instead, a burst of short sessions held a
    /// ledger each for 200 s: the soak test saw over 1,400.)
    pub fn forget(&mut self, session: u32) {
        self.map.retain(|k, _| k.0 != session);
    }

    /// How many (session, lane) it keeps.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True if it keeps nothing.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// The receiver's side: the clock of the marks of each receiving lane of each normal
/// session.
#[derive(Default)]
pub struct Clocks {
    map: HashMap<(u32, u8), (MarkClock, u64)>,
    next_ms: u64,
}

impl Clocks {
    /// Clocks with nothing yet.
    pub fn new() -> Clocks {
        Clocks::default()
    }

    /// Whether the lanes are due to be marked at `now_ms` (every [`MARK_MS`]).
    pub fn due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_ms
    }

    /// Marking is done for `now_ms`.
    pub fn marked_all(&mut self, now_ms: u64) {
        self.next_ms = now_ms + MARK_MS;
    }

    /// Lane `lane` of session `session` was marked at `now_ms`: the mark gave `marked`
    /// (the highest, `None` if nothing was accepted) and the lane had accepted `total`.
    pub fn marked(&mut self, session: u32, lane: u8, marked: Option<u64>, total: u64, now_ms: u64) {
        let e = self
            .map
            .entry((session, lane))
            .or_insert_with(|| (MarkClock::new(), now_ms));
        e.0.marked(now_ms, marked, total);
        e.1 = now_ms;
    }

    /// The lane record (`settled`, `count`) of lane `lane` of session `session` for a
    /// report made at `now_ms`, from the lane's marks as K5P gives them: `None` if the
    /// lane had nothing accepted in the last second, or no mark is final or 250 ms old.
    pub fn settled(
        &self,
        session: u32,
        lane: u8,
        marks: &[Option<k5p::lane::Mark>],
        now_ms: u64,
    ) -> Option<(u64, u64)> {
        let (c, _) = self.map.get(&(session, lane))?;
        if !c.active(now_ms) {
            return None;
        }
        let mut reads = [None; k5p::lane::MARKS];
        for (r, m) in reads.iter_mut().zip(marks.iter()) {
            *r = m.map(|m| MarkRead {
                counter: m.counter,
                count: m.count,
                is_final: m.is_final,
            });
        }
        c.settled(now_ms, &reads[..marks.len().min(k5p::lane::MARKS)])
    }

    /// Forgets what has had nothing for [`IDLE_MS`].
    pub fn expire(&mut self, now_ms: u64) {
        self.map.retain(|_, e| now_ms.saturating_sub(e.1) < IDLE_MS);
    }

    /// Forgets every receiving lane of `session`, whose keys were erased.
    pub fn forget(&mut self, session: u32) {
        self.map.retain(|k, _| k.0 != session);
    }

    /// How many (session, lane) it keeps.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// True if it keeps nothing.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// A `REPORT` body with `lanes` added after its tag records; `None` if `body` does not
/// parse (the path manager made it, so it always does) or the records don't fit.
pub fn with_lanes(body: &[u8], lanes: Vec<LaneRecord>) -> Option<Vec<u8>> {
    let mut r = k5net_path::wire::Report::parse(body).ok()?;
    r.lanes = lanes;
    r.to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_is_read_from_the_clear_header() {
        let mut p = vec![0u8; 48];
        p[0] = TRANSPORT;
        p[2] = 3;
        p[8..16].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(
            Mark::of(9, &p),
            Some(Mark {
                session: 9,
                lane: 3,
                counter: 0x0102_0304_0506_0708,
                path: None
            })
        );
        // The same packet in a relay envelope (relay §1): read behind its header.
        let e = k5net_relay::envelope::wrap(k5net_relay::envelope::PathId([7; 8]), &p);
        assert_eq!(e.len(), 58);
        assert_eq!(Mark::of(9, &e), Mark::of(9, &p));
        assert_eq!(
            Mark::of(9, &e[..41]),
            None,
            "an envelope with too short a packet"
        );
        p[0] = 1;
        assert_eq!(Mark::of(9, &p), None, "a handshake message");
        let e = k5net_relay::envelope::wrap(k5net_relay::envelope::PathId([7; 8]), &p);
        assert_eq!(Mark::of(9, &e), None, "a handshake message in an envelope");
        assert_eq!(Mark::of(9, &[TRANSPORT; 31]), None, "too short");
    }

    #[test]
    fn an_erased_session_is_forgotten_at_once() {
        let mut l = Ledgers::new();
        let m = |session, lane| Mark {
            session,
            lane,
            counter: 1,
            path: None,
        };
        l.mark(&[m(1, 0), m(1, 1), m(2, 0)], 10);
        assert_eq!(l.len(), 3);
        l.forget(1);
        assert_eq!(l.len(), 1, "both lanes of session 1 gone, session 2's kept");
        assert_eq!(l.take(1, 0, 1, 1).verdict, Verdict::AheadOfSent);
        let mut c = Clocks::new();
        c.marked(1, 0, Some(1), 1, 10);
        c.marked(2, 0, Some(1), 1, 10);
        c.forget(1);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn ledgers_keep_each_session_and_lane_apart_and_forget_the_idle() {
        let mut l = Ledgers::new();
        let m = |session, lane, counter| Mark {
            session,
            lane,
            counter,
            path: Some(1),
        };
        let marks: Vec<Mark> = (0..100)
            .map(|c| m(1, 0, c))
            .chain((0..50).map(|c| m(2, 0, c)))
            .collect();
        l.mark(&marks, 0);
        assert_eq!(l.take(1, 0, 10, 11).verdict, Verdict::First);
        assert_eq!(l.take(2, 0, 60, 11).verdict, Verdict::AheadOfSent);
        assert_eq!(
            l.take(1, 1, 0, 0).verdict,
            Verdict::AheadOfSent,
            "no ledger"
        );
        let t = l.take(1, 0, 99, 100);
        assert_eq!(t.path, Some(1));
        assert!(matches!(t.verdict, Verdict::Interval(i) if i.sent == 89 && i.delivered == 89));
        l.expire(IDLE_MS - 1);
        assert_eq!(l.len(), 2);
        l.expire(IDLE_MS);
        assert!(l.is_empty());
    }
}
