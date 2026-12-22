//! The whole-stack soak's sampler of the paths a pair's data goes on, and its rule for
//! when a reorder is explained (`tests/soak_stack.rs`, the reorder invariant), kept apart
//! so that `tests/soak_sampler.rs` can drive them with samples made by hand.
//!
//! Every 100 ms the soak gives [`PathWatch::look`] what each member's data loop shows of
//! its paths to each peer: the path its data last went on and every path of the pair
//! table. A sample disturbs the pair (an interval that explains a reorder within
//! [`DISTURBED_MS`] after it, and up to [`SEEN_LATE_MS`] before it) when:
//!
//! - the KIND of the path in use changed (direct or relayed, or none);
//! - one lane's path in use changed and kept its kind (another hub's relayed path,
//!   another direct path);
//! - the path in use is Suspect while another path of the pair table is Validated: Paths
//!   §5 then copies the data onto that path as well, and the spec allows a reorder there
//!   for as long as it lasts.
//!
//! It also keeps the pair's path events (each of those, a path in use Suspect with no
//! other to copy on, a path demoted by the loss rule and its end) with their times, so
//! the soak can print them for the 5 s before a reorder it judges.
//!
//! And [`in_write_order`]: what the soak's stand-in kernel drains from a machine's
//! queues, queue after queue, is judged in the order the lanes wrote it.

#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};

use k5net_path::{State, Via};

/// A reorder within a flow is explained this long after a disturbance of its pair.
pub const DISTURBED_MS: u64 = 3_000;
/// A path change is seen up to a sample (100 ms) and a turn late: a reorder this long
/// before it is explained by it too.
pub const SEEN_LATE_MS: u64 = 1_000;
/// The path events printed beside a reorder: those of the pair this long before it.
pub const EVENTS_BEFORE_MS: u64 = 5_000;
/// Events are kept this long, and at most this many.
const EVENTS_KEEP_MS: u64 = 70_000;
const EVENTS_MAX: usize = 4_000;

/// One path of a pair table as a sample shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    /// Its lane.
    pub lane: u8,
    /// Where it goes.
    pub via: Via,
    /// Its state.
    pub state: State,
    /// Demoted by the loss rule (Paths §5).
    pub demoted: bool,
}

/// What one machine's data loop shows of its paths to one peer at one sample.
pub struct Look<'a> {
    /// The machine, by the soak's number.
    pub from: usize,
    /// The peer.
    pub to: usize,
    /// The pair's number.
    pub pair: usize,
    /// The path its data to the peer last went on, if any.
    pub in_use: Option<Seen>,
    /// Every path of the pair table.
    pub paths: &'a [Seen],
}

/// The sampler's memory.
#[derive(Default)]
pub struct PathWatch {
    kind: HashMap<(usize, usize), Option<bool>>,
    lane_path: HashMap<(usize, usize, u8), Via>,
    copying: HashMap<(usize, usize), bool>,
    alone: HashMap<(usize, usize), bool>,
    demoted: HashMap<(usize, usize), Vec<Via>>,
    /// (when, pair, what), oldest first.
    events: VecDeque<(u64, usize, String)>,
    /// Changes of the kind of the path in use.
    pub kind_changes: u64,
    /// Changes of one lane's path in use that kept its kind.
    pub via_changes: u64,
    /// Failover copies begun (a path in use Suspect with another Validated).
    pub copies: u64,
}

fn direct(v: &Via) -> bool {
    matches!(v, Via::Direct { .. })
}

impl PathWatch {
    /// Nothing seen yet.
    pub fn new() -> PathWatch {
        PathWatch::default()
    }

    /// Machine `m` is a new process: what was seen of its paths is forgotten.
    pub fn forget(&mut self, m: usize) {
        self.kind.retain(|k, _| k.0 != m);
        self.lane_path.retain(|k, _| k.0 != m);
        self.copying.retain(|k, _| k.0 != m);
        self.alone.retain(|k, _| k.0 != m);
        self.demoted.retain(|k, _| k.0 != m);
    }

    fn event(&mut self, now: u64, pair: usize, what: String) {
        self.events.push_back((now, pair, what));
        while self.events.len() > EVENTS_MAX
            || self
                .events
                .front()
                .is_some_and(|(t, _, _)| t + EVENTS_KEEP_MS < now)
        {
            self.events.pop_front();
        }
    }

    /// One sample at `now`; `names` names the soak's machines. Returns the intervals it
    /// disturbs the pair for (none if nothing changed).
    pub fn look(&mut self, now: u64, l: &Look<'_>, names: &[&str]) -> Vec<(u64, u64)> {
        let who = format!("{}->{}", names[l.from], names[l.to]);
        let key = (l.from, l.to);
        let mut out = Vec::new();
        let seen = (now.saturating_sub(SEEN_LATE_MS), now);
        // The kind of the path in use.
        let cur = l.in_use.map(|v| direct(&v.via));
        let before = self.kind.insert(key, cur);
        if let Some(b) = before
            && b != cur
        {
            self.kind_changes += 1;
            self.event(
                now,
                l.pair,
                format!("{who} the path in use changed kind (direct?) {b:?} -> {cur:?}"),
            );
            out.push(seen);
        }
        if let Some(v) = l.in_use {
            // One lane's path in use, of the same kind.
            let was = self.lane_path.insert((l.from, l.to, v.lane), v.via);
            if let Some(w) = was
                && w != v.via
                && direct(&w) == direct(&v.via)
            {
                self.via_changes += 1;
                self.event(
                    now,
                    l.pair,
                    format!("{who} lane {} path in use {w:?} -> {:?}", v.lane, v.via),
                );
                out.push(seen);
            }
            // A failover copy (Paths §5): the path in use Suspect, another Validated.
            let suspect = v.state == State::Suspect;
            let other = l
                .paths
                .iter()
                .any(|p| p.via != v.via && p.state == State::Validated);
            let copying = suspect && other;
            let was_copying = self.copying.insert(key, copying).unwrap_or(false);
            if copying {
                if !was_copying {
                    self.copies += 1;
                    self.event(
                        now,
                        l.pair,
                        format!(
                            "{who} the path in use {:?} (lane {}) is Suspect: a failover copy on another Validated path",
                            v.via, v.lane
                        ),
                    );
                }
                out.push(seen);
            } else if was_copying {
                self.event(now, l.pair, format!("{who} the failover copy ended"));
            }
            let alone = suspect && !other;
            let was_alone = self.alone.insert(key, alone).unwrap_or(false);
            if alone && !was_alone {
                self.event(
                    now,
                    l.pair,
                    format!(
                        "{who} the path in use {:?} (lane {}) is Suspect, no other path Validated",
                        v.via, v.lane
                    ),
                );
            }
        } else {
            self.copying.insert(key, false);
            self.alone.insert(key, false);
        }
        // Demotions by the loss rule, as they begin and end.
        let now_demoted: Vec<Via> = l
            .paths
            .iter()
            .filter(|p| p.demoted)
            .map(|p| p.via)
            .collect();
        let was = self
            .demoted
            .insert(key, now_demoted.clone())
            .unwrap_or_default();
        for v in now_demoted.iter().filter(|v| !was.contains(v)) {
            self.event(
                now,
                l.pair,
                format!("{who} path {v:?} demoted (the loss rule)"),
            );
        }
        for v in was.iter().filter(|v| !now_demoted.contains(v)) {
            self.event(now, l.pair, format!("{who} path {v:?} no longer demoted"));
        }
        out
    }

    /// The pair's events in the [`EVENTS_BEFORE_MS`] before `at` (and up to
    /// [`SEEN_LATE_MS`] after it, as a change is seen that late), as "ms: what".
    pub fn events_before(&self, pair: usize, at: u64) -> Vec<String> {
        self.events
            .iter()
            .filter(|(t, p, _)| {
                *p == pair && *t + EVENTS_BEFORE_MS >= at && *t <= at + SEEN_LATE_MS
            })
            .map(|(t, _, w)| format!("{t} ms: {w}"))
            .collect()
    }
}

/// Whether a reorder at `at` is explained by one of the pair's disturbances: it began at
/// most [`SEEN_LATE_MS`] after `at`, and `at` is at most [`DISTURBED_MS`] after it ended.
pub fn explained(disturbed: &[(u64, u64)], at: u64) -> bool {
    disturbed
        .iter()
        .any(|(s, e)| at + SEEN_LATE_MS >= *s && at <= e.saturating_add(DISTURBED_MS))
}

/// One packet as a machine's stand-in kernel drained it from a queue of its interface: the
/// order of its write among every write to that interface (the soak's count, taken under
/// the lock the write and the draining share), the queue, its flow and number (`None`
/// for a packet that is no soak flow's), and its bytes.
pub struct Drained {
    /// The order of its write.
    pub order: u64,
    /// The queue it was drained from (the lane that wrote it).
    pub queue: usize,
    /// Its flow and number, if it is a soak flow's.
    pub flow: Option<(u32, u64)>,
    /// The packet.
    pub bytes: Vec<u8>,
}

/// Puts what one turn drained from a machine's queues, one queue after the other, back
/// in the order its lanes wrote it: the queues are one interface, and a kernel takes each
/// write as it is made, so what a lane wrote before another lane's write comes first. The
/// count it returns: the packets of a flow that the draining alone had put behind a later
/// number of the same flow (out of order as drained, and not as written).
pub fn in_write_order(got: &mut [Drained]) -> u64 {
    fn behind(got: &[Drained]) -> u64 {
        let mut highest: HashMap<u32, u64> = HashMap::new();
        let mut n = 0;
        for (f, s) in got.iter().filter_map(|d| d.flow) {
            let h = highest.entry(f).or_insert(s);
            if s < *h {
                n += 1;
            } else {
                *h = s;
            }
        }
        n
    }
    let as_drained = behind(got);
    got.sort_by_key(|d| d.order);
    as_drained.saturating_sub(behind(got))
}
