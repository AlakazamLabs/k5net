//! The hub's side (`spec/k5p-relay-v1.md` §2-§7): the path table, `RELAY_OPEN`'s steps, the
//! forwarding rule with its source check and limits, and when path sets die.
//!
//! Plain state, no I/O. What the hub knows of its sessions, the roster and the policy it
//! is asked through [`HubView`]; what it would send comes back as frames for a peer, which
//! the daemon sends on that peer's CURRENT normal session (§3). The forwarding rule is
//! [`Hub::forward`]; its decision carries a [`Ticket`] that is checked again when the
//! lane's batch is flushed ([`Hub::alive`], §4 step 7).

use std::collections::{BTreeMap, HashMap};

use crate::bucket::{self, Bucket};
use crate::envelope::{self, PathId};
use crate::frames::{Code, Frame, LaneIds, MAX_LANES, PeerId, SetNo};
use crate::size;

/// Randomness for path ids and the process's 4 bytes of `set_no` (the operating system's
/// in the daemon).
pub trait Random {
    /// Fills `buf`.
    fn fill(&mut self, buf: &mut [u8]);
}

/// What the hub asks of its sessions, its working state and the policy.
pub trait HubView {
    /// `admit(peer)` is yes in the hub's working state and `peer` is a member (not a hub,
    /// not suspended, not removed, not on the carried-removal list).
    fn admitted_member(&self, peer: &PeerId) -> bool;
    /// `may_talk(a, b)` (`k5net-policy-v1.md` §1).
    fn may_talk(&self, a: &PeerId, b: &PeerId) -> bool;
    /// If `peer` has a normal session with this hub (its current one, or a previous one
    /// still alive, §3), the lanes of its CURRENT normal session.
    fn normal_lanes(&self, peer: &PeerId) -> Option<u8>;
    /// True if `peer` has a session of any kind with this hub (§7's 30-second row).
    fn any_session(&self, peer: &PeerId) -> bool;
    /// The size the hub has confirmed on its path toward `peer` (Paths §8; 1232 until its
    /// probes are answered). Used for the hub's figure (§5).
    fn confirmed_size(&self, peer: &PeerId) -> u16;
}

/// The hub's settings (§6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Path sets a peer may hold at this hub (default 1,024).
    pub per_peer: usize,
    /// Path sets in all (default 65,536).
    pub total: usize,
    /// Each set's bucket, per direction, in bytes a second (default 100 Mbit/s).
    pub rate: u64,
    /// Its depth in bytes (default 2 MB).
    pub depth: u64,
    /// The link's rate in bits a second (`link-rate`, default 1 Gbit/s): the send queue
    /// holds at most 1 ms of it, served by sending peer in turn (§6, [`crate::fair`]).
    pub link_rate: u64,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            per_peer: 1024,
            total: 65_536,
            rate: bucket::DEFAULT_RATE,
            depth: bucket::DEFAULT_DEPTH,
            link_rate: crate::fair::DEFAULT_LINK_RATE,
        }
    }
}

/// How long a peer may have no session of any kind before its sets die (§7).
pub const NO_SESSION_MS: u64 = 30_000;
/// How long a set may forward nothing before it dies (§7).
pub const IDLE_MS: u64 = 300_000;
/// At most one repeated grant per set per this many milliseconds (§3 step 5).
pub const REGRANT_MS: u64 = 1_000;

/// Why a datagram was not forwarded (§4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drop {
    /// Step 1: not an envelope, shorter than 26 bytes, or `sub` not 0.
    Malformed,
    /// Step 2: no such path id.
    UnknownId,
    /// Step 3: the source is on no Validated or Suspect path of the sender (counted).
    Source,
    /// Step 4: over the set's bucket (counted).
    Limit,
    /// Step 5: longer than the hub forwards toward the receiver (counted).
    TooLong,
    /// Step 6: the hub has no Validated or Suspect path to the receiver (counted).
    NoPath,
}

/// What a forwarded datagram carries until its batch is sent (§4 step 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    pair: (PeerId, PeerId),
    set_no: SetNo,
}

/// A datagram to send on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forward {
    /// The sending peer (the hub's fair share serves sending peers in turn, §6).
    pub from: PeerId,
    /// The receiving peer.
    pub to: PeerId,
    /// The lane the id names: the hub sends on its own path choice for that lane of its
    /// session with `to`, lane 0's if it has none (§4 step 6).
    pub lane: u8,
    /// Longer than the confirmed size toward `to`: "don't fragment" clear (IPv4), or
    /// fragmented at the source (IPv6).
    pub fragment: bool,
    /// Checked again at the flush.
    pub ticket: Ticket,
}

/// Counted per path set, for status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetCounters {
    /// Datagrams forwarded.
    pub forwarded: u64,
    /// Bytes forwarded.
    pub bytes: u64,
    /// Step 3's failures.
    pub source: u64,
    /// Step 4's.
    pub limit: u64,
    /// Step 5's.
    pub too_long: u64,
    /// Step 6's.
    pub no_path: u64,
}

/// One live set as the status shows it ([`Hub::set_list`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetView {
    /// The pair, the smaller `peer_id` first.
    pub lo: PeerId,
    /// The other.
    pub hi: PeerId,
    /// Its lanes.
    pub lanes: u8,
    /// Its number.
    pub set_no: SetNo,
    /// Its counters.
    pub counters: SetCounters,
    /// Its bucket's depth: `relay-depth`, unless that is below one datagram of the set's
    /// own largest size (§6: `max(figure + 10, 1322)`).
    pub depth: u64,
}

/// Counted for the whole hub.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Datagrams that failed step 1.
    pub malformed: u64,
    /// Datagrams with no such path id.
    pub unknown_id: u64,
    /// Relay frames dropped: not on a normal session, from a peer not admitted, or a frame
    /// a hub never takes (a grant, a refusal, a size).
    pub frames_dropped: u64,
    /// Opens refused, by code 1 to 4.
    pub refused: [u64; 4],
    /// Sets made.
    pub made: u64,
    /// Sets deleted.
    pub deleted: u64,
}

struct Set {
    lo: PeerId,
    hi: PeerId,
    lanes: u8,
    set_no: SetNo,
    /// Ids from `lo` to `hi`, per lane; then from `hi` to `lo`.
    lo_hi: [PathId; MAX_LANES],
    hi_lo: [PathId; MAX_LANES],
    last_forward_ms: u64,
    last_regrant_ms: Option<u64>,
    /// The buckets, `lo` to `hi` and back.
    buckets: [Bucket; 2],
    size: u16,
    counters: SetCounters,
}

impl Set {
    fn other(&self, p: &PeerId) -> PeerId {
        if *p == self.lo { self.hi } else { self.lo }
    }

    /// The grant to `to`, with `req`.
    fn grant(&self, to: &PeerId, req: u32) -> Frame {
        let mut ids = [LaneIds {
            send_id: PathId([0; 8]),
            recv_id: PathId([0; 8]),
        }; MAX_LANES];
        let (send, recv) = if *to == self.lo {
            (&self.lo_hi, &self.hi_lo)
        } else {
            (&self.hi_lo, &self.lo_hi)
        };
        for (l, x) in ids.iter_mut().enumerate().take(usize::from(self.lanes)) {
            x.send_id = send[l];
            x.recv_id = recv[l];
        }
        Frame::Grant {
            req,
            peer: self.other(to),
            lanes: self.lanes,
            size: self.size,
            set_no: self.set_no,
            ids,
        }
    }
}

/// The depth of a set's bucket whose figure is `size`, `relay-depth` being `setting`:
/// `max(setting, figure + 10, 1322)` (§6).
fn set_depth(setting: u64, size: u16) -> u64 {
    let datagram =
        (u64::from(size) + crate::envelope::HEADER as u64).max(u64::from(size::FORWARD_FLOOR));
    setting.max(datagram)
}

fn pair(a: &PeerId, b: &PeerId) -> (PeerId, PeerId) {
    if a <= b { (*a, *b) } else { (*b, *a) }
}

/// The hub's relay state.
pub struct Hub {
    cfg: Config,
    /// The 4 random bytes of this process's `set_no`s (§2).
    process: [u8; 4],
    /// The counter the next set takes; `None` once the last value, 2^32 − 1, was used:
    /// new process bytes are drawn before the next set (§2, draft 6).
    next: Option<u32>,
    sets: HashMap<(PeerId, PeerId), Set>,
    /// Every live id: its set, whether it runs `lo` to `hi`, and its lane.
    ids: HashMap<PathId, ((PeerId, PeerId), bool, u8)>,
    held: HashMap<PeerId, usize>,
    /// When each peer that has a set was first seen with no session of any kind.
    no_session: HashMap<PeerId, u64>,
    /// How many live sets have each size (the hub's figure, §5): the largest is what the
    /// link's queue must hold (§6).
    sizes: BTreeMap<u16, usize>,
    counters: Counters,
}

impl Hub {
    /// A hub process's table: empty, with the 4 bytes of this process's `set_no`s drawn.
    /// Its first set's counter is 1.
    pub fn new(cfg: Config, rng: &mut dyn Random) -> Hub {
        Hub::with_first_counter(cfg, rng, 1)
    }

    /// As [`new`](Self::new), with the counter's first value chosen: §2 leaves it to the
    /// hub (the vectors' hub starts at `0x44444444`, §9).
    pub fn with_first_counter(cfg: Config, rng: &mut dyn Random, first: u32) -> Hub {
        let mut process = [0u8; 4];
        rng.fill(&mut process);
        Hub {
            cfg,
            process,
            next: Some(first),
            sets: HashMap::new(),
            ids: HashMap::new(),
            held: HashMap::new(),
            no_session: HashMap::new(),
            sizes: BTreeMap::new(),
            counters: Counters::default(),
        }
    }

    /// The hub's counters.
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// Its settings (§6).
    pub fn config(&self) -> Config {
        self.cfg
    }

    /// The number of live path sets.
    pub fn sets(&self) -> usize {
        self.sets.len()
    }

    /// A set's counters, by its pair.
    pub fn set_counters(&self, a: &PeerId, b: &PeerId) -> Option<SetCounters> {
        self.sets.get(&pair(a, b)).map(|s| s.counters)
    }

    /// Every live set, for status (§4: counted per path set): its pair (the smaller
    /// `peer_id` first), lanes, number and counters, by pair.
    pub fn set_list(&self) -> Vec<SetView> {
        let mut v: Vec<SetView> = self
            .sets
            .values()
            .map(|s| SetView {
                lo: s.lo,
                hi: s.hi,
                lanes: s.lanes,
                set_no: s.set_no,
                counters: s.counters,
                depth: s.buckets[0].depth(),
            })
            .collect();
        v.sort_by_key(|s| (s.lo, s.hi));
        v
    }

    /// The largest datagram the hub forwards on its sets now: the largest set's size (the
    /// hub's figure, §5) and the envelope's 10 bytes; with no set, the floor's (§6's queue
    /// is never shorter than one of these, draft 23).
    pub fn largest_forwarded(&self) -> u64 {
        let size = self
            .sizes
            .keys()
            .next_back()
            .copied()
            .unwrap_or(size::FLOOR);
        u64::from(size) + crate::envelope::HEADER as u64
    }

    /// The depth of a set's bucket whose figure is `size`: the setting, unless that is
    /// below one datagram of the largest size the hub forwards on that set (§5: no limit
    /// of a hub may be below its figure; §6: `max(figure + 10, 1322)`, 1322 being step
    /// 5's floor).
    pub fn depth_for(&self, size: u16) -> u64 {
        set_depth(self.cfg.depth, size)
    }

    fn size_in(&mut self, size: u16) {
        *self.sizes.entry(size).or_default() += 1;
    }

    fn size_out(&mut self, size: u16) {
        if let Some(n) = self.sizes.get_mut(&size) {
            *n -= 1;
            if *n == 0 {
                self.sizes.remove(&size);
            }
        }
    }

    /// The set of a pair: its number and lanes.
    pub fn set_of(&self, a: &PeerId, b: &PeerId) -> Option<(SetNo, u8)> {
        self.sets.get(&pair(a, b)).map(|s| (s.set_no, s.lanes))
    }

    /// A relay frame from `from`, which arrived on a session of a normal kind (the
    /// current one or a previous one still alive) if `normal`. Returns the frames to send,
    /// each to a peer on its current normal session.
    pub fn frame(
        &mut self,
        from: &PeerId,
        normal: bool,
        frame: &Frame,
        now_ms: u64,
        view: &dyn HubView,
        rng: &mut dyn Random,
    ) -> Vec<(PeerId, Frame)> {
        if !normal || !view.admitted_member(from) {
            self.counters.frames_dropped += 1;
            return Vec::new();
        }
        match *frame {
            Frame::Open { req, peer, lanes } => {
                self.open(from, req, &peer, lanes, now_ms, view, rng)
            }
            Frame::Close { peer, set_no } => self.close_from(from, &peer, set_no),
            _ => {
                self.counters.frames_dropped += 1;
                Vec::new()
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open(
        &mut self,
        a: &PeerId,
        req: u32,
        b: &PeerId,
        lanes: u8,
        now_ms: u64,
        view: &dyn HubView,
        rng: &mut dyn Random,
    ) -> Vec<(PeerId, Frame)> {
        let refuse = |hub: &mut Hub, code: Code| {
            hub.counters.refused[code as usize - 1] += 1;
            vec![(*a, Frame::Refuse { req, code })]
        };
        // 2.
        if a == b || !view.admitted_member(b) {
            return refuse(self, Code::NotAdmitted);
        }
        // 3.
        if !view.may_talk(a, b) {
            return refuse(self, Code::MayNotTalk);
        }
        // 4.
        let Some(lanes_b) = view.normal_lanes(b) else {
            return refuse(self, Code::NoSession);
        };
        // 5.
        let lanes_a = view.normal_lanes(a).unwrap_or(1);
        let n = lanes.min(MAX_LANES as u8).min(lanes_a).min(lanes_b).max(1);
        let key = pair(a, b);
        if let Some(s) = self.sets.get_mut(&key) {
            if s.lanes >= n {
                if s.last_regrant_ms.is_some_and(|t| now_ms < t + REGRANT_MS) {
                    return Vec::new();
                }
                s.last_regrant_ms = Some(now_ms);
                return vec![(*a, s.grant(a, req)), (*b, s.grant(b, 0))];
            }
            // 6.
            self.delete(&key);
        }
        // 7.
        let full = |p: &PeerId| self.held.get(p).copied().unwrap_or(0) >= self.cfg.per_peer;
        if full(a) || full(b) || self.sets.len() >= self.cfg.total {
            return refuse(self, Code::Limit);
        }
        // 8.
        let set_no = self.next_set_no(rng);
        let (lo, hi) = key;
        let fig = size::hub_figure(view.confirmed_size(&lo), view.confirmed_size(&hi));
        let mut s = Set {
            lo,
            hi,
            lanes: n,
            set_no: SetNo(set_no),
            lo_hi: [PathId([0; 8]); MAX_LANES],
            hi_lo: [PathId([0; 8]); MAX_LANES],
            last_forward_ms: now_ms,
            // §3 step 5 limits the repeats of a grant to one a second; the first grant is
            // not one, so a grant lost at once is repaired by the next open (R3.24).
            last_regrant_ms: None,
            buckets: [Bucket::new(self.cfg.rate, self.depth_for(fig), now_ms); 2],
            size: fig,
            counters: SetCounters::default(),
        };
        // Lane by lane, the asker's direction first (§9 fixes this order for a hub fed
        // fixed randomness; ids are random and no rule depends on it).
        let asker_is_lo = *a == lo;
        for l in 0..usize::from(n) {
            for lo_to_hi in [asker_is_lo, !asker_is_lo] {
                let id = self.fresh_id(rng);
                if lo_to_hi {
                    s.lo_hi[l] = id;
                } else {
                    s.hi_lo[l] = id;
                }
                self.ids.insert(id, (key, lo_to_hi, l as u8));
            }
        }
        *self.held.entry(lo).or_default() += 1;
        *self.held.entry(hi).or_default() += 1;
        self.counters.made += 1;
        let out = vec![(*a, s.grant(a, req)), (*b, s.grant(b, 0))];
        self.size_in(s.size);
        self.sets.insert(key, s);
        out
    }

    /// The next `set_no` (§2, draft 6): the process's 4 bytes, then the counter,
    /// little-endian, one more for each set. After the counter's last value the hub draws
    /// 4 new bytes (other than the old ones, so a peer reads the next set as another
    /// process's) and counts again from 0.
    fn next_set_no(&mut self, rng: &mut dyn Random) -> [u8; 8] {
        let counter = match self.next {
            Some(c) => c,
            None => {
                let old = self.process;
                while self.process == old {
                    rng.fill(&mut self.process);
                }
                0
            }
        };
        self.next = counter.checked_add(1);
        let mut set_no = [0u8; 8];
        set_no[..4].copy_from_slice(&self.process);
        set_no[4..].copy_from_slice(&counter.to_le_bytes());
        set_no
    }

    /// A new id, unlike every id in the live table (§2).
    fn fresh_id(&self, rng: &mut dyn Random) -> PathId {
        loop {
            let mut id = [0u8; 8];
            rng.fill(&mut id);
            if !self.ids.contains_key(&PathId(id)) {
                return PathId(id);
            }
        }
    }

    fn delete(&mut self, key: &(PeerId, PeerId)) -> Option<Set> {
        let s = self.sets.remove(key)?;
        self.size_out(s.size);
        for l in 0..usize::from(s.lanes) {
            self.ids.remove(&s.lo_hi[l]);
            self.ids.remove(&s.hi_lo[l]);
        }
        for p in [s.lo, s.hi] {
            if let Some(n) = self.held.get_mut(&p) {
                *n -= 1;
                if *n == 0 {
                    self.held.remove(&p);
                    self.no_session.remove(&p);
                }
            }
        }
        self.counters.deleted += 1;
        Some(s)
    }

    fn close_from(&mut self, from: &PeerId, peer: &PeerId, set_no: SetNo) -> Vec<(PeerId, Frame)> {
        let key = pair(from, peer);
        if self.sets.get(&key).is_none_or(|s| s.set_no != set_no) {
            return Vec::new();
        }
        self.delete(&key);
        vec![(
            *peer,
            Frame::Close {
                peer: *from,
                set_no,
            },
        )]
    }

    /// §4, steps 1 to 6, for a datagram whose first byte is `0x08`, from source `source_ok`
    /// says is (or isn't) on a Validated or Suspect path of the hub's pair table for the
    /// peer it names. `toward(peer)` is the hub's confirmed size on its path choice toward
    /// `peer`, `None` if it has no Validated or Suspect path to it.
    pub fn forward(
        &mut self,
        datagram: &[u8],
        now_ms: u64,
        source_ok: &mut dyn FnMut(&PeerId) -> bool,
        toward: &mut dyn FnMut(&PeerId) -> Option<u16>,
    ) -> Result<Forward, Drop> {
        let Ok(e) = envelope::parse_at_hub(datagram) else {
            self.counters.malformed += 1;
            return Err(Drop::Malformed);
        };
        let Some(&(key, lo_to_hi, lane)) = self.ids.get(&e.path_id) else {
            self.counters.unknown_id += 1;
            return Err(Drop::UnknownId);
        };
        let s = self
            .sets
            .get_mut(&key)
            .expect("an id in the table has its set");
        let (from, to) = if lo_to_hi { (s.lo, s.hi) } else { (s.hi, s.lo) };
        if !source_ok(&from) {
            s.counters.source += 1;
            return Err(Drop::Source);
        }
        let len = datagram.len();
        if !s.buckets[usize::from(!lo_to_hi)].take(len as u64, now_ms) {
            s.counters.limit += 1;
            return Err(Drop::Limit);
        }
        let Some(toward_b) = toward(&to) else {
            s.counters.no_path += 1;
            return Err(Drop::NoPath);
        };
        if len > usize::from(size::forward_limit(toward_b)) {
            s.counters.too_long += 1;
            return Err(Drop::TooLong);
        }
        s.counters.forwarded += 1;
        s.counters.bytes += len as u64;
        s.last_forward_ms = now_ms;
        Ok(Forward {
            from,
            to,
            lane,
            fragment: size::needs_fragmenting(len, toward_b),
            ticket: Ticket {
                pair: key,
                set_no: s.set_no,
            },
        })
    }

    /// §4 step 7: true if the set a forwarded datagram was taken under still exists, as it
    /// is now. Asked when the lane's batch is flushed.
    pub fn alive(&self, t: &Ticket) -> bool {
        self.sets.get(&t.pair).is_some_and(|s| s.set_no == t.set_no)
    }

    /// The working state changed (an entry, a notice, a re-root, the carried-removal list,
    /// a policy change): every set is checked again (RL2). A set whose peer is no longer
    /// admitted dies with `RELAY_CLOSE` to the other; one whose pair may no longer talk
    /// dies with `RELAY_CLOSE` to both (§7).
    pub fn recheck(&mut self, view: &dyn HubView) -> Vec<(PeerId, Frame)> {
        let mut out = Vec::new();
        let keys: Vec<_> = self.sets.keys().copied().collect();
        for key in keys {
            let (a, b) = key;
            let (ya, yb) = (view.admitted_member(&a), view.admitted_member(&b));
            let talk = ya && yb && view.may_talk(&a, &b);
            if talk {
                continue;
            }
            let s = self.delete(&key).expect("a key of the table");
            for (p, admitted) in [(a, ya), (b, yb)] {
                let close = Frame::Close {
                    peer: s.other(&p),
                    set_no: s.set_no,
                };
                // Not admitted: the other is told. Both admitted but may not talk: both.
                if admitted {
                    out.push((p, close));
                }
            }
        }
        out
    }

    /// The timers of §7 and the hub's figure (§5): a peer with no session of any kind for
    /// 30 seconds, a set with nothing forwarded for 300 seconds; and `RELAY_SIZE` to both
    /// peers of a set whose figure changed.
    pub fn tick(&mut self, now_ms: u64, view: &dyn HubView) -> Vec<(PeerId, Frame)> {
        let mut out = Vec::new();
        let peers: Vec<PeerId> = self.held.keys().copied().collect();
        for p in peers {
            if view.any_session(&p) {
                self.no_session.remove(&p);
            } else {
                self.no_session.entry(p).or_insert(now_ms);
            }
        }
        let keys: Vec<_> = self.sets.keys().copied().collect();
        for key in keys {
            let gone = |p: &PeerId| {
                self.no_session
                    .get(p)
                    .is_some_and(|t| now_ms >= t + NO_SESSION_MS)
            };
            let (a, b) = key;
            let (ga, gb) = (gone(&a), gone(&b));
            let s = self.sets.get_mut(&key).expect("a key of the table");
            let idle = now_ms >= s.last_forward_ms + IDLE_MS;
            if ga || gb || idle {
                let s = self.delete(&key).expect("a key of the table");
                for (p, g) in [(a, ga), (b, gb)] {
                    if !g {
                        out.push((
                            p,
                            Frame::Close {
                                peer: s.other(&p),
                                set_no: s.set_no,
                            },
                        ));
                    }
                }
                continue;
            }
            let fig = size::hub_figure(view.confirmed_size(&a), view.confirmed_size(&b));
            if fig != s.size {
                let old = std::mem::replace(&mut s.size, fig);
                // §6: the set's bucket follows its own figure, deeper at once and back
                // toward the setting (a bucket made shallower keeps what it holds, up to
                // its new depth).
                let depth = set_depth(self.cfg.depth, fig);
                for b in &mut s.buckets {
                    b.set_depth(depth);
                }
                let set_no = s.set_no;
                for (p, other) in [(a, b), (b, a)] {
                    out.push((
                        p,
                        Frame::Size {
                            peer: other,
                            size: fig,
                            set_no,
                        },
                    ));
                }
                self.size_out(old);
                self.size_in(fig);
            }
        }
        out
    }

    /// The earliest time [`tick`](Self::tick) has something to do for an idle set (the
    /// 30-second rule needs a tick at least once a second while a peer has no session).
    pub fn next_idle_ms(&self) -> Option<u64> {
        self.sets
            .values()
            .map(|s| s.last_forward_ms + IDLE_MS)
            .min()
    }
}
