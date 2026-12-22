//! A member's side (`spec/k5p-relay-v1.md` §3, §4, §7): the path sets it holds at each hub,
//! when it sends `RELAY_OPEN`, what it does with a grant, a refusal, a close and a size,
//! how it names an inbound envelope's path, and which id a packet goes out under.
//!
//! Plain state, no I/O. Frames it would send come back as `(hub, frame)`, for the daemon to
//! send on its CURRENT normal session with that hub (§3). Every relayed source's name (§5)
//! is computed once, when a set is stored.

use std::collections::HashMap;

use k5p_crypto::Provider;

use crate::envelope::PathId;
use crate::frames::{Code, Frame, LaneIds, MAX_LANES, PeerId, SetNo};
use crate::name;
use crate::size;

/// What a member asks of its own state.
pub trait MemberView {
    /// `peer` is a member for which this machine's `admit` on a relayed path is **yes**
    /// (its relayed lease holds: not control-only, §3) and that its policy lets it talk to.
    fn relayed_ok(&self, peer: &PeerId) -> bool;

    /// This machine's own `admit` for `peer` is not **no** (Control §6.4): `peer` is a
    /// member of its working state, not removed and not suspended there, and no notice
    /// against this machine itself is in force at it. Whatever its leases and whatever the
    /// rules: "control-only" (a lease out) is not no, and the rules are no part of it. A
    /// mark of relay draft 14 for a peer that is not is forgotten, whatever caused it
    /// (§3, relay draft 16).
    fn admitted(&self, peer: &PeerId) -> bool;

    /// This machine's relayed lease for `peer` holds (Control §6.3), whatever the rules:
    /// the step it holds again is the step of §3's open (relay draft 16).
    fn relayed_lease(&self, peer: &PeerId) -> bool;

    /// [`relayed_ok`](Self::relayed_ok) fails for one reason only: `peer` is a member this
    /// machine admits and its policy lets the two talk, and its relayed lease for `peer` is
    /// out (§3, relay draft 14: a grant closed for that reason alone is marked).
    fn lease_out_only(&self, peer: &PeerId) -> bool;
}

/// A request with no answer is resent after these gaps, then given up until the next
/// need (§3).
pub const RESEND_MS: [u64; 3] = [1_000, 2_000, 4_000];
/// A relayed path that has never been Validated since its grant, in Probing this long
/// while the hub path is Validated, re-opens (§3's third case: a new grant's path, still
/// being validated). One that has been Validated since its grant re-opens at once.
pub const PROBING_MS: u64 = 10_000;
/// The re-opens after the first, as offsets from the first (§3: "again 10, 20 and 40
/// seconds after the first, and then every 60 seconds": 0, 10, 20, 40, 100, 160, …,
/// read as offsets and not as gaps).
pub const REOPEN_AFTER_MS: [u64; 3] = [10_000, 20_000, 40_000];
/// ... and from the last of those, this often.
pub const REOPEN_EVERY_MS: u64 = 60_000;
/// At most one re-open for a set in any this long (§3).
pub const REOPEN_MIN_GAP_MS: u64 = 10_000;
/// After a refusal with code 3 or 4, not sooner than this, doubling (§3).
pub const REFUSED_MIN_MS: u64 = 10_000;
/// ... up to this.
pub const REFUSED_MAX_MS: u64 = 600_000;
/// A set the hub closes sooner than this after its grant arrived was not kept by the
/// other peer: the member that asked for it waits as after a refusal with code 3 or 4
/// (§3, relay draft 13). And a set that has stood this long sets the doubling back to
/// [`REFUSED_MIN_MS`].
pub const KEPT_MS: u64 = 10_000;

/// A path set as this member holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// Its number.
    pub set_no: SetNo,
    /// Its lanes.
    pub lanes: u8,
    /// The hub's figure for its size.
    pub size: u16,
    /// Per lane.
    pub ids: [LaneIds; MAX_LANES],
}

/// What a frame from a hub did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Nothing.
    None,
    /// A set was stored (new, or replacing the earlier one for that pair at that hub): one
    /// relayed path per lane is to be created in Probing (in the pair table; lane 0's alone
    /// in each limited table), and the earlier set's paths erased.
    Stored {
        /// The hub.
        hub: PeerId,
        /// The other peer.
        peer: PeerId,
        /// The set.
        set: Held,
        /// True if it replaced another.
        replaced: bool,
    },
    /// A set was erased: its paths go.
    Erased {
        /// The hub.
        hub: PeerId,
        /// The other peer.
        peer: PeerId,
    },
    /// A grant came again with the `set_no` of the set held (relay §3, "The same
    /// `set_no`", draft 27): the set's paths keep their state, and each of them in Probing
    /// starts its probing schedule again from its first request.
    Repeated {
        /// The hub.
        hub: PeerId,
        /// The other peer.
        peer: PeerId,
    },
    /// A set's size changed.
    Size {
        /// The hub.
        hub: PeerId,
        /// The other peer.
        peer: PeerId,
        /// The hub's figure.
        size: u16,
    },
}

#[derive(Clone, Copy, Debug, Default)]
struct Want {
    lanes: u8,
    /// Made by a grant this member did not ask for (the other peer opened the set): it
    /// holds the set, so it wants that pair relayed there (§3's re-opens apply to it as
    /// to a pair it asked for), until the set is gone.
    granted_only: bool,
    /// The request in flight: its number, when it was first sent, how many resends so far.
    req: Option<(u32, u64, usize)>,
    /// The set held for the pair: its number, when its grant arrived here, and whether
    /// this member asked for it (the grant named its request, not 0).
    granted: Option<(SetNo, u64, bool)>,
    /// A relayed path of the set in Probing while the hub path is Validated: since when,
    /// whether one in Probing had been Validated since the grant, when the next re-open
    /// is due, and how many so far.
    probing: Option<Reopens>,
    /// When the last re-open for the set (§3's third or fourth case) was handed over.
    last_reopen: Option<u64>,
    /// Made by [`Member::lease_back`] (relay draft 14): one open, not a want. A refusal
    /// of it, or its resends given up, removes the pair; its grant makes an ordinary set,
    /// wanted while it is held (as `granted_only`).
    lease_open: bool,
}

/// A wait of §3 for a pair at a hub: after a refusal with code 3 or 4, or a set it asked
/// for closed within [`KEPT_MS`] of its grant. **It is the pair's and the hub's, not a
/// want's** (§3, L66, L67): it ends only when a `RELAY_GRANT` for the pair arrives
/// from that hub (L76) or its time is over, and its doubling goes back only when a set
/// has stood [`KEPT_MS`] (L98). So
/// [`Member::forget_wants`] keeps it: a machine whose own `admit` on a relayed path is
/// yes again "opens at its next need like any peer" (L66), and a peer with a running
/// wait still waits.
#[derive(Clone, Copy, Debug, Default)]
struct Wait {
    /// Not before this (§3). A grant for the pair ends it.
    not_before: Option<u64>,
    /// The next such wait, doubled at each one up to [`REFUSED_MAX_MS`]; `None` is
    /// [`REFUSED_MIN_MS`]. Only a set that stood [`KEPT_MS`] sets it back (draft 13): a
    /// grant alone does not.
    next: Option<u64>,
    /// The length of the wait running in `not_before` (for status and the records).
    waited: u64,
}

impl Wait {
    /// A wait of §3 starts now: not before the next wait from now, and the one after it
    /// doubled.
    fn start(&mut self, now_ms: u64) {
        let wait = self.next.unwrap_or(REFUSED_MIN_MS);
        self.not_before = Some(now_ms + wait);
        self.waited = wait;
        self.next = Some((wait * 2).min(REFUSED_MAX_MS));
    }
}

#[derive(Clone, Copy, Debug)]
struct Reopens {
    since: u64,
    worked: bool,
    /// When the first re-open of this run is due, until it has gone.
    due: u64,
    /// When the first re-open of this run went, once it has.
    first: Option<u64>,
    /// How many re-opens of this run so far.
    n: usize,
}

impl Reopens {
    /// When the next re-open is due: the first, then 10, 20 and 40 seconds after it,
    /// then every 60 seconds.
    fn next(&self) -> u64 {
        let Some(first) = self.first else {
            return self.due;
        };
        let last = REOPEN_AFTER_MS.len();
        match self.n {
            k if k <= last => first + REOPEN_AFTER_MS[k - 1],
            k => first + REOPEN_AFTER_MS[last - 1] + REOPEN_EVERY_MS * (k - last) as u64,
        }
    }
}

/// What the daemon sees of one set's relayed paths at a tick of the relay (§3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stuck {
    /// Since when a relayed path of the set has been in Probing while this machine's own
    /// path to the hub is Validated (the count starts again each time that path becomes
    /// Validated); `None` while the hub path is not Validated.
    pub since: Option<u64>,
    /// One of the set's relayed paths in Probing has been Validated since the set was
    /// granted: it worked and has stopped (the hub may have restarted).
    pub worked: bool,
}

/// Counted, for status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Grants that did not come on a normal session with a hub: ignored.
    pub grant_not_from_hub: u64,
    /// Grants answered with `RELAY_CLOSE` (peer not allowed, or `size` below 548).
    pub grant_closed: u64,
    /// Grants older than the set held: ignored.
    pub grant_old: u64,
    /// Frames for a set this member doesn't hold (another `set_no`): ignored.
    pub stale: u64,
    /// `RELAY_OPEN`s sent.
    pub opens: u64,
    /// Sets this member asked for that the hub closed within [`KEPT_MS`] of their grant,
    /// each followed by a wait (§3, relay draft 13).
    pub closed_unkept: u64,
    /// Grants closed because the relayed lease alone was out: each marks its pair and hub
    /// (one mark for each, §3, relay draft 14).
    pub marked: u64,
    /// `RELAY_OPEN`s sent because the relayed lease for a marked pair held again (§3,
    /// relay draft 14); counted in `opens` too.
    pub lease_opens: u64,
    /// Frames that reached it while it was behind the door (relay draft 18, §3): dropped,
    /// answered with nothing, a grant not closed.
    pub behind_dropped: u64,
}

/// A member's relay state.
#[derive(Default)]
pub struct Member {
    sets: HashMap<(PeerId, PeerId), Held>,
    wants: HashMap<(PeerId, PeerId), Want>,
    /// The waits of §3, by `(hub, peer)` ([`Wait`]: the pair's, not a want's).
    waits: HashMap<(PeerId, PeerId), Wait>,
    /// `(hub, recv_id)` to `(peer, lane, name)`.
    inbound: HashMap<(PeerId, PathId), (PeerId, u8, [u8; 16])>,
    /// Every name of a held set, received or sent under, to `(hub, peer, lane)`.
    names: HashMap<[u8; 16], (PeerId, PeerId, u8)>,
    next_req: u32,
    /// Hubs to which an open of §3's fourth case was handed over since this machine's own
    /// path to that hub was last Validated: one is enough.
    handed: Vec<PeerId>,
    /// Relay draft 14's marks, `(hub, peer)`: a grant from that hub naming that peer was
    /// closed because this machine's relayed lease for the peer alone was out. In memory
    /// only: a restart loses them (§3).
    marks: Vec<(PeerId, PeerId)>,
    /// A notice against this machine's own `peer_id` is in force: it is behind the door
    /// with every hub ([`set_behind`](Member::set_behind)).
    behind: bool,
    counters: Counters,
}

impl Member {
    /// No sets.
    pub fn new() -> Member {
        Member::default()
    }

    /// Counters.
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// The set held for `peer` at `hub`.
    pub fn held(&self, hub: &PeerId, peer: &PeerId) -> Option<Held> {
        self.sets.get(&(*hub, *peer)).copied()
    }

    /// Every `(hub, peer)` this member holds a set for.
    pub fn pairs(&self) -> Vec<(PeerId, PeerId)> {
        self.sets.keys().copied().collect()
    }

    /// The length of the wait of §3 running for `peer` at `hub` and when it ends: `(not
    /// before, the wait)`, in ms; `None` if none is running.
    pub fn waiting(&self, hub: &PeerId, peer: &PeerId) -> Option<(u64, u64)> {
        let w = self.waits.get(&(*hub, *peer))?;
        w.not_before.map(|t| (t, w.waited))
    }

    /// Relay draft 14's marks, `(hub, peer)`.
    pub fn marks(&self) -> &[(PeerId, PeerId)] {
        &self.marks
    }

    /// Relay draft 18, §3 and §7 (EN37): a notice against this machine's own `peer_id` is
    /// in force (`on`) or has ended. In force, its own `admit` is no for every member that
    /// is not a hub (Control §6.4), and it is behind the door on every session it holds
    /// with a hub, whatever kind that session was made with (K5P §2): it erases its ids
    /// for every set at every hub, with its wants and the marks of §3 (the caller erases
    /// the sets' paths), and **sends nothing**: no `RELAY_CLOSE` (the hub ends each set by
    /// its own `admit` for this machine), and while it lasts no `RELAY_OPEN`, and a frame
    /// that reaches it is dropped and counted and answered with nothing
    /// ([`frame`](Self::frame)). When it ends this member holds no set, and opens at its
    /// next need like any peer.
    pub fn set_behind(&mut self, on: bool) {
        self.behind = on;
        if !on {
            return;
        }
        self.sets.clear();
        self.inbound.clear();
        self.names.clear();
        self.wants.clear();
        self.waits.clear();
        self.marks.clear();
        self.handed.clear();
    }

    /// A notice against this machine itself is in force ([`set_behind`](Self::set_behind)).
    pub fn behind(&self) -> bool {
        self.behind
    }

    /// True if it holds no set and wants none: its timers have nothing to do.
    pub fn is_idle(&self) -> bool {
        self.sets.is_empty() && self.wants.is_empty()
    }

    /// The set held for the pair is gone now. If it stood [`KEPT_MS`] the doubling starts
    /// again (draft 13). Returns how long it stood and whether this member asked for it.
    fn set_ended(&mut self, key: (PeerId, PeerId), now_ms: u64) -> Option<(u64, bool)> {
        let (_, at, asked) = self.wants.get_mut(&key)?.granted.take()?;
        let stood = now_ms.saturating_sub(at);
        if stood >= KEPT_MS
            && let Some(x) = self.waits.get_mut(&key)
        {
            x.next = None;
        }
        Some((stood, asked))
    }

    /// A wait of §3 for the pair starts now ([`Wait::start`]).
    fn start_wait(&mut self, key: (PeerId, PeerId), now_ms: u64) {
        self.waits.entry(key).or_default().start(now_ms);
    }

    /// "Those waits end when a `RELAY_GRANT` for that pair arrives from that hub" (§3);
    /// the doubling does not start again until a set has stood 10 seconds.
    fn end_wait(&mut self, key: (PeerId, PeerId)) {
        if let Some(x) = self.waits.get_mut(&key) {
            x.not_before = None;
        }
    }

    /// The pair's want and its wait both go.
    fn drop_want(&mut self, key: (PeerId, PeerId)) {
        self.wants.remove(&key);
        self.waits.remove(&key);
    }

    fn open(&mut self, hub: PeerId, peer: PeerId, now_ms: u64) -> (PeerId, Frame) {
        self.next_req = self.next_req.wrapping_add(1).max(1);
        let req = self.next_req;
        let w = self.wants.entry((hub, peer)).or_default();
        w.req = Some((req, now_ms, 0));
        self.counters.opens += 1;
        (
            hub,
            Frame::Open {
                req,
                peer,
                lanes: w.lanes.clamp(1, MAX_LANES as u8),
            },
        )
    }

    /// This machine needs a relayed path to `peer` through `hub`, with the lanes it offers
    /// in a handshake (at most 4 are asked). Sends `RELAY_OPEN` if it holds no set there,
    /// has no request in flight, and is not waiting after a refusal (§3). Nothing while it
    /// is behind the door ([`set_behind`](Self::set_behind)).
    pub fn want(
        &mut self,
        hub: &PeerId,
        peer: &PeerId,
        lanes: u8,
        now_ms: u64,
    ) -> Vec<(PeerId, Frame)> {
        if self.behind {
            return Vec::new();
        }
        let key = (*hub, *peer);
        let w = self.wants.entry(key).or_default();
        w.lanes = lanes.clamp(1, MAX_LANES as u8);
        w.granted_only = false;
        w.lease_open = false;
        if self.sets.contains_key(&key)
            || w.req.is_some()
            || self
                .waits
                .get(&key)
                .and_then(|x| x.not_before)
                .is_some_and(|t| now_ms < t)
        {
            return Vec::new();
        }
        vec![self.open(*hub, *peer, now_ms)]
    }

    /// This machine no longer needs that path.
    pub fn unwant(&mut self, hub: &PeerId, peer: &PeerId) {
        self.drop_want((*hub, *peer));
    }

    /// Relay draft 22 (§3, the list of opens): a machine needs no relayed path to a peer for
    /// which its own `admit` on a relayed path is not yes ([`MemberView::relayed_ok`]: its
    /// relayed lease for it is out, or the peer is removed or suspended there, or the rules
    /// no longer let the two talk), and sends no `RELAY_OPEN` for that pair by any case. So
    /// in every step that changes its state of its peers, after the sets of such pairs are
    /// closed ([`close`](Self::close)), every want of such a peer is erased, at every hub,
    /// with its request in flight and its resends: no resend goes, no open after a gap
    /// ([`hub_session`](Self::hub_session)), and an old want never opens when the `admit`
    /// is yes again. Then it opens at its next need like any peer; the lease's return
    /// itself opens only by a mark ([`lease_back`](Self::lease_back)). **A wait of §3 for
    /// the pair is kept** (the pair's and the hub's, not the want's), and so is
    /// its doubling: that next need opens no sooner than the wait's end.
    pub fn forget_wants(&mut self, view: &dyn MemberView) {
        self.wants.retain(|(_, p), _| view.relayed_ok(p));
    }

    /// The pair's session agreed `lanes`: if a set it holds has fewer, it opens again for
    /// more (§3). Nothing for a peer for which `view` says its own `admit` on a relayed
    /// path is not yes (relay draft 22: no `RELAY_OPEN` for that pair by any case).
    pub fn lanes_agreed(
        &mut self,
        peer: &PeerId,
        lanes: u8,
        now_ms: u64,
        view: &dyn MemberView,
    ) -> Vec<(PeerId, Frame)> {
        if !view.relayed_ok(peer) {
            return Vec::new();
        }
        let lanes = lanes.min(MAX_LANES as u8);
        let hubs: Vec<PeerId> = self
            .sets
            .iter()
            .filter(|((_, p), s)| p == peer && s.lanes < lanes)
            .map(|((h, _), _)| *h)
            .collect();
        let mut out = Vec::new();
        for h in hubs {
            self.wants.entry((h, *peer)).or_default().lanes = lanes;
            out.push(self.open(h, *peer, now_ms));
        }
        out
    }

    /// A session with `hub` became Established. `counted_before` is whether this machine
    /// held a normal session with that hub that counts (K5P §8.4: not one on which
    /// `DEAD_AFTER` fired with nothing authenticated since). If it did not, that is a gap
    /// or a restart, and it opens every pair it still wants there; never on a rekey (§3).
    ///
    /// **Relay draft 14:** a wait of §3 running for a pair (after a refusal with code 3 or
    /// 4, or a set closed within [`KEPT_MS`] of its grant) does not hold this open back,
    /// and the open does not end the wait: refused again, or its set closed within
    /// [`KEPT_MS`], the wait after it is double the one before; granted, a grant ends it.
    ///
    /// **Relay draft 22:** no pair of a peer for which `view` says its own `admit` on a
    /// relayed path is not yes ([`MemberView::relayed_ok`]); its want is erased in the step
    /// that `admit` stops being yes ([`forget_wants`](Self::forget_wants)).
    pub fn hub_session(
        &mut self,
        hub: &PeerId,
        counted_before: bool,
        now_ms: u64,
        view: &dyn MemberView,
    ) -> Vec<(PeerId, Frame)> {
        if counted_before {
            return Vec::new();
        }
        let peers: Vec<PeerId> = self
            .wants
            .iter()
            .filter(|((h, p), _)| h == hub && view.relayed_ok(p))
            .map(|((_, p), _)| *p)
            .collect();
        let mut out = Vec::with_capacity(peers.len());
        for p in peers {
            out.push(self.open(*hub, p, now_ms));
        }
        out
    }

    fn store<P: Provider>(&mut self, p: &P, hub: PeerId, peer: PeerId, set: Held) {
        self.erase(&hub, &peer);
        for (l, ids) in set.ids.iter().enumerate().take(usize::from(set.lanes)) {
            let rn = name::name(p, &hub, &peer, &ids.recv_id);
            let sn = name::name(p, &hub, &peer, &ids.send_id);
            self.inbound.insert((hub, ids.recv_id), (peer, l as u8, rn));
            self.names.insert(rn, (hub, peer, l as u8));
            self.names.insert(sn, (hub, peer, l as u8));
        }
        self.sets.insert((hub, peer), set);
    }

    fn erase(&mut self, hub: &PeerId, peer: &PeerId) -> bool {
        let Some(s) = self.sets.remove(&(*hub, *peer)) else {
            return false;
        };
        for ids in s.ids.iter().take(usize::from(s.lanes)) {
            if let Some((_, _, rn)) = self.inbound.remove(&(*hub, ids.recv_id)) {
                self.names.remove(&rn);
            }
            self.names.retain(|_, v| !(v.0 == *hub && v.1 == *peer));
        }
        true
    }

    /// A relay frame from `hub`, which arrived on a normal session with a hub if
    /// `from_hub` (the current one or a previous one still alive, §3); a frame that came
    /// on a session with a member, or on a session of another kind, is `from_hub: false`.
    /// Returns what changed and the frames to send. Behind the door
    /// ([`set_behind`](Self::set_behind)) every frame is dropped, counted
    /// ([`Counters::behind_dropped`]) and answered with nothing; a grant is not closed.
    pub fn frame<P: Provider>(
        &mut self,
        p: &P,
        hub: &PeerId,
        from_hub: bool,
        frame: &Frame,
        now_ms: u64,
        view: &dyn MemberView,
    ) -> (Change, Vec<(PeerId, Frame)>) {
        if self.behind {
            self.counters.behind_dropped += 1;
            return (Change::None, Vec::new());
        }
        if !from_hub {
            if matches!(frame, Frame::Grant { .. }) {
                self.counters.grant_not_from_hub += 1;
            }
            return (Change::None, Vec::new());
        }
        match *frame {
            Frame::Grant {
                req,
                peer,
                lanes,
                size: sz,
                set_no,
                ids,
            } => {
                let key = (*hub, peer);
                if !view.relayed_ok(&peer) || sz < size::MIN_GRANTED {
                    // "It sends RELAY_CLOSE with that set_no and keeps nothing" (§3): a
                    // set it held for the pair at that hub goes too. The hub has replaced
                    // it with this one, or holds this one under the same number, which the
                    // close ends; kept here it would be an orphan nobody forwards on
                    // (relay draft 12: a grant while the relayed lease is out).
                    self.counters.grant_closed += 1;
                    // Relay draft 14: closed for one reason only, that the relayed lease
                    // for the peer is out: the pair and the hub are marked, and opened
                    // when the lease holds again (`lease_back`).
                    if sz >= size::MIN_GRANTED && view.lease_out_only(&peer) {
                        self.counters.marked += 1;
                        if !self.marks.contains(&key) {
                            self.marks.push(key);
                        }
                    }
                    let erased = self.erase(hub, &peer);
                    self.set_ended(key, now_ms);
                    self.end_wait(key);
                    let c = if erased {
                        Change::Erased { hub: *hub, peer }
                    } else {
                        Change::None
                    };
                    return (c, vec![(*hub, Frame::Close { peer, set_no })]);
                }
                // A set it holds is a pair it wants relayed there, whoever asked (§3: "for
                // every pair it still wants relayed there" after a gap, and the 10-second
                // rule for "a relayed path of the set"). Without this, the peer that did
                // not open the set never opens it again: after a hub's restart it waited
                // for its next `HEAD` frame and `DEAD_AFTER`.
                let w = self.wants.entry(key).or_insert(Want {
                    lanes,
                    granted_only: true,
                    ..Want::default()
                });
                w.req = None;
                // Relay draft 14: the lease's open, once granted, made an ordinary set.
                w.lease_open = false;
                // "Those waits end when a RELAY_GRANT for that pair arrives" (§3); the
                // doubling does not start again until a set has stood 10 seconds.
                self.end_wait(key);
                let replaced = match self.sets.get(&key) {
                    Some(h) if h.set_no == set_no => {
                        return (Change::Repeated { hub: *hub, peer }, Vec::new());
                    }
                    Some(h)
                        if h.set_no.process() == set_no.process()
                            && set_no.counter() <= h.set_no.counter() =>
                    {
                        self.counters.grant_old += 1;
                        return (Change::None, Vec::new());
                    }
                    Some(_) => true,
                    None => false,
                };
                self.set_ended(key, now_ms);
                let w = self.wants.get_mut(&key).expect("made above");
                w.granted = Some((set_no, now_ms, req != 0));
                let set = Held {
                    set_no,
                    lanes,
                    size: sz,
                    ids,
                };
                self.store(p, *hub, peer, set);
                (
                    Change::Stored {
                        hub: *hub,
                        peer,
                        set,
                        replaced,
                    },
                    Vec::new(),
                )
            }
            Frame::Refuse { req, code } => {
                let Some((&key, _)) = self
                    .wants
                    .iter()
                    .find(|((h, _), w)| h == hub && w.req.is_some_and(|r| r.0 == req))
                else {
                    return (Change::None, Vec::new());
                };
                let erased = self.erase(&key.0, &key.1);
                let w = self.wants.get_mut(&key).expect("found");
                w.req = None;
                let lease_open = w.lease_open;
                if erased {
                    self.set_ended(key, now_ms);
                }
                if lease_open {
                    // Relay draft 14: the lease's open is one open, not a want; refused,
                    // it is not asked again by that rule.
                    self.drop_want(key);
                } else if matches!(code, Code::NoSession | Code::Limit) {
                    self.start_wait(key, now_ms);
                } else {
                    // Codes 1 and 2: asked again only at the next need.
                    self.drop_want(key);
                }
                let c = if erased {
                    Change::Erased {
                        hub: key.0,
                        peer: key.1,
                    }
                } else {
                    Change::None
                };
                (c, Vec::new())
            }
            Frame::Close { peer, set_no } => {
                if self
                    .sets
                    .get(&(*hub, peer))
                    .is_none_or(|h| h.set_no != set_no)
                {
                    self.counters.stale += 1;
                    return (Change::None, Vec::new());
                }
                self.erase(hub, &peer);
                let key = (*hub, peer);
                if self.wants.contains_key(&key) {
                    // Relay draft 13: a set closed within 10 seconds of its grant was not
                    // kept by the other peer; the member that asked for it waits as after
                    // a refusal with code 3 or 4. A close of an older set carries no wait.
                    if let Some((stood, true)) = self.set_ended(key, now_ms)
                        && stood < KEPT_MS
                    {
                        self.counters.closed_unkept += 1;
                        self.start_wait(key, now_ms);
                    }
                    // A pair it never asked for is wanted only while it holds the set.
                    if self.wants.get(&key).is_some_and(|w| w.granted_only) {
                        self.drop_want(key);
                    }
                }
                (Change::Erased { hub: *hub, peer }, Vec::new())
            }
            Frame::Size {
                peer,
                size: sz,
                set_no,
            } => match self.sets.get_mut(&(*hub, peer)) {
                Some(h) if h.set_no == set_no => {
                    h.size = sz;
                    (
                        Change::Size {
                            hub: *hub,
                            peer,
                            size: sz,
                        },
                        Vec::new(),
                    )
                }
                _ => {
                    self.counters.stale += 1;
                    (Change::None, Vec::new())
                }
            },
            Frame::Open { .. } => (Change::None, Vec::new()),
        }
    }

    /// This machine closes the set it holds for `peer` at `hub` itself (its own state
    /// stopped admitting the peer or letting them talk, §7): `RELAY_CLOSE` to the hub.
    pub fn close(&mut self, hub: &PeerId, peer: &PeerId) -> Vec<(PeerId, Frame)> {
        let Some(h) = self.held(hub, peer) else {
            return Vec::new();
        };
        self.erase(hub, peer);
        self.drop_want((*hub, *peer));
        vec![(
            *hub,
            Frame::Close {
                peer: *peer,
                set_no: h.set_no,
            },
        )]
    }

    /// Its own `admit` for `hub` stopped being yes: every set there is erased, and nothing
    /// more is sent to that hub (§7).
    pub fn hub_gone(&mut self, hub: &PeerId) -> Vec<PeerId> {
        let peers: Vec<PeerId> = self
            .sets
            .keys()
            .filter(|(h, _)| h == hub)
            .map(|(_, p)| *p)
            .collect();
        for p in &peers {
            self.erase(hub, p);
        }
        self.wants.retain(|(h, _), _| h != hub);
        self.waits.retain(|(h, _), _| h != hub);
        peers
    }

    /// Its own `admit` for `peer` became no (Control §6.4): every set naming it is erased,
    /// with `RELAY_CLOSE` to each hub (§7), and its wants and marks are forgotten. Not for
    /// a change of the rules, which forgets no mark (§3, relay draft 16): the sets of a
    /// pair the rules no longer let talk are closed one by one ([`close`](Self::close)).
    pub fn peer_gone(&mut self, peer: &PeerId) -> Vec<(PeerId, Frame)> {
        let hubs: Vec<PeerId> = self
            .sets
            .keys()
            .filter(|(_, p)| p == peer)
            .map(|(h, _)| *h)
            .collect();
        let mut out = Vec::new();
        for h in hubs {
            out.extend(self.close(&h, peer));
        }
        self.wants.retain(|(_, p), _| p != peer);
        self.waits.retain(|(_, p), _| p != peer);
        self.marks.retain(|(_, p)| p != peer);
        out
    }

    /// Relay draft 14, §3: "the peer that did not keep a grant opens when it can", made
    /// exact by relay draft 16. Run in every step that changes this machine's state of its
    /// peers (a lease, an `Admit`, a `Forget`, the rules, a suspension). For each mark:
    /// - this machine's own `admit` for the peer is no ([`MemberView::admitted`], for any
    ///   cause): the mark is forgotten;
    /// - its relayed lease for the peer is still out ([`MemberView::relayed_lease`]): the
    ///   mark is kept, whatever the rules say (a change of the rules forgets no mark);
    /// - the lease holds again: the mark is forgotten in this step whether an open is sent
    ///   or not, and the open is sent only if, in this step, the state lets the two talk
    ///   ([`MemberView::relayed_ok`]): `RELAY_OPEN` for the pair to each hub so marked
    ///   with which it holds a normal session (`normal(hub)`) and no set for the pair, as
    ///   if it needed the path, with `lanes` (those it offers in a handshake, at most 4).
    ///   An open of the pair already in flight is that open.
    pub fn lease_back(
        &mut self,
        view: &dyn MemberView,
        lanes: u8,
        now_ms: u64,
        normal: &dyn Fn(&PeerId) -> bool,
    ) -> Vec<(PeerId, Frame)> {
        let mut out = Vec::new();
        let mut back: Vec<(PeerId, PeerId)> = Vec::new();
        self.marks.retain(|(hub, peer)| {
            // Its own `admit` for the peer is no, whatever caused it: forgotten.
            if !view.admitted(peer) {
                return false;
            }
            // The lease still out: kept, the rules notwithstanding.
            if !view.relayed_lease(peer) {
                return true;
            }
            // The step the lease returns: opened only if the state lets the two talk;
            // forgotten either way.
            if view.relayed_ok(peer) {
                back.push((*hub, *peer));
            }
            false
        });
        for (hub, peer) in back {
            let key = (hub, peer);
            if !normal(&hub) || self.sets.contains_key(&key) {
                continue;
            }
            let w = self.wants.entry(key).or_insert(Want {
                lanes: lanes.clamp(1, MAX_LANES as u8),
                granted_only: true,
                lease_open: true,
                ..Want::default()
            });
            if w.req.is_some() {
                continue;
            }
            self.counters.lease_opens += 1;
            out.push(self.open(hub, peer, now_ms));
        }
        out
    }

    /// Resends and re-opens due by `now_ms` (§3). `probing(hub, peer)` says what this
    /// machine sees of the set's relayed paths ([`Stuck`]; `None` if none is in Probing),
    /// and `hub_ok(hub)` whether its own path to the hub is Validated. **Relay draft 22:**
    /// nothing, by any case, for a peer for which `view` says its own `admit` on a relayed
    /// path is not yet yes ([`MemberView::relayed_ok`]; its want is erased in the step that
    /// `admit` stops being yes, [`forget_wants`](Self::forget_wants)).
    ///
    /// **The re-opens of §3's third case,** while a relayed path of the set is in Probing
    /// and the hub path is Validated: at once if a path in Probing has been Validated
    /// since the grant, else after 10 seconds of it; then 10, 20 and 40 seconds after the
    /// first, and every 60 seconds; at most one for a set in any 10 seconds. **The fourth
    /// case:** when such a path that worked is in Probing while the hub path is NOT
    /// Validated, one open for one such pair at that hub is handed over at once (it waits
    /// for a path, sealed, so that K5P's `DEAD_AFTER` runs), and no other until the hub
    /// path has been Validated again.
    pub fn tick(
        &mut self,
        now_ms: u64,
        view: &dyn MemberView,
        probing: &dyn Fn(&PeerId, &PeerId) -> Option<Stuck>,
        hub_ok: &dyn Fn(&PeerId) -> bool,
    ) -> Vec<(PeerId, Frame)> {
        self.handed.retain(|h| !hub_ok(h));
        let mut due = Vec::new();
        for (&(hub, peer), w) in self.wants.iter_mut() {
            if !view.relayed_ok(&peer) {
                continue;
            }
            if let Some((req, sent, n)) = w.req {
                // Resends at 1, 2 and 4 seconds after the one before; then given up.
                let all: u64 = RESEND_MS.iter().sum();
                let gap: u64 = if n < RESEND_MS.len() {
                    RESEND_MS.iter().take(n + 1).sum()
                } else {
                    // Given up a last gap after the last resend.
                    all + RESEND_MS[RESEND_MS.len() - 1]
                };
                if now_ms >= sent + gap {
                    if n < RESEND_MS.len() {
                        w.req = Some((req, sent, n + 1));
                        due.push((
                            (
                                hub,
                                Frame::Open {
                                    req,
                                    peer,
                                    lanes: w.lanes.clamp(1, MAX_LANES as u8),
                                },
                            ),
                            false,
                        ));
                    } else {
                        w.req = None;
                    }
                }
            }
            let gap_ok = w
                .last_reopen
                .is_none_or(|t| now_ms >= t + REOPEN_MIN_GAP_MS);
            let lanes = w.lanes.clamp(1, MAX_LANES as u8);
            let reopen = |hub: PeerId| {
                (
                    hub,
                    Frame::Open {
                        req: 0,
                        peer,
                        lanes,
                    },
                )
            };
            match probing(&hub, &peer) {
                None => w.probing = None,
                Some(Stuck {
                    since: Some(since),
                    worked,
                }) => {
                    // A new run: the path went to Probing, or the hub path became
                    // Validated again, or a path in Probing turned out to have worked.
                    if w.probing
                        .is_none_or(|r| r.since != since || (worked && !r.worked))
                    {
                        w.probing = Some(Reopens {
                            since,
                            worked,
                            due: if worked { since } else { since + PROBING_MS },
                            first: None,
                            n: 0,
                        });
                    }
                    if let Some(r) = w.probing.as_mut()
                        && now_ms >= r.next()
                        && gap_ok
                    {
                        // The offsets run from the first open of the run as it went: one
                        // that waited for the 10 seconds moves the rest with it.
                        r.first.get_or_insert(now_ms);
                        r.n += 1;
                        w.last_reopen = Some(now_ms);
                        due.push((reopen(hub), false));
                    }
                }
                Some(Stuck {
                    since: None,
                    worked,
                }) => {
                    w.probing = None;
                    if worked && gap_ok && !self.handed.contains(&hub) {
                        self.handed.push(hub);
                        w.last_reopen = Some(now_ms);
                        due.push((reopen(hub), true));
                    }
                }
            }
        }
        // Relay draft 14: the lease's open, its resends given up with no set, is over.
        let sets = &self.sets;
        self.wants
            .retain(|k, w| !(w.lease_open && w.req.is_none() && !sets.contains_key(k)));
        // Re-opens get a request number of their own. One handed over while the hub path
        // is not Validated is not resent: it waits in K5P for a path, and one is enough
        // (§3's fourth case); the third case takes over when the hub path is back.
        let mut out = Vec::with_capacity(due.len());
        for ((hub, f), handed) in due {
            match f {
                Frame::Open { req: 0, peer, .. } => {
                    out.push(self.open(hub, peer, now_ms));
                    if handed && let Some(w) = self.wants.get_mut(&(hub, peer)) {
                        w.req = None;
                    }
                }
                f => {
                    self.counters.opens += 1;
                    out.push((hub, f));
                }
            }
        }
        out
    }

    /// §4, peer step 2: the relayed path an envelope from `hub` with `path_id` arrived on
    /// (the caller has checked step 1: its source is a Validated or Suspect path to that
    /// hub). Gives the peer the set names, the lane, and the source's name (§5).
    pub fn inbound(&self, hub: &PeerId, path_id: &PathId) -> Option<(PeerId, u8, [u8; 16])> {
        self.inbound.get(&(*hub, *path_id)).copied()
    }

    /// The id and the name a packet to `peer` on `lane` of the set at `hub` goes out
    /// under (the caller applies Paths §5's lane rule first).
    pub fn outbound<P: Provider>(
        &self,
        p: &P,
        hub: &PeerId,
        peer: &PeerId,
        lane: u8,
    ) -> Option<(PathId, [u8; 16])> {
        let s = self.sets.get(&(*hub, *peer))?;
        if lane >= s.lanes {
            return None;
        }
        let id = s.ids[usize::from(lane)].send_id;
        Some((id, name::name(p, hub, peer, &id)))
    }

    /// Where a reply to a relayed source goes (§5: back the way the packet came, under the
    /// receiver's `send_id` for that lane): the hub and the id, for a name this member
    /// gave or computed.
    pub fn route(&self, name: &[u8; 16]) -> Option<(PeerId, PeerId, u8, PathId)> {
        let &(hub, peer, lane) = self.names.get(name)?;
        let s = self.sets.get(&(hub, peer))?;
        Some((hub, peer, lane, s.ids[usize::from(lane)].send_id))
    }
}
