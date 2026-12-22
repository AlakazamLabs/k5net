//! Lane handles and counter blocks: sealing and opening a lane's packets on the lane's
//! own thread and on helper cores, without the endpoint.
//!
//! **What stays where.** A session's lanes stay owned by the session, each direction of
//! each lane behind a lock of its own. A [`TxLane`] or [`RxLane`] is a shared reference
//! to one of those locks and to the session's activity record; a lane's state is
//! never moved to another thread. The endpoint's own calls (`seal_ip_in_place`,
//! `datagram_in_place`, …) take the same locks, so the two paths share one counter, one
//! replay window and one key schedule. A [`SealBlock`] holds counters of one lane and
//! phase and a shared reference to that phase's key, never a lane secret.
//!
//! # Contracts for the loop that uses them
//!
//! 1. **The tick.** The loop calls [`Endpoint::tick`](crate::endpoint::Endpoint::tick) at
//!    least every 100 ms while any handle is in use: the timers of §5 and the failed-tag
//!    limit of §7 are decided there from the activity record the guards write. A
//!    handshake that `seal_ip_in_place` would start in the same call (`REKEY_AFTER`)
//!    starts at the next tick when the packet was sealed through a handle or a block.
//!    **The same tick is what erases a lane's previous key on time (§7).** A packet
//!    opened through a handle can move the lane's phase, and from its first packet
//!    under the new key the old one is due in 3 seconds. The endpoint's
//!    `next_deadline` is a snapshot taken without the lanes' locks: an answer given
//!    before that packet does not know of the new instant, and nothing wakes whoever
//!    asked. `tick` does not depend on that answer: it erases every lane key that is
//!    due whenever it runs. So with a handle in use, the loop must not sleep past
//!    100 ms on any `next_deadline` it was given, and the key then leaves memory at
//!    most 100 ms after its instant. (No packet opens under it after the instant in
//!    any case: every open erases a due key first, under the lane's lock.) With no
//!    handle in use every packet is opened by the endpoint's own caller, which asks
//!    `next_deadline` again before it sleeps.
//! 2. **A guard is held for one batch**, not across a blocking call, and never while
//!    calling the endpoint or waiting for a lock the endpoint's caller may hold: the
//!    endpoint takes a lane's lock to erase it, and would wait for the batch.
//! 3. **Erasure.** When the endpoint erases a session (its `REJECT_AFTER`, the integrity
//!    limit, a restricted session when a normal one is Established, a peer removed from
//!    the roster), it takes each lane's lock, wipes the lane's state where it lies, and
//!    the lane is gone: every later call on a handle of it answers [`Gone`] (or
//!    [`SealRefused::Gone`], [`Opened::Gone`]). So a key outlives its erasure moment by
//!    at most one batch on one thread. **Blocks:** a block's next
//!    [`SealBlock::seal_in_place`] after the erasure is refused and drops the block's
//!    reference to its phase key; the key itself is wiped when the last reference goes,
//!    which is within [`BLOCK_MS`] of the block's reservation if the loop drops a block
//!    that is used up or refused (contract 6 below), or at that next call.
//! 4. **What a receiving handle does not open:** a probe, an empty packet, a packet of
//!    another session or lane, a class that is not 0 or 2, anything malformed, and any
//!    packet of a session that carries no data or is with a hub. It answers
//!    [`Opened::ToEndpoint`] with the datagram untouched, and the loop gives it to
//!    `datagram_in_place`. A control frame on lane 0 can only be told from an IP packet
//!    after decryption: the handle then seals it back as it was (same key, same nonce,
//!    same bytes), takes nothing into the replay window, and answers `ToEndpoint` too.
//!    Lane 0's control traffic stays the endpoint's.
//! 5. **A handle is of one session.** A new session has new handles: the loop asks for
//!    them when it sees `Event::Established`, and drops the old ones on `Gone`.
//! 6. **Which session.** [`Endpoint::tx_lane`](crate::endpoint::Endpoint::tx_lane) picks
//!    the session `seal_ip_in_place` would use. When that rule would now pick another
//!    session (a newer normal session is current, the peer's lease is out, the session is
//!    at its `REJECT_AFTER` or its integrity limit), the old handle answers **`Gone`**:
//!    [`TxLane::lock`] gives `Err(Gone)`, and a guard already held refuses with
//!    [`SealRefused::Gone`] from its next [`TxGuard::seal_in_place`] or
//!    [`TxGuard::reserve`]. The loop asks for the new handle; if there is none,
//!    `seal_ip_in_place` gives the refusal it gives (and starts the handshake it starts).
//!    Blocks already reserved still seal until their deadline (the receiver keeps the
//!    old session as previous), unless the session is erased, the peer's lease is out or
//!    the session's integrity limit is reached: a block then refuses as a handle does.
//! 7. **A block's packets reach the receiver before 8192 later packets of that lane
//!    do,** or they are dropped. Two rules of the receiver give the same bound: its
//!    replay window covers 8192 counters (§6), and it erases the key of the phase before
//!    after 8192 packets accepted under the current one (§7). So a block reserved just
//!    before the phase moved on, and sealed late, is lost for its phase as well as for
//!    its counter. The limits here (at most [`BLOCK_MAX`] counters a block, at most 4
//!    blocks of a lane out) keep inside it when helpers seal and send promptly; a loop
//!    that parks a block does not.
//! 8. **The last phase.** When a lane reaches the phase limit of §7 it seals nothing
//!    more: a guard answers [`SealRefused::NeedsHandshake`], and the endpoint starts the
//!    new handshake at its next tick (contract 1).
//!
//! **Blocks** (section 4): at most [`BLOCK_MAX`] counters, sealing nothing from
//! [`BLOCK_MS`] after the reservation, all of one phase (a reservation that would cross
//! the 60-second or the 2^22 limit moves the phase first), and counted as sent. **The
//! loop keeps rule 6: at most 4 blocks of one lane are out at once**, and a block is
//! dropped when it is used up or refused; `k5-p` enforces the others.
//!
//! Nothing here allocates per packet.

use core::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use k5p_crypto::{AeadAlg, Provider, TAG_LEN};

use crate::endpoint::Heard;
use crate::keys::{LaneKey, transport_nonce};
use crate::lane::{RecvDrop, RecvLane, SendError, SendLane};
use crate::wire::{Class, TRANSPORT_HEADER_LEN, Transport, TransportHeader, is_control_frame};

pub use crate::lane::{BLOCK_MAX, BLOCK_MS};

/// "None" in the record's instants, which hold `ms + 1`.
const NONE: u64 = 0;

fn enc(ms: u64) -> u64 {
    ms.saturating_add(1)
}

fn dec(v: u64) -> Option<u64> {
    (v != NONE).then(|| v - 1)
}

/// Moves an instant forward, never back. The common case (already there) only reads,
/// so lanes on several cores don't write the record's cache line per packet.
fn raise(a: &AtomicU64, ms: u64) {
    let v = enc(ms);
    if a.load(Ordering::Relaxed) < v {
        a.fetch_max(v, Ordering::Relaxed);
    }
}

/// One session's activity, shared by its lanes and the endpoint (design section 3.3):
/// what the session's timers need, written by whoever seals or opens, read by the
/// endpoint in its timer call. Plain atomic counters, each written only when it changes.
pub(crate) struct Activity {
    /// The session's keys are erased, or are to be at the next tick (the integrity
    /// limit was reached on a lane thread).
    erased: AtomicBool,
    /// It is the session `seal_ip_in_place` would use: the peer's current normal one.
    current: AtomicBool,
    /// The peer's lease is out: a normal session carries no data meanwhile (§9.3).
    lease_out: AtomicBool,
    /// A lane reached the phase limit of §7; the tick starts the handshake and clears it.
    needs_handshake: AtomicBool,
    /// The last instant a packet authenticated.
    last_auth: AtomicU64,
    /// Since when the session is a previous one (§5 `KEEP_PREVIOUS`); none while it is
    /// not.
    previous_since: AtomicU64,
    /// The first instant at which a non-empty packet that counts authenticated on a
    /// session with this peer that is newer than this one (§5 `KEEP_PREVIOUS`, drafts
    /// 94 and 100): the peer has been seen to use a newer session. None until then, and
    /// until then a previous session's 10 s do not begin.
    superseded: Arc<AtomicU64>,
    /// The `superseded` records of the sessions with this peer that are older than this
    /// one and still wait, each with the instant from which a non-empty packet here
    /// counts for it (draft 100: 5 s after that session became Established). Each is
    /// marked at this session's first non-empty packet at or after its instant, and
    /// then leaves the list.
    older: Mutex<Vec<(Arc<AtomicU64>, u64)>>,
    /// The earliest of those instants, if the list holds any: a packet before it has
    /// nothing to mark, and takes no lock.
    older_due: AtomicU64,
    /// The instant of the latest non-empty packet that authenticated on this session.
    last_non_empty: AtomicU64,
    /// Since when a non-empty packet has gone unanswered by anything authentic (what
    /// arms `DEAD_AFTER`).
    unanswered: AtomicU64,
    /// The same instant, for the run of unanswered sends that `DEAD_AFTER` fires for
    /// (§5, draft 82): set and cleared as `unanswered` is, and cleared too when the
    /// handshake `DEAD_AFTER` started is over with the session still current, so that
    /// only a non-empty packet sent after that starts the next 15 s. The session is dead
    /// by `unanswered` all the while.
    run: AtomicU64,
    /// Whether this is a restricted session that is the machine's only session with its
    /// peer (§8.5): the endpoint says so, and takes it back when another session counts.
    only: AtomicBool,
    /// The 15 s of a restricted only-session (§8.5, draft 103): the instant of the first
    /// non-empty packet sent while `only`, since a packet last authenticated here. A
    /// packet sent while another session counted begins none, and it is dropped when one
    /// counts again.
    only_run: AtomicU64,
    /// Since when a non-empty packet has been received with nothing sent after it (what
    /// arms `KEEPALIVE_AFTER`).
    unacknowledged: AtomicU64,
    /// The last instant a packet was sealed through a handle or reserved in a block:
    /// "something to send" for `REKEY_AFTER`, decided at the tick (contract 1).
    handle_sent: AtomicU64,
    /// Failed tags: the session's one counter of §7, shared by its lanes.
    failed: AtomicU64,
    /// The integrity limit of the session's suite.
    limit: u64,
}

impl Activity {
    pub(crate) fn new(limit: u64) -> Self {
        Activity {
            erased: AtomicBool::new(false),
            current: AtomicBool::new(false),
            lease_out: AtomicBool::new(false),
            needs_handshake: AtomicBool::new(false),
            last_auth: AtomicU64::new(NONE),
            previous_since: AtomicU64::new(NONE),
            superseded: Arc::new(AtomicU64::new(NONE)),
            older: Mutex::new(Vec::new()),
            older_due: AtomicU64::new(NONE),
            last_non_empty: AtomicU64::new(NONE),
            unanswered: AtomicU64::new(NONE),
            run: AtomicU64::new(NONE),
            only: AtomicBool::new(false),
            only_run: AtomicU64::new(NONE),
            unacknowledged: AtomicU64::new(NONE),
            handle_sent: AtomicU64::new(NONE),
            failed: AtomicU64::new(0),
            limit,
        }
    }

    pub(crate) fn is_erased(&self) -> bool {
        self.erased.load(Ordering::SeqCst)
    }

    pub(crate) fn set_erased(&self) {
        self.erased.store(true, Ordering::SeqCst);
    }

    pub(crate) fn set_current(&self, current: bool) {
        self.current.store(current, Ordering::SeqCst);
    }

    pub(crate) fn is_current(&self) -> bool {
        self.current.load(Ordering::SeqCst)
    }

    pub(crate) fn set_lease_out(&self, out: bool) {
        self.lease_out.store(out, Ordering::SeqCst);
    }

    pub(crate) fn lease_out(&self) -> bool {
        self.lease_out.load(Ordering::SeqCst)
    }

    /// A lane reached the phase limit of §7: the session needs a new handshake.
    pub(crate) fn set_needs_handshake(&self) {
        self.needs_handshake.store(true, Ordering::SeqCst);
    }

    /// Whether a lane asked for a new handshake since this was last asked; asking
    /// clears it.
    pub(crate) fn take_needs_handshake(&self) -> bool {
        self.needs_handshake.swap(false, Ordering::SeqCst)
    }

    /// What a guard answers when its lane refused to seal or reserve, with the mark for
    /// the tick where the lane needs a new handshake.
    fn refused(&self, e: SendError) -> SealRefused {
        match e {
            SendError::NeedsHandshake => {
                self.set_needs_handshake();
                SealRefused::NeedsHandshake
            }
            SendError::Crypto => SealRefused::Crypto,
            SendError::Unpadded => SealRefused::NotAllowed,
        }
    }

    pub(crate) fn last_auth(&self) -> Option<u64> {
        dec(self.last_auth.load(Ordering::Relaxed))
    }

    /// The session became a previous one at `ms`.
    pub(crate) fn set_previous(&self, ms: u64) {
        self.previous_since.store(enc(ms), Ordering::SeqCst);
    }

    /// A previous session's limit (§5 `KEEP_PREVIOUS`, drafts 68 and 94): 10 s after the
    /// latest of the last packet that authenticated on it, its becoming previous, and
    /// the first non-empty packet that authenticated on a newer session with the peer.
    /// **None while no such packet has: the 10 s do not begin until the peer has been
    /// seen to use a newer session,** and until then the session is kept (to its
    /// `REJECT_AFTER`). None for a session that is not previous.
    pub(crate) fn previous_limit(&self) -> Option<u64> {
        let since = dec(self.previous_since.load(Ordering::SeqCst))?;
        let superseded = dec(self.superseded.load(Ordering::SeqCst))?;
        let heard = self.last_auth().map_or(since, |t| t.max(since));
        Some(heard.max(superseded) + crate::session::KEEP_PREVIOUS_QUIET_MS)
    }

    /// Whether a previous session's limit is reached at `now_ms`
    /// ([`previous_limit`](Self::previous_limit)). From that instant nothing is sent or
    /// accepted on it, whether or not the timer that erases its keys has run. Never for
    /// a session that is not previous.
    pub(crate) fn previous_over(&self, now_ms: u64) -> bool {
        self.previous_limit().is_some_and(|limit| now_ms >= limit)
    }

    /// The session's 10 s as a previous one need no sight of the peer on a newer
    /// session: they begin at `ms`, when it becomes previous.
    pub(crate) fn mark_superseded(&self, ms: u64) {
        let _ = self
            .superseded
            .compare_exchange(NONE, enc(ms), Ordering::SeqCst, Ordering::SeqCst);
    }

    /// This session's record of when the peer was first seen to use a newer one: a
    /// newer session is given it ([`add_older`](Self::add_older)).
    pub(crate) fn superseded_cell(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.superseded)
    }

    /// `cell` is the record of a session with this peer that is older than this one,
    /// and `not_before` the instant from which a non-empty packet on this session
    /// counts for it (§5 `KEEP_PREVIOUS`, draft 100: 5 s after the older session became
    /// Established here; what the peer sends on a newer session sooner, it may send for
    /// want of a session of its own). The record is marked at this session's first
    /// non-empty packet at or after that instant; at once, with the latest such
    /// packet's instant, if one has come.
    pub(crate) fn add_older(&self, cell: Arc<AtomicU64>, not_before: u64) {
        let mut older = self.older.lock().unwrap_or_else(PoisonError::into_inner);
        match dec(self.last_non_empty.load(Ordering::SeqCst)) {
            Some(at) if at >= not_before => {
                let _ = cell.compare_exchange(NONE, enc(at), Ordering::SeqCst, Ordering::SeqCst);
            }
            _ => {
                older.push((cell, not_before));
                let due = older.iter().map(|(_, t)| enc(*t)).min().unwrap_or(NONE);
                self.older_due.store(due, Ordering::SeqCst);
            }
        }
    }

    /// A non-empty packet authenticated on this session: every older session with the
    /// peer for which it counts is told that the peer uses a newer one (§5, drafts 94
    /// and 100).
    fn note_non_empty(&self, now_ms: u64) {
        raise(&self.last_non_empty, now_ms);
        let due = self.older_due.load(Ordering::Relaxed);
        if due == NONE || enc(now_ms) < due {
            return;
        }
        let mut older = self.older.lock().unwrap_or_else(PoisonError::into_inner);
        older.retain(|(cell, not_before)| {
            if now_ms < *not_before {
                return true;
            }
            let _ = cell.compare_exchange(NONE, enc(now_ms), Ordering::SeqCst, Ordering::SeqCst);
            false
        });
        let due = older.iter().map(|(_, t)| enc(*t)).min().unwrap_or(NONE);
        self.older_due.store(due, Ordering::SeqCst);
    }

    pub(crate) fn unanswered_since(&self) -> Option<u64> {
        dec(self.unanswered.load(Ordering::Relaxed))
    }

    /// Since when the run `DEAD_AFTER` fires for has lasted, if one is under way.
    pub(crate) fn run_since(&self) -> Option<u64> {
        dec(self.run.load(Ordering::Relaxed))
    }

    /// The handshake `DEAD_AFTER` started is over and the session is still current (§5,
    /// draft 82): the run is over, and the next non-empty packet sent starts another.
    pub(crate) fn run_over(&self) {
        self.run.store(NONE, Ordering::Relaxed);
    }

    pub(crate) fn unacknowledged_since(&self) -> Option<u64> {
        dec(self.unacknowledged.load(Ordering::Relaxed))
    }

    pub(crate) fn handle_sent(&self) -> Option<u64> {
        dec(self.handle_sent.load(Ordering::Relaxed))
    }

    pub(crate) fn failed(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }

    pub(crate) fn limit_reached(&self) -> bool {
        self.failed() >= self.limit
    }

    #[cfg(test)]
    pub(crate) fn set_failed(&self, n: u64) {
        self.failed.store(n, Ordering::Relaxed);
    }

    /// A packet was sealed at `now_ms`: nothing is owed a keepalive any more, and a
    /// non-empty one arms `DEAD_AFTER` if nothing does yet (§5). A probe is empty here.
    pub(crate) fn note_sent(&self, now_ms: u64, non_empty: bool, through_handle: bool) {
        if self.unacknowledged.load(Ordering::Relaxed) != NONE {
            self.unacknowledged.store(NONE, Ordering::Relaxed);
        }
        if non_empty && self.unanswered.load(Ordering::Relaxed) == NONE {
            let _ = self.unanswered.compare_exchange(
                NONE,
                enc(now_ms),
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        if non_empty && self.run.load(Ordering::Relaxed) == NONE {
            let _ =
                self.run
                    .compare_exchange(NONE, enc(now_ms), Ordering::Relaxed, Ordering::Relaxed);
        }
        if non_empty
            && self.only.load(Ordering::Relaxed)
            && self.only_run.load(Ordering::Relaxed) == NONE
        {
            let _ = self.only_run.compare_exchange(
                NONE,
                enc(now_ms),
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        if through_handle {
            raise(&self.handle_sent, now_ms);
        }
    }

    /// The endpoint says whether this restricted session is the machine's only session
    /// with its peer (§8.5, draft 103). While it is not, no run of its 15 s begins, and
    /// one under way is dropped.
    pub(crate) fn set_only(&self, only: bool) {
        if self.only.load(Ordering::Relaxed) != only {
            self.only.store(only, Ordering::Relaxed);
        }
        if !only && self.only_run.load(Ordering::Relaxed) != NONE {
            self.only_run.store(NONE, Ordering::Relaxed);
        }
    }

    /// Since when a non-empty packet sent on this restricted only-session has gone
    /// unanswered (§8.5, draft 103), if one has.
    pub(crate) fn only_run_since(&self) -> Option<u64> {
        dec(self.only_run.load(Ordering::Relaxed))
    }

    /// A packet authenticated at `now_ms`: the peer is heard, whatever the packet is.
    pub(crate) fn note_heard(&self, now_ms: u64) {
        raise(&self.last_auth, now_ms);
        if self.unanswered.load(Ordering::Relaxed) != NONE {
            self.unanswered.store(NONE, Ordering::Relaxed);
        }
        if self.only_run.load(Ordering::Relaxed) != NONE {
            self.only_run.store(NONE, Ordering::Relaxed);
        }
        if self.run.load(Ordering::Relaxed) != NONE {
            self.run.store(NONE, Ordering::Relaxed);
        }
    }

    /// A non-empty packet that is not a probe was taken at `now_ms`: one empty packet is
    /// owed 10 s after the first such since this machine last sent (§5).
    pub(crate) fn note_owed(&self, now_ms: u64) {
        self.note_non_empty(now_ms);
        if self.unacknowledged.load(Ordering::Relaxed) == NONE {
            let _ = self.unacknowledged.compare_exchange(
                NONE,
                enc(now_ms),
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
    }

    /// A tag failed. True if that reached the integrity limit: the session is then
    /// marked erased, and the endpoint wipes it at its next tick.
    pub(crate) fn note_failed(&self) -> bool {
        let n = self.failed.fetch_add(1, Ordering::Relaxed) + 1;
        if n >= self.limit {
            self.set_erased();
            return true;
        }
        false
    }
}

/// One direction of one lane: its state, `None` once erased.
pub(crate) type Cell<L> = Arc<Mutex<Option<L>>>;

/// Takes a lane's lock whatever a panicking holder left: erasure must wipe either way.
pub(crate) fn lock_any<L>(cell: &Mutex<Option<L>>) -> MutexGuard<'_, Option<L>> {
    cell.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Wipes a lane's state where it lies: its keys are dropped, which wipes them
/// (`Zeroizing`, and AWS-LC cleanses a prepared key's context).
pub(crate) fn wipe<L>(cell: &Mutex<Option<L>>) {
    *lock_any(cell) = None;
}

/// The lane was erased, or its session is no longer the one to use: ask the endpoint
/// for a new handle (contracts 3 and 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gone;

/// Why a handle or a guard refused to seal or reserve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealRefused {
    /// The lane was erased, or its session is no longer the one `seal_ip_in_place`
    /// would use (contract 6): ask for a new handle. The packet is left as it was.
    Gone,
    /// What `seal_ip_in_place` refuses with `Refused::NotAllowed`: a class version 1
    /// doesn't send, an unpadded packet, IP to a hub.
    NotAllowed,
    /// The lane is at the phase limit of §7 and seals nothing more. The endpoint starts
    /// a new handshake at its next tick (contract 8); the packet is left as it was.
    NeedsHandshake,
    /// The provider could not seal. Nothing must be sent: the packet holds no
    /// ciphertext.
    Crypto,
    /// A block of no counters, or of more than [`BLOCK_MAX`] (rule 1).
    BlockSize,
}

/// Why a block refused to seal. The packet is left as it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// The session was erased (rule 7), the peer's lease is out, or the session's
    /// integrity limit is reached.
    Gone,
    /// [`BLOCK_MS`] have passed since the block was reserved (rule 2).
    Expired,
    /// Every counter of the block is used.
    UsedUp,
    /// The packet is not a header, a whole number of 16-byte blocks and a tag.
    Unpadded,
    /// The provider could not seal. The counter is not used and nothing must be sent:
    /// the packet holds no ciphertext.
    Crypto,
}

/// Watches whether a key is still held in memory, without holding it: for tests and
/// status. A key that is no longer held has been wiped.
#[derive(Clone, Debug)]
pub struct KeyWatch(Weak<LaneKey>);

impl KeyWatch {
    /// Whether anything still holds the key.
    pub fn is_held(&self) -> bool {
        self.0.strong_count() > 0
    }
}

/// The sending side of one lane of one session, for the lane's own thread. `Send`,
/// cheap to clone. See the module's contracts.
#[derive(Clone)]
pub struct TxLane {
    cell: Cell<SendLane>,
    activity: Arc<Activity>,
    session: u32,
    remote_index: u32,
    hub: bool,
    ends_ms: u64,
}

impl TxLane {
    pub(crate) fn new(
        cell: Cell<SendLane>,
        activity: Arc<Activity>,
        session: u32,
        remote_index: u32,
        hub: bool,
        ends_ms: u64,
    ) -> Self {
        TxLane {
            cell,
            activity,
            session,
            remote_index,
            hub,
            ends_ms,
        }
    }

    /// Whether the session is still the one `seal_ip_in_place` would use (contract 6),
    /// as far as can be told without the time.
    fn in_use(&self) -> bool {
        !self.activity.is_erased()
            && self.activity.is_current()
            && !self.activity.lease_out()
            && !self.activity.limit_reached()
    }

    /// Locks the lane for a batch. `Err(Gone)` once the lane is erased or its session is
    /// no longer the one to send data on (contracts 3 and 6).
    pub fn lock(&self) -> Result<TxGuard<'_>, Gone> {
        if !self.in_use() {
            return Err(Gone);
        }
        let guard = self.cell.lock().map_err(|_| Gone)?;
        if guard.is_none() {
            return Err(Gone);
        }
        Ok(TxGuard {
            lane: guard,
            handle: self,
        })
    }

    /// This machine's index of the session (for `Datagram::session`).
    pub fn session(&self) -> u32 {
        self.session
    }
}

/// A sending lane, locked for one batch.
pub struct TxGuard<'a> {
    lane: MutexGuard<'a, Option<SendLane>>,
    handle: &'a TxLane,
}

impl TxGuard<'_> {
    /// The lane, while its session is still the one to use at `now_ms`.
    fn live(&mut self, now_ms: u64) -> Result<&mut SendLane, SealRefused> {
        let h = self.handle;
        if !h.in_use() || now_ms >= h.ends_ms {
            return Err(SealRefused::Gone);
        }
        self.lane.as_mut().ok_or(SealRefused::Gone)
    }

    /// Seals one IP packet where it lies, exactly as `seal_ip_in_place` does for the same
    /// session, lane and class: the same header, counter, key update and bytes, and the
    /// same refusals ([`SealRefused::NotAllowed`] where it gives `Refused::NotAllowed`).
    /// `packet` is the whole transport packet: 16 bytes for the header, the plaintext
    /// padded to a multiple of 16 bytes, 16 bytes for the tag. On a refusal it is left
    /// as it was. Counts in the session's activity record as a packet sent at `now_ms`
    /// (contract 1 for `REKEY_AFTER`). On `Ok`, the packet's counter, for a sender that
    /// counts what it put on the wire by counter (`k5p-paths-v1.md` §7.3's lane records;
    /// the session is [`TxLane::session`]).
    pub fn seal_in_place<P: Provider>(
        &mut self,
        p: &P,
        class: Class,
        packet: &mut [u8],
        now_ms: u64,
    ) -> Result<u64, SealRefused> {
        let h = self.handle;
        let lane = self.live(now_ms)?;
        if matches!(class, Class::Stream | Class::Reserved)
            || packet.len() < TRANSPORT_HEADER_LEN + TAG_LEN
        {
            return Err(SealRefused::NotAllowed);
        }
        let plaintext = &packet[TRANSPORT_HEADER_LEN..packet.len() - TAG_LEN];
        let non_empty = !plaintext.is_empty();
        // §6: a session with a hub carries no IP; empty packets and control frames only.
        let control_traffic =
            class == Class::Ip && (!non_empty || (lane.lane() == 0 && is_control_frame(plaintext)));
        if h.hub && !control_traffic {
            return Err(SealRefused::NotAllowed);
        }
        lane.seal_in_place(p, class, false, h.remote_index, packet, now_ms)
            .map_err(|e| h.activity.refused(e))?;
        h.activity.note_sent(now_ms, non_empty, true);
        Ok(crate::endpoint::counter_in(packet))
    }

    /// Reserves a block of `n` counters (1 to [`BLOCK_MAX`]) for a helper core, sealing
    /// packets of `class` until [`BLOCK_MS`] from `now_ms` (section 4, rules 1 to 4: all
    /// one phase, the phase moved first if it would end inside the block, the counters
    /// counted as sent at `now_ms`). Refused as [`seal_in_place`](Self::seal_in_place)
    /// refuses, and on a session with a hub (no IP).
    pub fn reserve<P: Provider>(
        &mut self,
        p: &P,
        class: Class,
        n: u32,
        now_ms: u64,
    ) -> Result<SealBlock, SealRefused> {
        let h = self.handle;
        let lane = self.live(now_ms)?;
        if n == 0 || n > BLOCK_MAX {
            return Err(SealRefused::BlockSize);
        }
        if matches!(class, Class::Stream | Class::Reserved) || h.hub {
            return Err(SealRefused::NotAllowed);
        }
        let r = lane
            .reserve(p, n, now_ms)
            .map_err(|e| h.activity.refused(e))?;
        h.activity.note_sent(now_ms, true, true);
        Ok(SealBlock {
            key: Some(r.key),
            activity: Arc::clone(&h.activity),
            alg: lane.alg(),
            lane: lane.lane(),
            phase: r.phase,
            class,
            receiver_index: h.remote_index,
            next: r.first,
            end: r.first + u64::from(n),
            deadline_ms: r.deadline_ms,
            session: h.session,
            refused: None,
        })
    }

    /// The counter the next packet will have.
    pub fn next_counter(&self) -> Option<u64> {
        self.lane.as_ref().map(SendLane::next_counter)
    }

    /// The phase the next packet will be sealed in, unless that packet moves it on.
    pub fn phase(&self) -> Option<u16> {
        self.lane.as_ref().map(SendLane::phase)
    }

    /// How many packets the current phase has carried, reserved counters included.
    pub fn sent_in_phase(&self) -> Option<u64> {
        self.lane.as_ref().map(SendLane::sent_in_phase)
    }

    /// Watches the current phase's key.
    pub fn key_watch(&self) -> Option<KeyWatch> {
        self.lane
            .as_ref()
            .map(|l| KeyWatch(Arc::downgrade(l.shared_key())))
    }
}

/// Counters `next .. end` of one lane and one phase, and a shared reference to that
/// phase's key: no lane secret. `Send`. See the module's rules for blocks.
pub struct SealBlock {
    key: Option<Arc<LaneKey>>,
    activity: Arc<Activity>,
    alg: AeadAlg,
    lane: u8,
    phase: u8,
    class: Class,
    receiver_index: u32,
    next: u64,
    end: u64,
    deadline_ms: u64,
    session: u32,
    /// Why the block let its key go, once it has.
    refused: Option<BlockError>,
}

impl SealBlock {
    /// Lets the key go, for good, and says why.
    fn end_with(&mut self, why: BlockError) -> BlockError {
        self.key = None;
        *self.refused.get_or_insert(why)
    }

    /// Seals one packet with the block's next counter, as `seal_ip_in_place` does (the
    /// same header and bytes it would give with that counter), and returns the counter.
    /// Refuses when the session was erased, [`BLOCK_MS`] have passed since the block was
    /// reserved, or the block is used up (and then lets go of the key at once), or when
    /// the packet isn't padded; the packet is then left as it was.
    pub fn seal_in_place<P: Provider>(
        &mut self,
        p: &P,
        packet: &mut [u8],
        now_ms: u64,
    ) -> Result<u64, BlockError> {
        if let Some(why) = self.refused {
            return Err(why);
        }
        // As a sending handle refuses, but for "current": a block of a session that
        // became previous still seals until its deadline (contract 6).
        if self.activity.is_erased() || self.activity.lease_out() || self.activity.limit_reached() {
            return Err(self.end_with(BlockError::Gone));
        }
        if now_ms >= self.deadline_ms {
            return Err(self.end_with(BlockError::Expired));
        }
        if self.next >= self.end {
            return Err(self.end_with(BlockError::UsedUp));
        }
        if packet.len() < TRANSPORT_HEADER_LEN + TAG_LEN
            || !(packet.len() - TRANSPORT_HEADER_LEN - TAG_LEN).is_multiple_of(16)
        {
            return Err(BlockError::Unpadded);
        }
        let Some(key) = self.key.as_ref() else {
            return Err(self.end_with(BlockError::Gone));
        };
        let counter = self.next;
        let header = TransportHeader {
            class: self.class,
            probe: false,
            lane: self.lane,
            phase: self.phase,
            receiver_index: self.receiver_index,
            counter,
        }
        .encode();
        let (head, rest) = packet.split_at_mut(TRANSPORT_HEADER_LEN);
        let (body, tag_out) = rest.split_at_mut(rest.len() - TAG_LEN);
        head.copy_from_slice(&header);
        let nonce = transport_nonce(&key.iv, counter);
        let Ok(tag) = key.seal(p, self.alg, &nonce, &header, body) else {
            // The counter is not used, and the packet must not be sent.
            return Err(BlockError::Crypto);
        };
        tag_out.copy_from_slice(&tag);
        self.next += 1;
        if self.next >= self.end {
            // Used up: the key is let go now rather than at the next call.
            self.key = None;
            self.refused = Some(BlockError::UsedUp);
        }
        Ok(counter)
    }

    /// Counters left (none once the block has let its key go).
    pub fn remaining(&self) -> u32 {
        if self.key.is_none() {
            return 0;
        }
        (self.end - self.next) as u32
    }

    /// Splits off the first `k` counters (at most what is left) as a block of their own,
    /// with the same phase key and deadline.
    pub fn split_off_front(&mut self, k: u32) -> SealBlock {
        let k = u64::from(k.min(self.remaining()));
        let front = SealBlock {
            key: if k == 0 { None } else { self.key.clone() },
            activity: Arc::clone(&self.activity),
            alg: self.alg,
            lane: self.lane,
            phase: self.phase,
            class: self.class,
            receiver_index: self.receiver_index,
            next: self.next,
            end: self.next + k,
            deadline_ms: self.deadline_ms,
            session: self.session,
            refused: (k == 0).then(|| self.refused.unwrap_or(BlockError::UsedUp)),
        };
        self.next += k;
        front
    }

    /// This machine's index of the session it belongs to (for `Datagram::session`).
    pub fn session(&self) -> u32 {
        self.session
    }

    /// The counters the block still holds.
    pub fn counters(&self) -> Range<u64> {
        if self.key.is_none() {
            return self.end..self.end;
        }
        self.next..self.end
    }

    /// Watches the phase key the block holds.
    pub fn key_watch(&self) -> KeyWatch {
        KeyWatch(self.key.as_ref().map_or_else(Weak::new, Arc::downgrade))
    }
}

/// What a receiving handle did with a datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opened {
    /// An IP packet: where its plaintext (with its padding) now lies in the datagram's
    /// buffer, and what the path manager needs. Erasing it when done is the caller's.
    Ip {
        /// The plaintext.
        range: Range<usize>,
        /// The packet as the path rules count it.
        heard: Heard,
    },
    /// Not for this handle (contract 4): the datagram is untouched; give it to
    /// `datagram_in_place`.
    ToEndpoint,
    /// Dropped, and why; counted as `datagram_in_place` counts it. The datagram holds
    /// nothing to use.
    Dropped(RecvDrop),
    /// The lane was erased: the datagram is untouched (give it to `datagram_in_place`,
    /// which counts it) and ask the endpoint for the new session's handle.
    Gone,
}

/// The receiving side of one lane of one session, for the lane's own thread. `Send`,
/// cheap to clone. See the module's contracts.
#[derive(Clone)]
pub struct RxLane {
    cell: Cell<RecvLane>,
    activity: Arc<Activity>,
    drops: Arc<AtomicU64>,
    peer: [u8; 16],
    session: u32,
    lane: u8,
    /// Whether the session is normal (else it carries no data) and not with a hub.
    data: bool,
    ends_ms: u64,
}

impl RxLane {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        cell: Cell<RecvLane>,
        activity: Arc<Activity>,
        drops: Arc<AtomicU64>,
        peer: [u8; 16],
        session: u32,
        lane: u8,
        data: bool,
        ends_ms: u64,
    ) -> Self {
        RxLane {
            cell,
            activity,
            drops,
            peer,
            session,
            lane,
            data,
            ends_ms,
        }
    }

    /// Locks the lane for a batch. `Err(Gone)` once the lane is erased.
    pub fn lock(&self) -> Result<RxGuard<'_>, Gone> {
        if self.activity.is_erased() {
            return Err(Gone);
        }
        let guard = self.cell.lock().map_err(|_| Gone)?;
        if guard.is_none() {
            return Err(Gone);
        }
        Ok(RxGuard {
            lane: guard,
            handle: self,
        })
    }

    /// This machine's index of the session.
    pub fn session(&self) -> u32 {
        self.session
    }

    /// The lane.
    pub fn lane(&self) -> u8 {
        self.lane
    }
}

/// A receiving lane, locked for one batch.
pub struct RxGuard<'a> {
    lane: MutexGuard<'a, Option<RecvLane>>,
    handle: &'a RxLane,
}

impl RxGuard<'_> {
    /// Opens a transport packet of this lane where it lies, as `datagram_in_place` does
    /// for an IP packet: the same checks, in the same order, against the same replay
    /// window and keys, with the same effect on the session's timers and its failed-tag
    /// count. What it does not open is in contract 4.
    pub fn open_in_place<P: Provider>(
        &mut self,
        p: &P,
        datagram: &mut [u8],
        now_ms: u64,
    ) -> Opened {
        let h = self.handle;
        let Ok(t) = Transport::parse(datagram) else {
            return Opened::ToEndpoint;
        };
        let header = t.header;
        let empty = datagram.len() == TRANSPORT_HEADER_LEN + TAG_LEN;
        if header.receiver_index != h.session
            || header.lane != h.lane
            || header.probe
            || !matches!(header.class, Class::Ip | Class::LatencyCritical)
            || empty
            || !h.data
            || h.activity.lease_out()
        {
            return Opened::ToEndpoint;
        }
        if h.activity.is_erased()
            || h.activity.limit_reached()
            || now_ms >= h.ends_ms
            || h.activity.previous_over(now_ms)
        {
            return Opened::Gone;
        }
        let Some(lane) = self.lane.as_mut() else {
            return Opened::Gone;
        };
        // On lane 0 a class 0 plaintext that begins with the marker is a control frame
        // (§8.1): the endpoint's.
        let control_possible = h.lane == 0 && header.class == Class::Ip;
        let (aad, sealed) = datagram.split_at_mut(TRANSPORT_HEADER_LEN);
        let opened = lane.open_unless(p, &header, aad, sealed, now_ms, |plain| {
            control_possible && is_control_frame(plain)
        });
        match opened {
            Ok(Some(len)) => {
                h.activity.note_heard(now_ms);
                h.activity.note_owed(now_ms);
                Opened::Ip {
                    range: TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + len,
                    heard: Heard {
                        peer: h.peer,
                        session: h.session,
                        lane: h.lane,
                        empty: false,
                    },
                }
            }
            Ok(None) => Opened::ToEndpoint,
            Err(e) => {
                if e == RecvDrop::Auth {
                    h.activity.note_failed();
                }
                h.drops.fetch_add(1, Ordering::Relaxed);
                Opened::Dropped(e)
            }
        }
    }

    /// The lane's current phase, modulo 256.
    pub fn phase(&self) -> Option<u8> {
        self.lane.as_ref().map(RecvLane::phase)
    }

    /// Whether the previous phase's key is still held.
    pub fn has_previous_key(&self) -> bool {
        self.lane.as_ref().is_some_and(RecvLane::has_previous_key)
    }
}
