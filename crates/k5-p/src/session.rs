//! An established session and a peer's set of sessions (`spec/k5p-v1.md` §5, §6 and
//! §9.3).
//!
//! [`Session`] is one session's keys, lanes, counters and timers: what may be sent on
//! it, what is accepted from it, and when it ends. [`PeerSessions`] holds the sessions
//! this machine has with one peer: the current normal one, the previous ones (at most four), and the
//! two slots for sessions that carry no data.
//!
//! Nothing here decides where a packet is sent: that is the path rules' business.

use core::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use k5p_crypto::{CryptoError, Provider, TAG_LEN, Zeroizing};
use zeroize::Zeroize;

use crate::handle::{Activity, Cell, RxLane, TxLane, lock_any, wipe};
use crate::keys::{SessionSecrets, lane_secret};
use crate::lane::{Accepted, MARKS, Mark, NO_ERASE_DUE, RecvDrop, RecvLane, SendError, SendLane};
use crate::state::aead_of;
use crate::wire::{Class, Suite, TRANSPORT_HEADER_LEN, Transport, WireError, is_control_frame};

/// The session's initiator starts a new handshake when it next has something to send.
pub const REKEY_AFTER_MS: u64 = 120_000;
/// The session's responder does the same a little later, so both don't start together.
pub const REKEY_AFTER_RESPONDER_MS: u64 = 135_000;
/// A session's keys are erased; nothing is sent or accepted on it.
pub const REJECT_AFTER_MS: u64 = 180_000;
/// A previous session is kept this long after the last packet that authenticated on
/// it (and never beyond its own `REJECT_AFTER`).
pub const KEEP_PREVIOUS_QUIET_MS: u64 = 10_000;
/// After a non-empty packet was received and nothing was sent for this long, one empty
/// packet is sent.
pub const KEEPALIVE_AFTER_MS: u64 = 10_000;
/// After a non-empty packet was sent and nothing authenticated for this long, a new
/// handshake starts at once.
pub const DEAD_AFTER_MS: u64 = 15_000;
/// A restricted session that is a machine's only session with its peer (no normal or
/// control-only session with it counts, §8.4) is erased there this long after the later
/// of when it became Established and when the last such session stopped counting (§5,
/// §8.5, draft 56). It is `DEAD_AFTER` and the 30 s of one pair-key exchange.
pub const RESTRICTED_AFTER_MS: u64 = 45_000;

/// How many failed decryptions end a session (§7, "Limits").
pub fn integrity_limit(suite: Suite) -> u64 {
    match suite {
        Suite::AesGcm => 1 << 52,
        Suite::ChaChaPoly => 1 << 36,
    }
}

/// What a session may carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A pair key was used and the peer is admitted: data and control frames.
    Normal,
    /// No pair key was used (§8.5): control frames, probes and empty packets only.
    Restricted,
    /// A pair key was used but only the lease is out (§2): the same limits.
    ControlOnly,
    /// A joiner's session with a hub (§4.9): the same limits.
    Join,
}

/// Which side of the handshake this machine was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// It sent INIT and CONF.
    Initiator,
    /// It sent RESP and ACK.
    Responder,
}

/// What a finished handshake gives a session.
///
/// Built with [`SessionParams::new`]; it may gain fields.
#[non_exhaustive]
pub struct SessionParams {
    /// The suite.
    pub suite: Suite,
    /// This machine's role in the handshake.
    pub role: Role,
    /// What the session may carry.
    pub kind: Kind,
    /// Whether the peer is a hub: such a session carries no IP (§6).
    pub hub: bool,
    /// The lanes agreed.
    pub lanes: u8,
    /// This machine's index for the session: what arrives in `receiver_index`.
    pub local_index: u32,
    /// The peer's index: what this machine writes in `receiver_index`.
    pub remote_index: u32,
    /// The session's secrets.
    pub secrets: SessionSecrets,
    /// When the session became Established, on the caller's continuous clock.
    pub now_ms: u64,
    /// An instant before its `REJECT_AFTER` at which the session ends all the same:
    /// the end of a previous static key's 24 hours, for a session made with that key
    /// (§2, draft 42).
    pub ends_ms: Option<u64>,
}

impl SessionParams {
    /// The parameters of a session of one lane with a peer that is not a hub.
    pub fn new(
        suite: Suite,
        role: Role,
        kind: Kind,
        local_index: u32,
        remote_index: u32,
        secrets: SessionSecrets,
        now_ms: u64,
    ) -> Self {
        SessionParams {
            suite,
            role,
            kind,
            hub: false,
            lanes: 1,
            local_index,
            remote_index,
            secrets,
            now_ms,
            ends_ms: None,
        }
    }

    /// The session ends at `at_ms` if its `REJECT_AFTER` has not ended it first (§2:
    /// it was made with a previous static key, whose 24 hours end then).
    pub fn ending_by(mut self, at_ms: Option<u64>) -> Self {
        self.ends_ms = at_ms;
        self
    }

    /// Sets the lanes agreed.
    pub fn with_lanes(mut self, lanes: u8) -> Self {
        self.lanes = lanes;
        self
    }

    /// Marks the peer as a hub.
    pub fn with_hub(mut self, hub: bool) -> Self {
        self.hub = hub;
        self
    }
}

/// Why a packet was not sealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendRefused {
    /// The session's keys are erased (its age, the integrity limit, or an order to).
    Erased,
    /// The lane is not below the agreed count.
    Lane,
    /// This session may not carry such a packet (§6): a class version 1 doesn't send,
    /// IP to a hub, or anything but lane 0 control traffic on a session that carries
    /// no data.
    NotAllowed,
    /// The lane refused: a new handshake is needed, or the plaintext is unpadded.
    Seal(SendError),
}

/// Why a packet was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    /// Not a well-formed transport packet.
    Wire(WireError),
    /// Its `receiver_index` names no session here.
    Index,
    /// The session's keys are erased.
    Erased,
    /// Its lane is not below the agreed count. Before decryption.
    Lane,
    /// Class 1 or 3, which version 1 drops. Before decryption.
    Class,
    /// The lane dropped it (§6, §7).
    InLane(RecvDrop),
    /// It authenticated, and this session may not carry it (§6). Counted.
    Limited,
}

/// What an accepted packet is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// An empty packet: a keepalive or an ACK.
    Empty,
    /// A path probe.
    Probe,
    /// A control frame segment. Never delivered to the TUN.
    Control,
    /// An IP packet, padded.
    Ip,
}

/// A packet that authenticated and that the session may carry.
#[derive(Debug)]
pub struct Received {
    /// The lane it came on.
    pub lane: u8,
    /// Its class.
    pub class: Class,
    /// What it is.
    pub what: What,
    /// The plaintext, with its padding.
    pub plaintext: Zeroizing<Vec<u8>>,
}

/// A packet that authenticated and that the session may carry, opened where it lay.
#[derive(Clone, Debug)]
pub struct Opened {
    /// The lane it came on.
    pub lane: u8,
    /// Its class.
    pub class: Class,
    /// What it is.
    pub what: What,
    /// Where the plaintext, with its padding, now is in the packet's buffer.
    pub plaintext: Range<usize>,
}

/// One established session.
///
/// Each direction of each lane is behind a lock of its own, so that a lane's thread can
/// seal and open through a handle ([`crate::handle`]) while the session stays here. The
/// session's timers read one activity record that every path writes. Dropping a session
/// erases it: each lane's state is wiped where it lies, even while a handle still points
/// at it.
pub struct Session {
    role: Role,
    kind: Kind,
    hub: bool,
    local_index: u32,
    remote_index: u32,
    created_ms: u64,
    /// When its keys are erased for age: its `REJECT_AFTER`, or an earlier instant
    /// given when it was made ([`SessionParams::ending_by`]).
    ends_ms: u64,
    lanes: u8,
    send: Vec<Cell<SendLane>>,
    recv: Vec<Cell<RecvLane>>,
    /// Each receiving lane's erase instant, kept by the lane, read here without its lock.
    recv_erase_at: Vec<Arc<AtomicU64>>,
    /// The erased flag, the lease, the timers' instants and the failed-tag count, shared
    /// with the session's handles.
    activity: Arc<Activity>,
    limited_drops: u64,
    /// `REKEY_AFTER` has had its one handshake for this session, and the session stayed
    /// current beside the control-only session that handshake gave (§5, draft 82): it is
    /// not renewed again, and ends at its `REJECT_AFTER`.
    renewed: bool,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.erase();
    }
}

impl Session {
    /// Creates the session a finished handshake gives (§4.5): its lanes at phase 0.
    ///
    /// The initiator's lane 0 starts at counter 1, because its CONF was counter 0; the
    /// responder marks that counter received, and its own first packet, the ACK, is
    /// counter 0.
    pub fn new<P: Provider>(p: &P, params: SessionParams) -> Result<Self, CryptoError> {
        if params.lanes == 0 {
            return Err(CryptoError);
        }
        let alg = aead_of(params.suite);
        let (send_secret, recv_secret) = match params.role {
            Role::Initiator => (&params.secrets.c_i2r, &params.secrets.c_r2i),
            Role::Responder => (&params.secrets.c_r2i, &params.secrets.c_i2r),
        };
        let mut send = Vec::with_capacity(usize::from(params.lanes));
        let mut recv = Vec::with_capacity(usize::from(params.lanes));
        let mut recv_erase_at = Vec::with_capacity(usize::from(params.lanes));
        for lane in 0..params.lanes {
            let first = u64::from(lane == 0 && params.role == Role::Initiator);
            send.push(Arc::new(Mutex::new(Some(SendLane::new(
                p,
                alg,
                lane,
                lane_secret(p, send_secret, lane)?,
                first,
            )?))));
            let mut rx = RecvLane::new(p, alg, lane_secret(p, recv_secret, lane)?, params.now_ms)?;
            if lane == 0 && params.role == Role::Responder {
                rx.mark_received(0);
            }
            recv_erase_at.push(rx.erase_signal());
            recv.push(Arc::new(Mutex::new(Some(rx))));
        }
        Ok(Session {
            role: params.role,
            kind: params.kind,
            hub: params.hub,
            local_index: params.local_index,
            remote_index: params.remote_index,
            created_ms: params.now_ms,
            ends_ms: params
                .ends_ms
                .map_or(params.now_ms + REJECT_AFTER_MS, |at| {
                    at.min(params.now_ms + REJECT_AFTER_MS)
                }),
            lanes: params.lanes,
            send,
            recv,
            recv_erase_at,
            activity: Arc::new(Activity::new(integrity_limit(params.suite))),
            limited_drops: 0,
            renewed: false,
        })
    }

    /// A handle to the sending side of `lane`, for the lane's own thread
    /// ([`crate::handle`]). `None` if there is no such lane.
    pub fn tx_lane(&self, lane: u8) -> Option<TxLane> {
        let cell = self.send.get(usize::from(lane))?;
        Some(TxLane::new(
            Arc::clone(cell),
            Arc::clone(&self.activity),
            self.local_index,
            self.remote_index,
            self.hub,
            self.ends_ms,
        ))
    }

    /// A handle to the receiving side of `lane`, for the lane's own thread
    /// ([`crate::handle`]); `drops` is where it counts what it drops. `None` if there is
    /// no such lane.
    pub fn rx_lane(&self, lane: u8, peer: [u8; 16], drops: Arc<AtomicU64>) -> Option<RxLane> {
        let cell = self.recv.get(usize::from(lane))?;
        Some(RxLane::new(
            Arc::clone(cell),
            Arc::clone(&self.activity),
            drops,
            peer,
            self.local_index,
            lane,
            self.kind == Kind::Normal && !self.hub,
            self.ends_ms,
        ))
    }

    /// Whether this is the session `seal_ip_in_place` sends data on: a handle of it is
    /// gone when it no longer is (handle contract 6). Set by [`PeerSessions`].
    fn set_current(&self, current: bool) {
        self.activity.set_current(current && self.carries_data());
    }

    /// Whether a lane of this session reached the phase limit of §7 since this was last
    /// asked (through a handle, a block's reservation or the endpoint's own calls).
    /// Asking clears it.
    pub fn take_needs_handshake(&self) -> bool {
        self.activity.take_needs_handshake()
    }

    /// The last instant a packet was sealed through a handle or reserved in a block
    /// (`REKEY_AFTER` is decided from it at the endpoint's tick, handle contract 1).
    pub fn handle_sent_ms(&self) -> Option<u64> {
        self.activity.handle_sent()
    }

    /// What the session was created as.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// This machine's role in its handshake.
    pub fn role(&self) -> Role {
        self.role
    }

    /// This machine's index for the session.
    pub fn local_index(&self) -> u32 {
        self.local_index
    }

    /// The peer's index for the session.
    pub fn remote_index(&self) -> u32 {
        self.remote_index
    }

    /// When the session became Established.
    pub fn created_ms(&self) -> u64 {
        self.created_ms
    }

    /// From when a non-empty packet on a newer session counts as the peer using that
    /// one, for this session's `KEEP_PREVIOUS` (§5, draft 100): 5 s after this session
    /// became Established here. The 5 s are AwaitAck's: the peer made this session with
    /// a handshake of its own, which may await its ACK that long, and until it has it
    /// the peer sends on whatever session it holds.
    fn sight_from_ms(&self) -> u64 {
        self.created_ms + crate::initiator::AWAIT_ACK_MS
    }

    /// What receiving lane `lane` has accepted, and how many counters above `above`
    /// (`k5p-paths-v1.md` §7.3's lane records; [`ReplayWindow::accepted`]). `None` if
    /// there is no such lane or it is erased.
    ///
    /// [`ReplayWindow::accepted`]: crate::lane::ReplayWindow::accepted
    pub fn accepted(&self, lane: u8, above: Option<u64>) -> Option<Accepted> {
        let cell = self.recv.get(usize::from(lane))?;
        lock_any(cell).as_ref().map(|r| r.accepted(above))
    }

    /// Marks the highest counter receiving lane `lane` has accepted, and returns it.
    /// `None` if there is no such lane, it is erased, or nothing was accepted on it.
    pub fn mark(&self, lane: u8) -> Option<u64> {
        let cell = self.recv.get(usize::from(lane))?;
        lock_any(cell).as_mut().and_then(RecvLane::mark)
    }

    /// The marks of receiving lane `lane`, oldest first. `None` if there is no such lane
    /// or it is erased.
    pub fn marks(&self, lane: u8) -> Option<[Option<Mark>; MARKS]> {
        let cell = self.recv.get(usize::from(lane))?;
        lock_any(cell).as_ref().map(RecvLane::marks)
    }

    /// How many lanes it has.
    pub fn lanes(&self) -> u8 {
        self.lanes
    }

    /// How many packets failed their tag on this session, through the endpoint or a
    /// handle.
    pub fn failed_decryptions(&self) -> u64 {
        self.activity.failed()
    }

    /// How many authentic packets were dropped because this session may not carry them.
    pub fn limited_drops(&self) -> u64 {
        self.limited_drops
    }

    /// When a packet last authenticated on it.
    pub fn last_authenticated_ms(&self) -> Option<u64> {
        self.activity.last_auth()
    }

    /// Says whether `admit(peer)` is control-only on every path the peer has: a normal
    /// session is then treated as restricted until it is yes again (§9.3).
    pub fn set_lease_out(&mut self, out: bool) {
        self.activity.set_lease_out(out);
        if out {
            self.activity.set_current(false);
        }
    }

    /// Whether the session carries data now: it is normal and the lease is not out.
    pub fn carries_data(&self) -> bool {
        self.kind == Kind::Normal && !self.activity.lease_out()
    }

    /// Test hook: the sending side of `lane` moves to its next phase at its next packet,
    /// as if 60 s had passed (§7). Returns whether the lane exists and is not erased.
    #[cfg(feature = "test-hooks")]
    pub fn spend_phase(&self, lane: u8) -> bool {
        self.send
            .get(usize::from(lane))
            .and_then(|cell| lock_any(cell).as_mut().map(SendLane::spend_phase))
            .is_some()
    }

    /// Test hook: what the session holds, lane by lane, in INTEROP.md §3.8's words. Its
    /// `c_i2r`, `c_r2i` and `exporter` are never kept (§4.5), so they never appear.
    #[cfg(feature = "test-hooks")]
    pub fn held_words(&self) -> Vec<String> {
        let mut words = Vec::new();
        for cell in &self.send {
            if let Some(lane) = lock_any(cell).as_ref() {
                words.extend(lane.held_words());
            }
        }
        for (l, cell) in self.recv.iter().enumerate() {
            if let Some(lane) = lock_any(cell).as_ref() {
                words.extend(lane.held_words(l as u8));
            }
        }
        words
    }

    /// Test hook: each lane's phase, sending then receiving (`None` once erased).
    #[cfg(feature = "test-hooks")]
    pub fn phases(&self) -> Vec<(Option<u16>, Option<u8>)> {
        self.send
            .iter()
            .zip(&self.recv)
            .map(|(s, r)| {
                (
                    lock_any(s).as_ref().map(SendLane::phase),
                    lock_any(r).as_ref().map(RecvLane::phase),
                )
            })
            .collect()
    }

    /// Why [`is_over`](Self::is_over) holds: its age (`reject`) or the integrity limit.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn over_why(&self, now_ms: u64) -> &'static str {
        if now_ms >= self.ends_ms {
            "reject"
        } else {
            "integrity"
        }
    }

    /// Whether its keys are erased, or are due to be at `now_ms`: its age, or the
    /// integrity limit reached (on a lane's thread too, which can only mark it).
    pub fn is_over(&self, now_ms: u64) -> bool {
        self.activity.is_erased()
            || self.activity.limit_reached()
            || now_ms >= self.ends_ms
            // A previous session's own limit (§5 `KEEP_PREVIOUS`, draft 68): it holds
            // from its instant, whatever has or has not run then.
            || self.activity.previous_over(now_ms)
    }

    /// Erases the session's keys: each lane's lock is taken and its state wiped where it
    /// lies, so a handle of it answers `Gone` from then on (handle contract 3). Nothing
    /// is sent or accepted on it afterwards.
    pub fn erase(&mut self) {
        self.activity.set_erased();
        self.activity.set_current(false);
        for cell in &self.send {
            wipe(cell);
        }
        for cell in &self.recv {
            wipe(cell);
        }
    }

    /// Whether this side should start a new handshake when it next has something to
    /// send: the initiator at 120 s, the responder at 135 s. Never for a session whose
    /// one renewal is over ([`PeerSessions::gave_control_only`]).
    pub fn rekey_due(&self, now_ms: u64) -> bool {
        let after = match self.role {
            Role::Initiator => REKEY_AFTER_MS,
            Role::Responder => REKEY_AFTER_RESPONDER_MS,
        };
        !self.renewed && now_ms.saturating_sub(self.created_ms) >= after
    }

    /// Whether `REKEY_AFTER` has had its one handshake for this session (§5, draft 82).
    pub fn renewed(&self) -> bool {
        self.renewed
    }

    /// When this side's `REKEY_AFTER` passes: 120 s for the session's initiator, 135 s
    /// for its responder.
    pub fn rekey_at(&self) -> u64 {
        let after = match self.role {
            Role::Initiator => REKEY_AFTER_MS,
            Role::Responder => REKEY_AFTER_RESPONDER_MS,
        };
        self.created_ms + after
    }

    /// Whether one empty packet is owed: a non-empty packet was received and nothing
    /// has been sent for 10 s.
    pub fn keepalive_due(&self, now_ms: u64) -> bool {
        !self.activity.is_erased()
            && self
                .activity
                .unacknowledged_since()
                .is_some_and(|t| now_ms.saturating_sub(t) >= KEEPALIVE_AFTER_MS)
    }

    /// When its keys are erased for age.
    pub fn ends_at(&self) -> u64 {
        self.ends_ms
    }

    /// The earliest instant at which one of this session's receiving lanes must erase
    /// its previous phase's key (§7): 3 seconds after the first packet under the
    /// current key. Reading a machine's memory after that instant must not find it.
    ///
    /// A snapshot, read without the lanes' locks: a packet opened through a lane's
    /// handle on another thread can make an earlier instant right after. What erases on
    /// time is [`PeerSessions::tick`], which looks at every lane whenever it runs; a loop
    /// with handles in use runs it at least every 100 ms (`crate::handle`, contract 1).
    pub fn lane_erase_at(&self) -> Option<u64> {
        // No lane lock is taken: each lane keeps its instant where this can read it, so a
        // timer asking "when next?" never waits behind a lane that is opening a packet.
        self.recv_erase_at
            .iter()
            .map(|at| at.load(Ordering::Acquire))
            .filter(|at| *at != NO_ERASE_DUE)
            .min()
    }

    /// Each receiving lane with the instant at which it must erase its previous phase's
    /// key (§7), in lane order: `Some(instant)` for a lane that holds a previous key,
    /// `None` for one that holds none (or whose lane is gone).
    /// [`lane_erase_at`](Self::lane_erase_at) is the earliest of these.
    ///
    /// For a check of the erasure property lane by lane: a count of held keys, or the
    /// earliest instant alone, can hide one lane's over-held key behind another lane's
    /// move. Read as `lane_erase_at` is, without the lanes' locks, and a snapshot in the
    /// same sense: a lane's thread can change its own entry right after.
    pub fn lane_erase_instants(&self) -> Vec<(u8, Option<u64>)> {
        self.recv_erase_at
            .iter()
            .enumerate()
            .map(|(lane, at)| {
                let at = at.load(Ordering::Acquire);
                // A session has at most 255 lanes: the lane number is one byte (§5.3).
                (lane as u8, (at != NO_ERASE_DUE).then_some(at))
            })
            .collect()
    }

    /// How many of this session's receiving lanes hold a previous phase's key.
    pub fn previous_lane_keys(&self) -> usize {
        self.recv
            .iter()
            .filter(|cell| {
                lock_any(cell)
                    .as_ref()
                    .is_some_and(RecvLane::has_previous_key)
            })
            .count()
    }

    /// Erases every receiving lane's previous key that is due at `now_ms`, each under
    /// its lane's lock.
    pub fn erase_lane_keys(&mut self, now_ms: u64) {
        for cell in &self.recv {
            if let Some(lane) = lock_any(cell).as_mut() {
                lane.expire_previous(now_ms);
            }
        }
    }

    /// When an empty packet becomes owed, if one is on its way to being owed.
    pub fn keepalive_at(&self) -> Option<u64> {
        if self.activity.is_erased() {
            return None;
        }
        self.activity
            .unacknowledged_since()
            .map(|t| t + KEEPALIVE_AFTER_MS)
    }

    /// When the peer will look gone, if a non-empty packet is unanswered.
    pub fn dead_at(&self) -> Option<u64> {
        if self.activity.is_erased() {
            return None;
        }
        self.activity.unanswered_since().map(|t| t + DEAD_AFTER_MS)
    }

    /// The endpoint says whether this restricted session is the machine's only session
    /// with its peer (§8.5, draft 103): its 15 s run only while it is.
    pub fn set_only(&self, only: bool) {
        self.activity.set_only(only);
    }

    /// When `DEAD_AFTER` erases this restricted session (§8.5, draft 103), if it is the
    /// machine's only session with its peer and a non-empty packet sent on it while it
    /// was has gone unanswered: 15 s from the first such packet since a packet last
    /// authenticated on it. The endpoint erases; nothing is started.
    pub fn only_dead_at(&self) -> Option<u64> {
        if self.activity.is_erased() || self.kind != Kind::Restricted {
            return None;
        }
        self.activity.only_run_since().map(|t| t + DEAD_AFTER_MS)
    }

    /// When `DEAD_AFTER` fires for this session, if a run of unanswered sends is under
    /// way: 15 s from the run's first non-empty packet (§5, draft 82). The same instant
    /// as [`dead_at`](Self::dead_at) until the handshake `DEAD_AFTER` started is over;
    /// none from then until a non-empty packet is sent again, though the session stays
    /// dead.
    pub fn owes_handshake_at(&self) -> Option<u64> {
        if self.activity.is_erased() {
            return None;
        }
        self.activity.run_since().map(|t| t + DEAD_AFTER_MS)
    }

    /// Whether `DEAD_AFTER` owes a handshake for this session at `now_ms`: its run of
    /// unanswered sends is 15 s old and the handshake it started is not over.
    pub fn owes_handshake(&self, now_ms: u64) -> bool {
        self.owes_handshake_at().is_some_and(|at| now_ms >= at)
    }

    /// Whether the peer looks gone: a non-empty packet was sent and nothing has
    /// authenticated for 15 s. The session is kept, and it is dead (§8.4) until a packet
    /// authenticates on it; whether a handshake is owed for it is
    /// [`owes_handshake`](Self::owes_handshake).
    pub fn looks_dead(&self, now_ms: u64) -> bool {
        !self.activity.is_erased()
            && self
                .activity
                .unanswered_since()
                .is_some_and(|t| now_ms.saturating_sub(t) >= DEAD_AFTER_MS)
    }

    /// Whether this session, as it stands, may carry such a packet (§6).
    fn allowed(&self, class: Class, lane: u8, what: What) -> bool {
        let control_traffic = class == Class::Ip && what != What::Ip;
        if !self.carries_data() {
            return lane == 0 && control_traffic;
        }
        if self.hub {
            return control_traffic;
        }
        true
    }

    /// A control frame is the plaintext of a class 0 packet on lane 0 that begins with
    /// the marker (§8.1); the marker anywhere else is just a malformed IP packet.
    fn what_is(class: Class, lane: u8, probe: bool, plaintext: &[u8]) -> What {
        if probe {
            What::Probe
        } else if plaintext.is_empty() {
            What::Empty
        } else if class == Class::Ip && lane == 0 && is_control_frame(plaintext) {
            What::Control
        } else {
            What::Ip
        }
    }

    /// Seals one packet into a new vector. `plaintext` is already padded to a multiple
    /// of 16 bytes. The same as [`seal_in_place`](Self::seal_in_place).
    pub fn seal<P: Provider>(
        &mut self,
        p: &P,
        class: Class,
        probe: bool,
        lane: u8,
        plaintext: &[u8],
        now_ms: u64,
    ) -> Result<Vec<u8>, SendRefused> {
        let mut packet = vec![0u8; TRANSPORT_HEADER_LEN + plaintext.len() + TAG_LEN];
        packet[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + plaintext.len()]
            .copy_from_slice(plaintext);
        match self.seal_in_place(p, class, probe, lane, &mut packet, now_ms) {
            Ok(()) => Ok(packet),
            Err(e) => {
                packet.zeroize();
                Err(e)
            }
        }
    }

    /// Seals one packet where it lies. `packet` is the whole transport packet: 16 bytes
    /// for the header, the plaintext already padded to a multiple of 16 bytes, 16 bytes
    /// for the tag. The header and the tag are written and the plaintext is encrypted
    /// in place; nothing is allocated. On a refusal `packet` is left as it was.
    pub fn seal_in_place<P: Provider>(
        &mut self,
        p: &P,
        class: Class,
        probe: bool,
        lane: u8,
        packet: &mut [u8],
        now_ms: u64,
    ) -> Result<(), SendRefused> {
        if self.is_over(now_ms) {
            self.erase();
            return Err(SendRefused::Erased);
        }
        if usize::from(lane) >= self.send.len() {
            return Err(SendRefused::Lane);
        }
        if matches!(class, Class::Stream | Class::Reserved) {
            return Err(SendRefused::NotAllowed);
        }
        if packet.len() < TRANSPORT_HEADER_LEN + TAG_LEN {
            return Err(SendRefused::Seal(SendError::Unpadded));
        }
        let plaintext = &packet[TRANSPORT_HEADER_LEN..packet.len() - TAG_LEN];
        // A probe counts for the timers as an empty packet does (`k5p-paths-v1.md` §2).
        let empty = plaintext.is_empty() || probe;
        let what = Self::what_is(class, lane, probe, plaintext);
        if !self.allowed(class, lane, what) {
            return Err(SendRefused::NotAllowed);
        }
        lock_any(&self.send[usize::from(lane)])
            .as_mut()
            .ok_or(SendRefused::Erased)?
            .seal_in_place(p, class, probe, self.remote_index, packet, now_ms)
            .map_err(|e| {
                if e == SendError::NeedsHandshake {
                    // §7: a sender that would reach the last phase starts a new
                    // handshake instead. The endpoint does at its next tick.
                    self.activity.set_needs_handshake();
                }
                SendRefused::Seal(e)
            })?;
        self.activity.note_sent(now_ms, !empty, false);
        Ok(())
    }

    /// Opens one packet addressed to this session into a new vector. The same as
    /// [`open_in_place`](Self::open_in_place).
    pub fn open<P: Provider>(
        &mut self,
        p: &P,
        packet: &[u8],
        now_ms: u64,
    ) -> Result<Received, Dropped> {
        let mut buf = Zeroizing::new(packet.to_vec());
        let opened = self.open_in_place(p, &mut buf, now_ms)?;
        Ok(received_from(buf, opened))
    }

    /// Opens one packet addressed to this session where it lies, in the specification's
    /// order: the lane and the class before any decryption; then the lane's own checks;
    /// then, for a packet that authenticated, whether this session may carry it.
    ///
    /// On success the plaintext is in `packet` at the range returned, and erasing it
    /// when done is the caller's to do. On a drop `packet` holds nothing to use, and no
    /// plaintext: one that authenticated and was then refused is overwritten with
    /// zeros.
    pub fn open_in_place<P: Provider>(
        &mut self,
        p: &P,
        packet: &mut [u8],
        now_ms: u64,
    ) -> Result<Opened, Dropped> {
        let header = Transport::parse(packet).map_err(Dropped::Wire)?.header;
        if header.receiver_index != self.local_index {
            return Err(Dropped::Index);
        }
        if self.is_over(now_ms) {
            self.erase();
            return Err(Dropped::Erased);
        }
        let lane = header.lane;
        if usize::from(lane) >= self.recv.len() {
            return Err(Dropped::Lane);
        }
        if matches!(header.class, Class::Stream | Class::Reserved) {
            return Err(Dropped::Class);
        }
        let (aad, sealed) = packet.split_at_mut(TRANSPORT_HEADER_LEN);
        let opened = match lock_any(&self.recv[usize::from(lane)]).as_mut() {
            Some(rx) => rx.open_in_place(p, &header, aad, sealed, now_ms),
            None => return Err(Dropped::Erased),
        };
        let len = match opened {
            Ok(len) => len,
            Err(RecvDrop::Auth) => {
                if self.activity.note_failed() {
                    self.erase();
                }
                return Err(Dropped::InLane(RecvDrop::Auth));
            }
            Err(other) => return Err(Dropped::InLane(other)),
        };
        // It authenticated: the peer is heard, whatever the packet is.
        self.activity.note_heard(now_ms);
        let plaintext = &mut sealed[..len];
        let what = Self::what_is(header.class, lane, header.probe, plaintext);
        if !self.allowed(header.class, lane, what) {
            plaintext.zeroize();
            self.limited_drops += 1;
            return Err(Dropped::Limited);
        }
        // A probe, like an empty packet, is not owed a keepalive (`k5p-paths-v1.md` §2).
        if len != 0 && !header.probe {
            self.activity.note_owed(now_ms);
        }
        Ok(Opened {
            lane,
            class: header.class,
            what,
            plaintext: TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + len,
        })
    }
}

/// The packet's buffer cut down to its plaintext, for the calls that hand one over.
fn received_from(mut buf: Zeroizing<Vec<u8>>, opened: Opened) -> Received {
    buf.truncate(opened.plaintext.end);
    buf.drain(..opened.plaintext.start);
    Received {
        lane: opened.lane,
        class: opened.class,
        what: opened.what,
        plaintext: buf,
    }
}

/// Which place a session has among a peer's sessions (§5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// The normal session this machine sends data on.
    Current,
    /// The normal session before it, kept while the peer still sends on it: the NEWEST
    /// of the previous sessions.
    Previous,
    /// A previous session older than that one: `Earlier(1)` is the one before
    /// [`Slot::Previous`], up to `Earlier(3)`. At most [`MAX_PREVIOUS`] previous
    /// sessions are kept; which slot one is in moves as newer ones arrive.
    Earlier(u8),
    /// The slot for a session made without a pair key that this machine initiated.
    RestrictedMine,
    /// The slot for a session made without a pair key that the peer initiated. A holder
    /// of the peer's X25519 key can fill only this one.
    RestrictedTheirs,
    /// The slot for a session made with a pair key while only the lease is out.
    ControlOnly,
}

/// A few slots, in an order, with nothing allocated: at most every slot once.
#[derive(Clone, Copy, Debug)]
pub struct SlotList {
    slots: [Slot; Slot::ALL.len()],
    len: usize,
}

impl Default for SlotList {
    fn default() -> SlotList {
        SlotList {
            slots: [Slot::Current; Slot::ALL.len()],
            len: 0,
        }
    }
}

impl SlotList {
    /// Adds a slot at the end. A list already holding every slot takes no more.
    pub fn push(&mut self, slot: Slot) {
        if self.len < self.slots.len() {
            self.slots[self.len] = slot;
            self.len += 1;
        }
    }

    /// The slots, in order.
    pub fn iter(&self) -> impl Iterator<Item = Slot> + '_ {
        self.slots[..self.len].iter().copied()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Slot {
    /// Every slot.
    pub const ALL: [Slot; 8] = [
        Slot::Current,
        Slot::Previous,
        Slot::Earlier(1),
        Slot::Earlier(2),
        Slot::Earlier(3),
        Slot::RestrictedMine,
        Slot::RestrictedTheirs,
        Slot::ControlOnly,
    ];

    /// The two restricted slots.
    pub const RESTRICTED: [Slot; 2] = [Slot::RestrictedMine, Slot::RestrictedTheirs];

    /// Whether this is one of the two restricted slots.
    pub fn is_restricted(self) -> bool {
        matches!(self, Slot::RestrictedMine | Slot::RestrictedTheirs)
    }
}

/// How many previous sessions with one peer are kept (§5, a stated limit): the newest.
/// When a fifth becomes previous the oldest is erased, whatever still arrives on it.
pub const MAX_PREVIOUS: usize = 4;

/// The sessions this machine has with one peer (§5).
///
/// A join session, which has no peer yet, is held in a set of its own, where it takes
/// the restricted slot of its initiator: the joiner's own, and at the hub the peer's.
#[derive(Default)]
pub struct PeerSessions {
    current: Option<Session>,
    /// The previous sessions, newest first, each with the instant it became previous
    /// (§5: each is kept by its own `KEEP_PREVIOUS`). At most [`MAX_PREVIOUS`].
    previous: Vec<(Session, u64)>,
    /// With the count of sessions installed before it, so the one Established first is
    /// known (§8.4).
    restricted_mine: Option<(Session, u64)>,
    restricted_theirs: Option<(Session, u64)>,
    control_only: Option<Session>,
    installed: u64,
    /// The count of sessions installed before the current one, and before the
    /// control-only one: which of the two became Established first (§5, draft 69).
    current_no: u64,
    control_only_no: u64,
}

impl PeerSessions {
    /// No sessions.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes a newly Established session and returns the slot it went to.
    ///
    /// A normal session becomes current, and the one that was current becomes
    /// previous. A restricted or a control-only session replaces only the session in
    /// its own slot: it is never current, never makes another previous. A restricted
    /// session's slot is chosen by who initiated it.
    ///
    /// A join session (§4.9, draft 64) is held where a restricted one would be, by who
    /// initiated it, and the principal it is held under has join sessions only. The
    /// newest is the one in that place; **a join session that a newer one replaces is a
    /// previous session,** kept by its own `KEEP_PREVIOUS` like any other and never
    /// renewed ([`wants_rekey`](Self::wants_rekey) is for the newest alone).
    pub fn install(&mut self, session: Session, now_ms: u64) -> Slot {
        let order = self.installed;
        self.installed += 1;
        match session.kind {
            Kind::Normal => {
                self.older_than(&session, now_ms);
                if let Some(old) = self.current.take() {
                    self.make_previous(old, now_ms);
                }
                session.set_current(true);
                self.current = Some(session);
                self.current_no = order;
                Slot::Current
            }
            Kind::Restricted | Kind::Join => {
                // §4.9: a join session that a newer one replaces is previous by the
                // same rule, so the newer one is told of it and of those before it.
                if session.kind == Kind::Join {
                    let replaced = match session.role {
                        Role::Initiator => &self.restricted_mine,
                        Role::Responder => &self.restricted_theirs,
                    };
                    let older = replaced
                        .iter()
                        .map(|(s, _)| s)
                        .filter(|s| s.kind == Kind::Join)
                        .chain(self.previous.iter().map(|(s, _)| s));
                    // Both join sessions have one initiator, the joiner: the replaced
                    // one's 10 s begin now, as a previous session's always did.
                    for old in older {
                        old.activity.mark_superseded(now_ms);
                    }
                }
                let (place, slot) = match session.role {
                    Role::Initiator => (&mut self.restricted_mine, Slot::RestrictedMine),
                    Role::Responder => (&mut self.restricted_theirs, Slot::RestrictedTheirs),
                };
                let replaced = place.replace((session, order));
                let joins = place
                    .as_ref()
                    .is_some_and(|(new, _)| new.kind == Kind::Join);
                // §4.9, draft 64: a replaced join session is previous, not erased.
                if let Some((old, _)) = replaced {
                    let to_previous = old.kind == Kind::Join && joins;
                    hook!(erasing_session(
                        (!to_previous).then_some(&old),
                        Some("slot"),
                        now_ms
                    ));
                    if to_previous {
                        old.activity.set_previous(now_ms);
                        self.previous.insert(0, (old, now_ms));
                        hook!(erasing_session(
                            self.previous.get(MAX_PREVIOUS).map(|(s, _)| s),
                            Some("fifth-previous"),
                            now_ms
                        ));
                        self.previous.truncate(MAX_PREVIOUS);
                    }
                }
                slot
            }
            Kind::ControlOnly => {
                hook!(erasing_session(
                    self.control_only.as_ref(),
                    Some("slot"),
                    now_ms
                ));
                self.control_only = Some(session);
                self.control_only_no = order;
                Slot::ControlOnly
            }
        }
    }

    /// `new` is about to be the newest normal session with the peer: it is given the
    /// record of each one before it, the current and the previous ones, so that its
    /// first non-empty packet tells them the peer uses a newer session (§5
    /// `KEEP_PREVIOUS`, draft 94).
    ///
    /// **Which previous session waits for that:** one the peer initiated, replaced as
    /// current by one this machine initiated. That is the shape two handshakes that
    /// cross leave at both ends (each end's own session became Established last), and
    /// there the peer may go on sending on the session it initiated. Every other
    /// session that becomes previous begins its 10 s at once, at `now_ms`.
    fn older_than(&self, new: &Session, now_ms: u64) {
        if let Some(old) = &self.current {
            if old.role == Role::Responder && new.role == Role::Initiator {
                new.activity
                    .add_older(old.activity.superseded_cell(), old.sight_from_ms());
            } else {
                old.activity.mark_superseded(now_ms);
            }
        }
        // One that still waits is told by a non-empty packet on any newer session.
        for (old, _) in &self.previous {
            new.activity
                .add_older(old.activity.superseded_cell(), old.sight_from_ms());
        }
    }

    /// A normal session becomes previous at `now_ms`: `KEEP_PREVIOUS` runs from then.
    fn make_previous(&mut self, old: Session, now_ms: u64) {
        old.set_current(false);
        old.activity.set_previous(now_ms);
        self.previous.insert(0, (old, now_ms));
        // The stated limit: the newest four; the oldest goes first.
        hook!(erasing_session(
            self.previous.get(MAX_PREVIOUS).map(|(s, _)| s),
            Some("fifth-previous"),
            now_ms
        ));
        self.previous.truncate(MAX_PREVIOUS);
    }

    /// The control-only session's lease returned (§5, draft 69): **it is a normal
    /// session from this moment, and counts as having become Established when its
    /// handshake completed.** §5's rule then says which session is current, with no new
    /// case: with no normal session, or only ones that became Established before it, it
    /// is current, and the one that was current becomes previous now (`KEEP_PREVIOUS`
    /// from now); with a normal session that became Established after it, it is
    /// previous from now. The control-only slot is then empty. Its age, its
    /// `REKEY_AFTER`, its `REJECT_AFTER`, its counters and its lanes go on as they
    /// were; nothing is sent and no handshake is started.
    ///
    /// Returns its index and the slot it went to; `None` with no control-only session.
    /// The caller does not call it for the door of §2 (a hub's session with a suspended
    /// member is never made normal).
    pub fn promote(&mut self, now_ms: u64) -> Option<(u32, Slot)> {
        let mut session = self.control_only.take()?;
        session.kind = Kind::Normal;
        let index = session.local_index;
        if self.current.is_some() && self.current_no > self.control_only_no {
            // The current session is newer than it: a non-empty packet there, one
            // already received among them, says the peer uses a newer session.
            if let Some(current) = &self.current {
                if session.role == Role::Responder && current.role == Role::Initiator {
                    current
                        .activity
                        .add_older(session.activity.superseded_cell(), session.sight_from_ms());
                } else {
                    session.activity.mark_superseded(now_ms);
                }
            }
            session.activity.set_previous(now_ms);
            self.previous.insert(0, (session, now_ms));
            hook!(erasing_session(
                self.previous.get(MAX_PREVIOUS).map(|(s, _)| s),
                Some("fifth-previous"),
                now_ms
            ));
            self.previous.truncate(MAX_PREVIOUS);
            return Some((index, Slot::Previous));
        }
        self.older_than(&session, now_ms);
        if let Some(old) = self.current.take() {
            self.make_previous(old, now_ms);
        }
        session.set_current(true);
        self.current = Some(session);
        self.current_no = self.control_only_no;
        Some((index, Slot::Current))
    }

    /// The two restricted slots, the one whose session became Established first before
    /// the other (an empty slot last). An exchange starts on the first (§8.4).
    pub fn restricted_slots(&self) -> [Slot; 2] {
        let mine = self.restricted_mine.as_ref().map(|(_, n)| *n);
        let theirs = self.restricted_theirs.as_ref().map(|(_, n)| *n);
        match (mine, theirs) {
            (Some(m), Some(t)) if t < m => [Slot::RestrictedTheirs, Slot::RestrictedMine],
            (None, Some(_)) => [Slot::RestrictedTheirs, Slot::RestrictedMine],
            _ => Slot::RESTRICTED,
        }
    }

    /// Erases every restricted session with the peer: a normal session with it became
    /// Established (§8.5).
    pub fn erase_restricted(&mut self) {
        hook!(erasing_session(
            self.restricted_mine.as_ref().map(|(s, _)| s),
            Some("normal-established"),
            0
        ));
        hook!(erasing_session(
            self.restricted_theirs.as_ref().map(|(s, _)| s),
            Some("normal-established"),
            0
        ));
        self.restricted_mine = None;
        self.restricted_theirs = None;
    }

    /// The earliest instant at which a timer of these sessions is due: a session's end,
    /// an owed keepalive on any of them, a lane's previous key to erase (§7), and the
    /// previous session's quiet limit.
    ///
    /// The current session's dead-peer limit is not here: what it causes is a handshake,
    /// whose own back-off decides when (see [`Session::dead_at`]).
    pub fn next_deadline(&self) -> Option<u64> {
        // The earliest, taken as it goes: this is asked once a pass of a data loop, so
        // it allocates nothing.
        let mut earliest: Option<u64> = None;
        let mut note = |at: Option<u64>| {
            if let Some(at) = at {
                earliest = Some(earliest.map_or(at, |e| e.min(at)));
            }
        };
        for slot in Slot::ALL {
            if let Some(s) = self.get(slot) {
                note(Some(s.ends_at()));
                note(s.keepalive_at());
                note(s.lane_erase_at());
            }
        }
        // A previous session has a limit only once the peer has been seen to use a
        // newer one (§5, draft 94).
        for (s, _) in &self.previous {
            note(s.activity.previous_limit());
        }
        earliest
    }

    /// The slots whose session owes an empty packet at `now_ms`. `KEEPALIVE_AFTER`
    /// applies to every session, a previous one included.
    ///
    /// Nothing is allocated: the endpoint asks at every tick.
    pub fn owing_keepalive(&self, now_ms: u64) -> SlotList {
        let mut owing = SlotList::default();
        for slot in self.sorted_slots().iter() {
            if self
                .get(slot)
                .is_some_and(|s| !s.is_over(now_ms) && s.keepalive_due(now_ms))
            {
                owing.push(slot);
            }
        }
        owing
    }

    /// The session `DEAD_AFTER` is for: the current one; or, at a joiner, its newest
    /// join session (§4.9, draft 70: "`REKEY_AFTER` and `DEAD_AFTER` are for the
    /// joiner's newest join session"), which sits in the restricted slot this machine
    /// initiated, a join principal having no normal session. A hub's end of a join
    /// session is in the other restricted slot and is not watched: a hub starts no
    /// handshake.
    pub fn watched(&self) -> Option<&Session> {
        self.current.as_ref().or_else(|| {
            self.get(Slot::RestrictedMine)
                .filter(|s| s.kind == Kind::Join)
        })
    }

    /// Whether the peer of the session `DEAD_AFTER` is for ([`PeerSessions::watched`])
    /// looks gone at `now_ms`.
    pub fn current_looks_dead(&self, now_ms: u64) -> bool {
        self.watched()
            .is_some_and(|s| !s.is_over(now_ms) && s.looks_dead(now_ms))
    }

    /// Whether `DEAD_AFTER` owes a handshake at `now_ms` for the session it is for
    /// ([`PeerSessions::watched`]): it fires once for a run of unanswered sends (§5,
    /// draft 82).
    pub fn current_owes_handshake(&self, now_ms: u64) -> bool {
        self.watched()
            .is_some_and(|s| !s.is_over(now_ms) && s.owes_handshake(now_ms))
    }

    /// `DEAD_AFTER` has fired for the session it is for and starts nothing (§5, draft
    /// 94: at a hub, toward a machine that is not a hub). Its run of unanswered sends is
    /// over, as when the handshake it would have started is over: nothing more is due
    /// for it until a non-empty packet sent after this begins a new 15 s. The session is
    /// dead meanwhile all the same (§8.4). Returns whether it fired: the instant is a
    /// timer (§10, draft 97), once for the run.
    pub fn dead_starts_nothing(&mut self, now_ms: u64) -> bool {
        if let Some(session) = self.watched()
            && !session.is_over(now_ms)
            && session.owes_handshake(now_ms)
        {
            session.activity.run_over();
            return true;
        }
        false
    }

    /// A handshake this machine started gave it a control-only session, which replaces
    /// no session (§5, draft 82). For the current session, if it is still held:
    /// - the handshake `DEAD_AFTER` started is over, so nothing more is started for it
    ///   until a non-empty packet sent after this begins a new 15 s (the session is dead
    ///   meanwhile all the same);
    /// - if it is old enough to be renewed, that was its one renewal: it ends at its
    ///   `REJECT_AFTER`.
    pub fn gave_control_only(&mut self, now_ms: u64) {
        let Some(current) = self.current.as_mut() else {
            return;
        };
        if current.is_over(now_ms) {
            return;
        }
        if current.owes_handshake(now_ms) {
            current.activity.run_over();
        }
        if current.rekey_due(now_ms) {
            current.renewed = true;
        }
    }

    /// Whether the session in `slot` is one `REKEY_AFTER` renews and is old enough for
    /// this side to start a new handshake. `REKEY_AFTER` applies to the current session,
    /// to a control-only one and to a joiner's NEWEST join session (which sits in a
    /// restricted slot; one it replaced is previous), never to a previous or a restricted
    /// one (§5, §4.9). That a joiner starts no join handshake after a `J_DONE` is the
    /// endpoint's to keep (draft 64): this answers by slot and age alone.
    pub fn wants_rekey(&self, slot: Slot, now_ms: u64) -> bool {
        self.get(slot).is_some_and(|s| {
            let renewed = matches!(slot, Slot::Current | Slot::ControlOnly)
                || (slot.is_restricted() && s.kind == Kind::Join);
            renewed && !s.is_over(now_ms) && s.rekey_due(now_ms)
        })
    }

    /// When the session in `slot` becomes old enough for this side to renew it, if it
    /// is one `REKEY_AFTER` renews: the current one, a control-only one, and a joiner's
    /// newest join session (as [`PeerSessions::wants_rekey`] has it).
    pub fn rekey_at(&self, slot: Slot) -> Option<u64> {
        self.get(slot)
            .filter(|s| {
                matches!(slot, Slot::Current | Slot::ControlOnly)
                    || (matches!(slot, Slot::RestrictedMine) && s.kind == Kind::Join)
            })
            .filter(|s| !s.renewed())
            .map(Session::rekey_at)
    }

    /// The slots that hold a session, in ascending order of the session's local index
    /// read as its four wire bytes. (K5P needs no order among sessions; a test vector
    /// does, because the order decides which packet takes which counter.)
    pub fn slots_by_index(&self) -> Vec<Slot> {
        self.sorted_slots().iter().collect()
    }

    /// [`PeerSessions::slots_by_index`] with nothing allocated: at most the eight slots,
    /// in a fixed array. Two sessions of one peer never share a local index; if they
    /// did, the one earlier in [`Slot::ALL`] would come first, as a stable sort gives.
    fn sorted_slots(&self) -> SlotList {
        let mut sorted = SlotList::default();
        let mut keys = [[0u8; 4]; Slot::ALL.len()];
        for slot in Slot::ALL {
            let Some(session) = self.get(slot) else {
                continue;
            };
            let key = session.local_index().to_le_bytes();
            // Insertion: after every key that is not above this one.
            let mut at = sorted.len;
            while at > 0 && keys[at - 1] > key {
                sorted.slots[at] = sorted.slots[at - 1];
                keys[at] = keys[at - 1];
                at -= 1;
            }
            sorted.slots[at] = slot;
            keys[at] = key;
            sorted.len += 1;
        }
        sorted
    }

    /// Whether no session of any kind is held that is still alive at `now_ms`.
    pub fn none_alive(&self, now_ms: u64) -> bool {
        Slot::ALL
            .into_iter()
            .all(|slot| self.get(slot).is_none_or(|s| s.is_over(now_ms)))
    }

    /// Erases what is over at `now_ms`: any session at its `REJECT_AFTER` or already
    /// erased, and the previous session 10 s after the last packet that authenticated
    /// on it (counted from when it became previous, if none has since).
    pub fn tick(&mut self, now_ms: u64) {
        for slot in [&mut self.current, &mut self.control_only] {
            if slot.as_ref().is_some_and(|s| s.is_over(now_ms)) {
                hook!(erasing_session(slot.as_ref(), None, now_ms));
                *slot = None;
            }
        }
        for slot in [&mut self.restricted_mine, &mut self.restricted_theirs] {
            if slot.as_ref().is_some_and(|(s, _)| s.is_over(now_ms)) {
                hook!(erasing_session(slot.as_ref().map(|(s, _)| s), None, now_ms));
                *slot = None;
            }
        }
        // Each previous session by its own `KEEP_PREVIOUS` (§5).
        self.previous.retain(|(s, _)| {
            let keep = !s.is_over(now_ms);
            hook!(erasing_session(
                (!keep).then_some(s),
                (!s.is_over(now_ms)).then_some("keep-previous"),
                now_ms
            ));
            keep
        });
        // §7: a lane's previous key leaves memory 3 s after the first packet under the
        // current one, traffic or none.
        for slot in Slot::ALL {
            if let Some(s) = self.get_mut(slot) {
                s.erase_lane_keys(now_ms);
            }
        }
    }

    /// Test hook: every session held, in ascending order of local index as its four wire
    /// bytes (§10).
    #[cfg(feature = "test-hooks")]
    pub fn all(&self) -> Vec<&Session> {
        self.sorted_slots()
            .iter()
            .filter_map(|slot| self.get(slot))
            .collect()
    }

    /// The session in a slot.
    pub fn get(&self, slot: Slot) -> Option<&Session> {
        match slot {
            Slot::Current => self.current.as_ref(),
            Slot::Previous => self.previous.first().map(|(s, _)| s),
            Slot::Earlier(n) => self
                .previous
                .get(usize::from(n).max(1))
                .filter(|_| n >= 1)
                .map(|(s, _)| s),
            Slot::RestrictedMine => self.restricted_mine.as_ref().map(|(s, _)| s),
            Slot::RestrictedTheirs => self.restricted_theirs.as_ref().map(|(s, _)| s),
            Slot::ControlOnly => self.control_only.as_ref(),
        }
    }

    /// When the session in a previous slot became previous (`None` for any other slot).
    pub fn became_previous_ms(&self, slot: Slot) -> Option<u64> {
        let at = match slot {
            Slot::Previous => 0,
            Slot::Earlier(n) if n >= 1 => usize::from(n),
            _ => return None,
        };
        self.previous.get(at).map(|(_, since)| *since)
    }

    /// The session in a slot, to send on or to change.
    pub fn get_mut(&mut self, slot: Slot) -> Option<&mut Session> {
        match slot {
            Slot::Current => self.current.as_mut(),
            Slot::Previous => self.previous.first_mut().map(|(s, _)| s),
            Slot::Earlier(n) => self
                .previous
                .get_mut(usize::from(n).max(1))
                .filter(|_| n >= 1)
                .map(|(s, _)| s),
            Slot::RestrictedMine => self.restricted_mine.as_mut().map(|(s, _)| s),
            Slot::RestrictedTheirs => self.restricted_theirs.as_mut().map(|(s, _)| s),
            Slot::ControlOnly => self.control_only.as_mut(),
        }
    }

    /// The slot of the session with this local index.
    pub fn slot_of(&self, local_index: u32) -> Option<Slot> {
        Slot::ALL.into_iter().find(|slot| {
            self.get(*slot)
                .is_some_and(|s| s.local_index == local_index)
        })
    }

    /// The session data is sent on: the current normal session, if it carries data.
    pub fn for_data(&mut self, now_ms: u64) -> Option<&mut Session> {
        self.current
            .as_mut()
            .filter(|s| !s.is_over(now_ms) && s.carries_data())
    }

    /// The slot a control frame is sent on (§5, draft 76): **whichever of the current
    /// normal session and the control-only session became Established last.** A machine
    /// can hold both (a normal session it treats as restricted, or one under the door's
    /// limits, and a control-only one made after), and the older may have no other end:
    /// the peer keeps a replaced session for as little as 10 s, and a hub erases a
    /// suspended member's at once. With neither, the restricted session that became
    /// Established first (§8.4's order).
    ///
    /// **A restricted session never carries it while one of the other two exists,
    /// however new it is. That is a security rule:** a holder of the peer's X25519 key
    /// alone can make a restricted session at any moment, and would draw the frames to
    /// itself by handshaking last.
    pub fn slot_for_control(&self, now_ms: u64) -> Option<Slot> {
        let alive = |slot: Slot| self.get(slot).is_some_and(|s| !s.is_over(now_ms));
        let made_with_a_pair_key = match (alive(Slot::Current), alive(Slot::ControlOnly)) {
            (true, true) if self.control_only_no > self.current_no => Some(Slot::ControlOnly),
            (true, _) => Some(Slot::Current),
            (false, true) => Some(Slot::ControlOnly),
            (false, false) => None,
        };
        if made_with_a_pair_key.is_some() {
            return made_with_a_pair_key;
        }
        let [first, second] = self.restricted_slots();
        [first, second].into_iter().find(|slot| alive(*slot))
    }

    /// The slot of the current normal session and that of the control-only session,
    /// the one whose session became Established last first (§5: by the order in which
    /// this machine established them, so there is no tie). Either may be empty.
    pub fn by_established_last(&self) -> [Slot; 2] {
        if self.control_only_no > self.current_no {
            [Slot::ControlOnly, Slot::Current]
        } else {
            [Slot::Current, Slot::ControlOnly]
        }
    }

    /// Whether a normal or a control-only session with the peer exists: the test both
    /// sides apply before acting on pair-key frames from a restricted session (§8.4).
    pub fn has_normal_or_control_only(&self, now_ms: u64) -> bool {
        [Slot::Current, Slot::ControlOnly]
            .into_iter()
            .any(|slot| self.get(slot).is_some_and(|s| !s.is_over(now_ms)))
            || self.previous.iter().any(|(s, _)| !s.is_over(now_ms))
    }

    /// Opens a packet on whichever of the peer's sessions its index names, into a new
    /// vector.
    pub fn open<P: Provider>(
        &mut self,
        p: &P,
        packet: &[u8],
        now_ms: u64,
    ) -> Result<(Slot, Received), Dropped> {
        let mut buf = Zeroizing::new(packet.to_vec());
        let (slot, opened) = self.open_in_place(p, &mut buf, now_ms)?;
        Ok((slot, received_from(buf, opened)))
    }

    /// Opens a packet where it lies, on whichever of the peer's sessions its index
    /// names (see [`Session::open_in_place`]).
    pub fn open_in_place<P: Provider>(
        &mut self,
        p: &P,
        packet: &mut [u8],
        now_ms: u64,
    ) -> Result<(Slot, Opened), Dropped> {
        let index = Transport::parse(packet)
            .map_err(Dropped::Wire)?
            .header
            .receiver_index;
        let slot = self.slot_of(index).ok_or(Dropped::Index)?;
        let session = self.get_mut(slot).ok_or(Dropped::Index)?;
        session.open_in_place(p, packet, now_ms).map(|r| (slot, r))
    }

    /// Says whether the peer's lease is out (control-only on every path it has): its
    /// normal sessions then carry no data until it is back.
    pub fn set_lease_out(&mut self, out: bool) {
        if let Some(s) = self.current.as_mut() {
            s.set_lease_out(out);
            s.set_current(true);
        }
        for (s, _) in &mut self.previous {
            s.set_lease_out(out);
        }
    }

    /// Erases one slot's session (a wrong pair-key tag, §8.6; a replacement, §8.5).
    pub fn erase(&mut self, slot: Slot) {
        match slot {
            Slot::Current => self.current = None,
            Slot::Previous | Slot::Earlier(_) => {
                let at = match slot {
                    Slot::Earlier(n) if n >= 1 => usize::from(n),
                    Slot::Earlier(_) => return,
                    _ => 0,
                };
                if at < self.previous.len() {
                    self.previous.remove(at);
                }
            }
            Slot::RestrictedMine => self.restricted_mine = None,
            Slot::RestrictedTheirs => self.restricted_theirs = None,
            Slot::ControlOnly => self.control_only = None,
        }
    }

    /// Erases every session with the peer: it was removed or suspended, or
    /// `admit(peer)` became no.
    pub fn erase_all(&mut self) {
        *self = Self::default();
    }

    /// Whether no session is held.
    pub fn is_empty(&self) -> bool {
        self.current.is_none()
            && self.previous.is_empty()
            && self.restricted_mine.is_none()
            && self.restricted_theirs.is_none()
            && self.control_only.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::session_secrets;
    use crate::lane::PHASE_MAX_MS;
    use crate::wire::TransportHeader;
    use k5p_crypto::RustCrypto;

    /// §5 (draft 82): the run `DEAD_AFTER` fires for and the session's being dead are
    /// two things. A handshake that gave a control-only session ends the run only if
    /// the session was dead by then; from then no handshake is owed for it until a
    /// non-empty packet is sent again, 15 s from that packet, and the session is dead
    /// all the while. And `REKEY_AFTER` renews a session once: after a control-only
    /// session given when it was old enough, it has no renewal and no deadline for one,
    /// and ends at its `REJECT_AFTER`.
    /// Mutations caught: "a session whose run is over is no longer dead", "the run is
    /// over at any control-only session, dead or not".
    #[test]
    fn a_run_that_is_over_owes_no_handshake_and_the_session_is_still_dead() {
        let p = RustCrypto;
        let secrets = session_secrets(&p, &[1; 32], &[2; 32]).expect("ok");
        let params = SessionParams::new(
            Suite::ChaChaPoly,
            Role::Initiator,
            Kind::Normal,
            9,
            7,
            secrets,
            0,
        );
        let mut sessions = PeerSessions::new();
        sessions.install(Session::new(&p, params).expect("ok"), 0);
        let send = |sessions: &mut PeerSessions, now_ms: u64| {
            sessions
                .get_mut(Slot::Current)
                .expect("the current session")
                .seal(&p, Class::Ip, false, 0, &[0x45; 16], now_ms)
                .expect("seals");
        };
        let marks = |sessions: &PeerSessions| {
            let s = sessions.get(Slot::Current).expect("the current session");
            (s.dead_at(), s.owes_handshake_at())
        };
        send(&mut sessions, 1_000);
        send(&mut sessions, 2_000);
        assert_eq!(marks(&sessions), (Some(16_000), Some(16_000)));
        assert!(!sessions.current_owes_handshake(15_999));
        // A control-only session given before the session is dead ends no run.
        sessions.gave_control_only(15_999);
        assert_eq!(marks(&sessions), (Some(16_000), Some(16_000)));
        assert!(sessions.current_owes_handshake(16_000) && sessions.current_looks_dead(16_000));
        // One given when it is dead: the run is over, and the session still dead.
        sessions.gave_control_only(16_500);
        assert_eq!(marks(&sessions), (Some(16_000), None));
        assert!(!sessions.current_owes_handshake(60_000));
        assert!(sessions.current_looks_dead(16_500) && sessions.current_looks_dead(60_000));
        // A non-empty packet sent after that begins a new run, 15 s from it; a second
        // one does not move it.
        send(&mut sessions, 70_000);
        send(&mut sessions, 71_000);
        assert_eq!(marks(&sessions), (Some(16_000), Some(85_000)));
        assert!(!sessions.current_owes_handshake(84_999));
        assert!(sessions.current_owes_handshake(85_000));
        // REKEY_AFTER: none of that was a renewal, the session being younger than 120 s.
        assert!(!sessions.wants_rekey(Slot::Current, 119_999));
        assert!(sessions.wants_rekey(Slot::Current, 120_000));
        assert_eq!(sessions.rekey_at(Slot::Current), Some(120_000));
        sessions.gave_control_only(120_000);
        assert!(!sessions.wants_rekey(Slot::Current, 120_000));
        assert!(!sessions.wants_rekey(Slot::Current, 179_999));
        assert_eq!(sessions.rekey_at(Slot::Current), None);
        let s = sessions.get(Slot::Current).expect("the current session");
        assert!(s.renewed() && !s.is_over(179_999) && s.is_over(180_000));
    }

    /// §8.5 (draft 103): the 15 s of a restricted session run only while it is the
    /// machine's only session with the peer. A non-empty packet sent while another
    /// session counts begins no run; once none counts, the next non-empty packet begins
    /// one; anything that authenticates ends it; and it is dropped when another session
    /// counts again. The session's own mark of an unanswered packet is as it was.
    /// Mutations caught: "a packet sent while another session counts begins a run", "a
    /// run is kept when another session counts again", "a packet that authenticates
    /// does not end the run of a restricted only-session".
    #[test]
    fn a_restricted_only_sessions_run_begins_and_ends_with_its_being_the_only_one() {
        let a = Activity::new(u64::MAX);
        // Sent while another session counts: no run.
        a.note_sent(1_000, true, false);
        assert_eq!(a.only_run_since(), None);
        // It becomes the only one: the packet sent before begins none.
        a.set_only(true);
        assert_eq!(a.only_run_since(), None);
        // An empty packet begins none. The next non-empty one does, and a later one
        // does not move it.
        a.note_sent(2_000, false, false);
        assert_eq!(a.only_run_since(), None);
        a.note_sent(3_000, true, false);
        a.note_sent(4_000, true, false);
        assert_eq!(a.only_run_since(), Some(3_000));
        // Anything that authenticates ends it; the next non-empty packet begins another.
        a.note_heard(5_000);
        assert_eq!(a.only_run_since(), None);
        a.note_sent(6_000, true, false);
        assert_eq!(a.only_run_since(), Some(6_000));
        // Another session counts again: the run is dropped, and none begins meanwhile.
        a.set_only(false);
        assert_eq!(a.only_run_since(), None);
        a.note_sent(7_000, true, false);
        assert_eq!(a.only_run_since(), None);
        assert_eq!(a.unanswered_since(), Some(6_000));
    }

    /// A lane's previous key that comes to exist through a HANDLE, after the owner last
    /// asked for its next deadline: the owner is not woken and does not ask again, and
    /// the key is still erased on time, because the tick of `crate::handle`'s contract 1
    /// (at least every 100 ms while a handle is in use) erases what is due whenever it
    /// runs, whatever `next_deadline` said before.
    #[test]
    fn a_previous_key_made_through_a_handle_is_erased_by_the_tick_with_no_new_query() {
        use crate::handle::Opened;
        let p = RustCrypto;
        let make = |role, local, remote| {
            let secrets = session_secrets(&p, &[1; 32], &[2; 32]).expect("ok");
            let params = SessionParams::new(
                Suite::ChaChaPoly,
                role,
                Kind::Normal,
                local,
                remote,
                secrets,
                0,
            )
            .with_lanes(2);
            Session::new(&p, params).expect("ok")
        };
        let mut sender = make(Role::Initiator, 9, 7);
        let receiver = make(Role::Responder, 7, 9);
        let rx = receiver
            .rx_lane(1, [0xaa; 16], Arc::new(AtomicU64::new(0)))
            .expect("lane 1");
        let mut sessions = PeerSessions::new();
        sessions.install(receiver, 0);
        // What the lane's own thread does: one packet through the handle.
        let through_the_handle = |sender: &mut Session, now_ms: u64| {
            let mut packet = sender
                .seal(&p, Class::Ip, false, 1, &[0x45; 16], now_ms)
                .expect("seals");
            let opened = rx
                .lock()
                .expect("live")
                .open_in_place(&p, &mut packet, now_ms);
            assert!(matches!(opened, Opened::Ip { .. }), "{opened:?}");
        };
        let held = |s: &PeerSessions| {
            let current = s.get(Slot::Current).expect("current");
            (current.previous_lane_keys(), current.lane_erase_at())
        };
        through_the_handle(&mut sender, 0);
        // The owner asks. No lane holds a previous key: its answer knows of none.
        let asked_before = sessions.next_deadline();
        assert_eq!(held(&sessions), (0, None));

        // A minute on the sender's phase has moved; its packet arrives on the lane's
        // thread and moves the receiving lane's phase. Nobody tells the owner.
        let t = PHASE_MAX_MS + 1_000;
        through_the_handle(&mut sender, t);
        assert_eq!(held(&sessions), (1, Some(t + 3_000)));
        assert_ne!(
            asked_before,
            Some(t + 3_000),
            "the answer the owner holds was given before this instant existed"
        );
        // A new query would see it; the owner makes none.
        assert!(sessions.next_deadline().is_some_and(|at| at <= t + 3_000));

        // The owner only ticks, every 100 ms (contract 1).
        let mut now = t;
        while now < t + 3_000 {
            sessions.tick(now);
            assert_eq!(held(&sessions).0, 1, "still held at {now}");
            now += 100;
        }
        sessions.tick(now);
        assert_eq!(
            held(&sessions),
            (0, None),
            "erased by the tick at its instant"
        );
    }

    /// One lane moves to its next phase while another does not: the per-lane instants
    /// say which lane holds a previous key and until when, where the count and the
    /// earliest instant alone could not tell the lanes apart.
    #[test]
    fn the_erase_instants_are_given_lane_by_lane() {
        use crate::handle::Opened;
        let p = RustCrypto;
        let make = |role, local, remote| {
            let secrets = session_secrets(&p, &[1; 32], &[2; 32]).expect("ok");
            let params = SessionParams::new(
                Suite::ChaChaPoly,
                role,
                Kind::Normal,
                local,
                remote,
                secrets,
                0,
            )
            .with_lanes(3);
            Session::new(&p, params).expect("ok")
        };
        let mut sender = make(Role::Initiator, 9, 7);
        let receiver = make(Role::Responder, 7, 9);
        let lanes: Vec<_> = (0..3u8)
            .map(|lane| {
                receiver
                    .rx_lane(lane, [0xaa; 16], Arc::new(AtomicU64::new(0)))
                    .expect("a lane")
            })
            .collect();
        let mut sessions = PeerSessions::new();
        sessions.install(receiver, 0);
        let mut deliver = |lane: u8, now_ms: u64| {
            let mut packet = sender
                .seal(&p, Class::Ip, false, lane, &[0x45; 16], now_ms)
                .expect("seals");
            let opened = lanes[usize::from(lane)]
                .lock()
                .expect("live")
                .open_in_place(&p, &mut packet, now_ms);
            assert!(matches!(opened, Opened::Ip { .. }), "{opened:?}");
        };
        let instants =
            |s: &PeerSessions| s.get(Slot::Current).expect("current").lane_erase_instants();
        // Every lane carries a packet of phase 0: no lane holds a previous key.
        for lane in 0..3 {
            deliver(lane, 0);
        }
        assert_eq!(instants(&sessions), [(0, None), (1, None), (2, None)]);

        // A minute on, lane 1 alone carries a packet: its phase moves, the others' do
        // not.
        let t1 = PHASE_MAX_MS + 1_000;
        deliver(1, t1);
        assert_eq!(
            instants(&sessions),
            [(0, None), (1, Some(t1 + 3_000)), (2, None)]
        );
        // Two seconds later lane 2 moves too: two lanes hold a previous key, each
        // until its own instant, and the session's earliest is lane 1's.
        let t2 = t1 + 2_000;
        deliver(2, t2);
        assert_eq!(
            instants(&sessions),
            [(0, None), (1, Some(t1 + 3_000)), (2, Some(t2 + 3_000))]
        );
        let current = |s: &PeerSessions| {
            let c = s.get(Slot::Current).expect("current");
            (c.previous_lane_keys(), c.lane_erase_at())
        };
        assert_eq!(current(&sessions), (2, Some(t1 + 3_000)));

        // Lane 1's instant: its key is erased, lane 2's is still held. The count goes
        // from 2 to 1 either way; only the per-lane view says WHICH lane still holds one.
        sessions.tick(t1 + 3_000);
        assert_eq!(
            instants(&sessions),
            [(0, None), (1, None), (2, Some(t2 + 3_000))]
        );
        assert_eq!(current(&sessions), (1, Some(t2 + 3_000)));
        // One millisecond before lane 2's instant it is still held; at it, erased.
        sessions.tick(t2 + 2_999);
        assert_eq!(instants(&sessions)[2], (2, Some(t2 + 3_000)));
        sessions.tick(t2 + 3_000);
        assert_eq!(instants(&sessions), [(0, None), (1, None), (2, None)]);
        assert_eq!(current(&sessions), (0, None));
    }

    /// The integrity limit can't be reached from outside in a test, so this one sets
    /// the count just below it.
    #[test]
    fn the_integrity_limit_erases_the_session() {
        let p = RustCrypto;
        let secrets = session_secrets(&p, &[1; 32], &[2; 32]).expect("ok");
        let params = SessionParams::new(
            Suite::ChaChaPoly,
            Role::Responder,
            Kind::Normal,
            7,
            9,
            secrets,
            0,
        );
        let s0 = Session::new(&p, params).expect("ok");
        s0.activity
            .set_failed(integrity_limit(Suite::ChaChaPoly) - 2);
        let mut s = s0;
        let forged = |counter: u64| {
            let header = TransportHeader {
                class: Class::Ip,
                probe: false,
                lane: 0,
                phase: 0,
                receiver_index: 7,
                counter,
            };
            let mut packet = header.encode().to_vec();
            packet.extend_from_slice(&[0u8; 16]);
            packet
        };
        assert_eq!(
            s.open(&p, &forged(5), 0).err(),
            Some(Dropped::InLane(RecvDrop::Auth))
        );
        assert!(!s.is_over(0));
        assert_eq!(
            s.open(&p, &forged(6), 0).err(),
            Some(Dropped::InLane(RecvDrop::Auth))
        );
        assert!(s.is_over(0), "at the limit the keys are erased");
        assert_eq!(s.open(&p, &forged(7), 0).err(), Some(Dropped::Erased));
        assert_eq!(integrity_limit(Suite::AesGcm), 1 << 52);
    }

    /// Design test 15: the failed-tag limit of §7 counts failures seen through a lane's
    /// handle, in the session's one counter, with those seen by the session's own call;
    /// at the limit the session is over and every handle of it is gone.
    #[test]
    fn the_integrity_limit_counts_failures_seen_through_handles() {
        use crate::handle::Opened;
        use std::sync::atomic::Ordering;
        let p = RustCrypto;
        let secrets = session_secrets(&p, &[1; 32], &[2; 32]).expect("ok");
        let params = SessionParams::new(
            Suite::ChaChaPoly,
            Role::Responder,
            Kind::Normal,
            7,
            9,
            secrets,
            0,
        )
        .with_lanes(2);
        let mut s = Session::new(&p, params).expect("ok");
        let limit = integrity_limit(Suite::ChaChaPoly);
        s.activity.set_failed(limit - 3);
        let drops = Arc::new(AtomicU64::new(0));
        let rx1 = s
            .rx_lane(1, [0xaa; 16], Arc::clone(&drops))
            .expect("lane 1");
        let rx0 = s
            .rx_lane(0, [0xaa; 16], Arc::clone(&drops))
            .expect("lane 0");
        let tx1 = s.tx_lane(1).expect("lane 1");
        let forged = |lane: u8, counter: u64| {
            let header = TransportHeader {
                class: Class::Ip,
                probe: false,
                lane,
                phase: 0,
                receiver_index: 7,
                counter,
            };
            let mut packet = header.encode().to_vec();
            packet.extend_from_slice(&[0x45; 32]);
            packet
        };
        // One through lane 1's handle, one through the session's own call (lane 0).
        assert_eq!(
            rx1.lock()
                .expect("live")
                .open_in_place(&p, &mut forged(1, 5), 0),
            Opened::Dropped(RecvDrop::Auth)
        );
        assert_eq!(
            s.open(&p, &forged(0, 6), 0).err(),
            Some(Dropped::InLane(RecvDrop::Auth))
        );
        assert_eq!(s.failed_decryptions(), limit - 1);
        assert!(!s.is_over(0));
        // The last one, through lane 0's handle, reaches the limit.
        assert_eq!(
            rx0.lock()
                .expect("live")
                .open_in_place(&p, &mut forged(0, 7), 0),
            Opened::Dropped(RecvDrop::Auth)
        );
        assert_eq!(s.failed_decryptions(), limit);
        assert!(s.is_over(0), "the session is over at the limit");
        assert_eq!(
            drops.load(Ordering::Relaxed),
            2,
            "the handles' drops are counted"
        );
        // Every handle of it is gone, before the endpoint has even wiped it.
        assert!(rx0.lock().is_err() && rx1.lock().is_err() && tx1.lock().is_err());
        assert_eq!(s.open(&p, &forged(1, 8), 0).err(), Some(Dropped::Erased));
        drop(s);
        assert!(rx1.lock().is_err());
    }

    /// A normal session of 2 lanes that is the current one, as the endpoint installs it.
    fn current_session(p: &RustCrypto) -> Session {
        let secrets = session_secrets(p, &[1; 32], &[2; 32]).expect("ok");
        let params = SessionParams::new(
            Suite::ChaChaPoly,
            Role::Initiator,
            Kind::Normal,
            7,
            9,
            secrets,
            0,
        )
        .with_lanes(2);
        let s = Session::new(p, params).expect("ok");
        s.set_current(true);
        s
    }

    fn ip_packet() -> Vec<u8> {
        let mut packet = vec![0u8; TRANSPORT_HEADER_LEN + 32 + TAG_LEN];
        packet[TRANSPORT_HEADER_LEN] = 0x45;
        packet
    }

    /// The phase limit of §7 can't be reached from outside in a test (250 phases in a
    /// session's 180 seconds), so this one moves a lane to its last phase by hand. At
    /// the end of that phase a handle, a reservation and the session's own call each
    /// refuse with the lane's own answer and leave the mark the tick acts on.
    #[test]
    fn the_last_phase_refuses_by_name_and_asks_for_a_handshake() {
        use crate::handle::SealRefused;
        use crate::lane::{PHASE_LIMIT, PHASE_MAX_MS};
        let p = RustCrypto;
        let mut s = current_session(&p);
        let tx = s.tx_lane(1).expect("lane 1");
        {
            let mut cell = lock_any(&s.send[1]);
            let lane = cell.as_mut().expect("live");
            for _ in 0..PHASE_LIMIT - 1 {
                lane.advance(&p).expect("a phase below the limit");
            }
            assert_eq!(lane.phase(), PHASE_LIMIT - 1);
        }
        // The last phase still seals, for its 60 seconds.
        let mut packet = ip_packet();
        tx.lock()
            .expect("live")
            .seal_in_place(&p, Class::Ip, &mut packet, 1_000)
            .expect("the last phase seals");
        assert!(!s.take_needs_handshake());
        let late = 1_000 + PHASE_MAX_MS;
        // Through a handle.
        let mut packet = ip_packet();
        assert_eq!(
            tx.lock()
                .expect("live")
                .seal_in_place(&p, Class::Ip, &mut packet, late),
            Err(SealRefused::NeedsHandshake)
        );
        assert_eq!(packet, ip_packet(), "the packet is left as it was");
        assert!(s.take_needs_handshake(), "the mark for the tick");
        assert!(!s.take_needs_handshake(), "asking clears it");
        // A reservation.
        assert_eq!(
            tx.lock()
                .expect("live")
                .reserve(&p, Class::Ip, 8, late)
                .err(),
            Some(SealRefused::NeedsHandshake)
        );
        assert!(s.take_needs_handshake());
        // The session's own call.
        let mut packet = ip_packet();
        assert_eq!(
            s.seal_in_place(&p, Class::Ip, false, 1, &mut packet, late),
            Err(SendRefused::Seal(SendError::NeedsHandshake))
        );
        assert!(s.take_needs_handshake());
        // The other lane is not at its limit and goes on.
        let mut packet = ip_packet();
        s.seal_in_place(&p, Class::Ip, false, 0, &mut packet, late)
            .expect("lane 0 seals");
        assert!(!s.take_needs_handshake());
    }

    /// A block refuses at the integrity limit as a sending handle does.
    #[test]
    fn a_block_refuses_at_the_integrity_limit() {
        use crate::handle::BlockError;
        let p = RustCrypto;
        let s = current_session(&p);
        let tx = s.tx_lane(1).expect("lane 1");
        let mut block = tx
            .lock()
            .expect("live")
            .reserve(&p, Class::Ip, 8, 1_000)
            .expect("a block");
        let mut packet = ip_packet();
        block
            .seal_in_place(&p, &mut packet, 1_000)
            .expect("the block seals");
        s.activity.set_failed(integrity_limit(Suite::ChaChaPoly));
        assert!(tx.lock().is_err(), "the handle refuses");
        let mut packet = ip_packet();
        assert_eq!(
            block.seal_in_place(&p, &mut packet, 1_001),
            Err(BlockError::Gone)
        );
        assert_eq!(packet, ip_packet(), "the packet is left as it was");
        assert_eq!(block.remaining(), 0, "and the block is over");
    }
}
