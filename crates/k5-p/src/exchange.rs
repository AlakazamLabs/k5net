//! The pair-key exchange as two state machines (`spec/k5p-v1.md` §8.3 to §8.6): the
//! refresher's and the other's, each with the pair's stored keys.
//!
//! The machines do no I/O and draw no randomness. Each call returns what to send and on
//! which session, which sessions to erase, and whether the stored keys changed (the
//! caller then seals them on disk).

use std::collections::HashMap;

use k5p_crypto::{KEM_DK_LEN, KEM_EK_LEN, KEY_LEN, Provider, Zeroizing};

use crate::keys::Secret;
use crate::pairkey::{Binding, Frame, XID_LEN, derive, pair_key_id, tag_matches, tag_o, tag_r};

/// The retransmit timer's first value.
pub const RESEND_FIRST_MS: u64 = 500;
/// The retransmit timer's largest value.
pub const RESEND_MAX_MS: u64 = 8_000;
/// R abandons an unfinished exchange, and O stops resending `PK2`.
pub const EXCHANGE_MS: u64 = 30_000;
/// O gives its pending key up.
pub const PENDING_MS: u64 = 630_000;
/// R refreshes a key this old.
pub const REFRESH_AFTER_MS: u64 = 24 * 3_600_000;
/// O asks for a refresh of a key this old.
pub const ASK_AFTER_MS: u64 = 26 * 3_600_000;
/// O asks only if no `PK1` came this long after a session was Established.
pub const ASK_WAIT_MS: u64 = 5_000;
/// R takes a `PK_REQ` as a trigger only if no exchange began this recently.
pub const PK_REQ_GAP_MS: u64 = 60_000;
/// More wrong tags than this in [`WRONG_TAG_WINDOW_MS`] from one address mute it.
pub const WRONG_TAG_LIMIT: usize = 3;
/// The window wrong tags are counted in, and how long an address is then ignored.
pub const WRONG_TAG_WINDOW_MS: u64 = 60_000;

/// What a session is, as far as the exchange cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    /// A normal session.
    Normal,
    /// A control-only session: a pair key was used, the lease is out.
    ControlOnly,
    /// A restricted session: no pair key was used.
    Restricted,
}

/// One Established session with the peer.
///
/// Built with [`SessionInfo::new`]; it may gain fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionInfo {
    /// The caller's name for the session (its local index).
    pub id: u32,
    /// Its kind.
    pub kind: SessionKind,
    /// Its transcript hash.
    pub th: [u8; KEY_LEN],
    /// The source address its handshake came from, or the name the relay rules give a
    /// relayed one: wrong tags are counted against it (§8.6), an IPv6 one by its /64.
    pub origin: [u8; 16],
    /// Whether an exchange may run in it. `false` for a normal or control-only session
    /// that counts (§8.4, L539) but in which no exchange runs: a previous session, one
    /// made with a previous static key, the door. Given as [`Best`], such a session says
    /// that a better session than a restricted one exists, and an exchange waits.
    pub exchange_here: bool,
}

impl SessionInfo {
    /// A session.
    pub fn new(id: u32, kind: SessionKind, th: [u8; KEY_LEN], origin: [u8; 16]) -> Self {
        SessionInfo {
            id,
            kind,
            th,
            origin,
            exchange_here: true,
        }
    }

    /// The same session, marked as one that counts but in which no exchange runs
    /// (§8.4, L539).
    pub fn no_exchange(mut self) -> Self {
        self.exchange_here = false;
        self
    }
}

/// The best session with the peer for an exchange to run in: the normal one if there
/// is one, else the control-only one, else the restricted one. **When a normal or
/// control-only session counts (§8.4, L539) but none may carry an exchange,** it is that
/// session with [`SessionInfo::exchange_here`] false: a better session than a restricted
/// one exists, and an exchange waits for one made with current keys.
pub type Best<'a> = Option<&'a SessionInfo>;

fn better_exists(best: Best<'_>) -> bool {
    best.is_some_and(|s| s.kind != SessionKind::Restricted)
}

/// The session a pair-key frame goes on when it is tied to no session, a `PK3` sent
/// again, a `PK_ACK` or a `PK_REQ` (§8.4, draft 78): the one the rule picks at the moment
/// it is sent, whichever session the frame that caused it arrived on. That is `best`
/// when an exchange may run in it. When none may (only a previous session counts, or
/// one made with a previous static key, or the door), the frame is not sent: a previous
/// session carries no pair-key frame, and in the others the peer drops every one.
fn pick(best: Best<'_>) -> Option<u32> {
    best.filter(|s| s.exchange_here).map(|s| s.id)
}

/// The session a frame goes on that an arriving frame caused: a `PK_ACK`, a `PK_REQ`
/// that answers a `PK3`, a `PK3` sent again for a `PK2` (§8.4, draft 79). The one the
/// rule picks, with one case apart: when the rule picks no normal or control-only
/// session and the causing frame came in on a restricted session, that restricted
/// session. The two ends can hold two restricted sessions in opposite order (each holds
/// the one it answered from the CONF and its own only from the ACK), so "Established
/// first" names one session at R and the other at O; the exchange stays in the session
/// it began in.
fn answer_on(came_on: &SessionInfo, best: Best<'_>) -> Option<u32> {
    match best {
        Some(b) if b.kind == SessionKind::Restricted && came_on.kind == SessionKind::Restricted => {
            Some(came_on.id)
        }
        _ => pick(best),
    }
}

/// The random values one exchange needs from the caller. The machines take a function
/// that draws them and call it only when an exchange starts or is answered.
pub struct ExchangeRandom {
    /// A new exchange id (used by R only).
    pub xid: [u8; XID_LEN],
    /// The randomness of this side's ML-KEM encapsulation.
    pub kem_randomness: Zeroizing<[u8; 32]>,
}

/// The two machines' fixed facts: who they are and their static ML-KEM keys, as the
/// roster has them.
pub struct Pair {
    /// R's `peer_id`.
    pub peer_id_r: [u8; 16],
    /// O's `peer_id`.
    pub peer_id_o: [u8; 16],
    /// R's static encapsulation key.
    pub ek_r: Box<[u8; KEM_EK_LEN]>,
    /// O's static encapsulation key.
    pub ek_o: Box<[u8; KEM_EK_LEN]>,
    /// This machine's own static decapsulation key.
    pub dk_mine: Zeroizing<[u8; KEM_DK_LEN]>,
}

/// One stored pair key.
pub struct StoredKey {
    /// The key.
    pub key: Secret,
    /// Its `pair_key_id`.
    pub id: [u8; 8],
    /// When this process made it, or `None` if it was read from disk: ages aren't
    /// saved, so such a key is refreshed at the first session.
    pub made_ms: Option<u64>,
}

impl StoredKey {
    /// A key read from disk.
    pub fn loaded<P: Provider>(p: &P, key: Secret) -> Self {
        let id = pair_key_id(p, &key);
        StoredKey {
            key,
            id,
            made_ms: None,
        }
    }
}

/// The pair keys stored for one peer: the current one and the previous one (§8.3).
#[derive(Default)]
pub struct KeyStore {
    current: Option<StoredKey>,
    previous: Option<StoredKey>,
}

impl KeyStore {
    /// A store with what was read from disk.
    pub fn new(current: Option<StoredKey>, previous: Option<StoredKey>) -> Self {
        KeyStore { current, previous }
    }

    /// The current key.
    pub fn current(&self) -> Option<&StoredKey> {
        self.current.as_ref()
    }

    /// The previous key.
    pub fn previous(&self) -> Option<&StoredKey> {
        self.previous.as_ref()
    }

    fn commit(&mut self, key: StoredKey) {
        self.previous = self.current.take();
        self.current = Some(key);
    }

    fn find(&self, id: &[u8; 8]) -> Option<&Secret> {
        [&self.current, &self.previous]
            .into_iter()
            .flatten()
            .find(|k| &k.id == id)
            .map(|k| &k.key)
    }

    /// A handshake completed with the key `id`. If that is the current key, the
    /// previous one is erased: both sides do this after the first such handshake.
    /// Returns whether anything changed.
    fn used(&mut self, id: &[u8; 8]) -> bool {
        let is_current = self.current.as_ref().is_some_and(|k| &k.id == id);
        is_current && self.previous.take().is_some()
    }

    fn wants_refresh(&self, after_ms: u64, now_ms: u64) -> bool {
        self.current.as_ref().is_some_and(|k| {
            k.made_ms
                .is_none_or(|made| now_ms.saturating_sub(made) >= after_ms)
        })
    }
}

/// Test hook: the stored keys a store holds, in INTEROP.md §3.8's words.
#[cfg(feature = "test-hooks")]
fn store_words(store: &KeyStore) -> Vec<&'static str> {
    let mut words = Vec::new();
    if store.current.is_some() {
        words.push("current");
    }
    if store.previous.is_some() {
        words.push("previous");
    }
    words
}

/// What one step asks of the caller.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Out {
    /// Frames to send, each on the session named.
    pub send: Vec<(u32, Frame)>,
    /// Sessions to erase.
    pub erase_sessions: Vec<u32>,
    /// A tag did not verify (§8.6): raise it in the status.
    pub alarm: bool,
    /// What that alarm names (§8.6, draft 104); `Some` exactly when `alarm` is set.
    pub wrong_tag: Option<WrongTag>,
    /// The stored keys changed: seal them on disk.
    pub stored_changed: bool,
    /// A key was committed by a frame on this session. If the session is restricted,
    /// its initiator starts a new handshake at once (§8.5).
    pub committed_on: Option<u32>,
    /// The frame was ignored by a rule (a muted address, or a restricted session while a
    /// better one exists). Counted by the caller.
    pub ignored: bool,
}

/// The address a wrong tag is counted against (§8.6, draft 47): the source at the lowest
/// level of the source budget. An IPv4 address (IPv4-mapped here) is itself; of anything
/// else the first 8 bytes, its /64, so a relayed name counts as its pair (relay §5). The
/// port was never part of it.
fn counted_as(origin: &[u8; 16]) -> [u8; 16] {
    let is_v4 = origin[..10] == [0u8; 10] && origin[10] == 0xff && origin[11] == 0xff;
    if is_v4 {
        return *origin;
    }
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&origin[..8]);
    key
}

/// One wrong tag, as the alarm in a machine's status names it (§8.6, draft 104).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrongTag {
    /// The address it was counted against: where the session's handshake came from (the
    /// INIT's source for a session this machine answered, the RESP's for one it began), as
    /// §8.6 counts it: an IPv4 address (IPv4-mapped) is itself; of anything else the /64,
    /// with the rest zero, so a relayed name is its pair (relay §5). Never a port.
    pub address: [u8; 16],
    /// The instant at which pair-key frames from that address are taken again, if this
    /// wrong tag muted it (the fourth within 60 seconds); `None` if it is not muted.
    pub muted_until_ms: Option<u64>,
}

/// Wrong tags per address (§8.6), an address being what [`counted_as`] makes of it.
#[derive(Default)]
struct WrongTags {
    seen: HashMap<[u8; 16], Vec<u64>>,
    muted_until: HashMap<[u8; 16], u64>,
}

impl WrongTags {
    fn muted(&mut self, origin: &[u8; 16], now_ms: u64) -> bool {
        let origin = &counted_as(origin);
        match self.muted_until.get(origin) {
            Some(until) if now_ms < *until => true,
            Some(_) => {
                self.muted_until.remove(origin);
                false
            }
            None => false,
        }
    }

    /// Counts one wrong tag against `origin`, and says what the alarm names of it.
    fn record(&mut self, origin: &[u8; 16], now_ms: u64) -> WrongTag {
        let origin = &counted_as(origin);
        let times = self.seen.entry(*origin).or_default();
        times.retain(|t| now_ms.saturating_sub(*t) < WRONG_TAG_WINDOW_MS);
        times.push(now_ms);
        if times.len() > WRONG_TAG_LIMIT {
            self.muted_until
                .insert(*origin, now_ms + WRONG_TAG_WINDOW_MS);
            self.seen.remove(origin);
        }
        WrongTag {
            address: *origin,
            muted_until_ms: self
                .muted_until
                .get(origin)
                .copied()
                .filter(|until| now_ms < *until),
        }
    }
}

struct Resend {
    next_ms: u64,
    interval_ms: u64,
}

impl Resend {
    fn start(now_ms: u64) -> Self {
        Resend {
            next_ms: now_ms + RESEND_FIRST_MS,
            interval_ms: RESEND_FIRST_MS,
        }
    }

    /// Whether a resend is due; if so the timer moves on, doubling up to 8 s.
    fn due(&mut self, now_ms: u64) -> bool {
        if now_ms < self.next_ms {
            return false;
        }
        self.interval_ms = (self.interval_ms * 2).min(RESEND_MAX_MS);
        self.next_ms = now_ms + self.interval_ms;
        true
    }
}

// ---------------------------------------------------------------------------
// The refresher
// ---------------------------------------------------------------------------

struct AwaitPk2 {
    xid: [u8; XID_LEN],
    ct_r: Box<[u8; k5p_crypto::KEM_CT_LEN]>,
    ss_r: Secret,
    session: SessionInfo,
    began_ms: u64,
    resend: Resend,
}

enum RState {
    Idle,
    AwaitPk2(Box<AwaitPk2>),
    Done {
        xid: [u8; XID_LEN],
        pk3: Frame,
        /// The restricted session it committed on, while that session exists (§8.4: an
        /// exchange is then still under way).
        on: Option<u32>,
        /// Whether it committed on a restricted session that this machine initiated with
        /// an INIT that NAMED a pair key. Its handshakes then name the NEW key (§8.4,
        /// §8.5): O answered restricted, so it does not hold the key named, which is now
        /// the previous one (after a loss of keys O holds it in no slot); and O holds the
        /// new one, as pending at least, since it sent `PK2`. Any other restricted
        /// session (a first contact, whose INITs name no key; one O initiated) says
        /// nothing of the kind, and the previous key is named as ever.
        restricted: bool,
    },
}

/// The refresher's state, as tests and status pages see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefresherState {
    /// No exchange.
    Idle,
    /// `PK1` sent.
    AwaitPk2,
    /// The key is stored and `PK3` is kept, until O is known to have it.
    Done,
}

/// The refresher's side of the exchange with one peer.
pub struct Refresher {
    pair: Pair,
    store: KeyStore,
    state: RState,
    trigger: bool,
    /// An exchange was abandoned because its session was erased: the timer runs once,
    /// at once, to start again on the best session already there.
    kick: bool,
    last_began_ms: Option<u64>,
    wrong: WrongTags,
    /// The handshakes this machine started whose INIT named a pair key, by the index
    /// of the session each gives. One that gives a RESTRICTED session shows that O did
    /// not use the key named (§8.4, "A handshake names its key").
    keyed_restricted: Vec<u32>,
}

impl Refresher {
    /// A refresher with the keys read from disk.
    pub fn new(pair: Pair, store: KeyStore) -> Self {
        Refresher {
            pair,
            store,
            state: RState::Idle,
            trigger: false,
            kick: false,
            last_began_ms: None,
            wrong: WrongTags::default(),
            keyed_restricted: Vec::new(),
        }
    }

    /// This machine sent an INIT that named a pair key; the session it gives will have
    /// this index. A commit on that session, if it comes back restricted, makes
    /// [`key_to_name`](Self::key_to_name) give the new key. Only the last few are kept: an attempt that
    /// gives no session is never erased, and would otherwise stay.
    pub fn named_a_key_in(&mut self, index: u32) {
        if self.keyed_restricted.len() >= 8 {
            self.keyed_restricted.remove(0);
        }
        self.keyed_restricted.push(index);
    }

    /// Test hook: the secrets held, in INTEROP.md §3.8's words.
    #[cfg(feature = "test-hooks")]
    pub fn held_words(&self) -> Vec<&'static str> {
        let mut words = store_words(&self.store);
        if matches!(self.state, RState::AwaitPk2(_)) {
            words.push("ss_R");
        }
        words
    }

    /// The state.
    pub fn state(&self) -> RefresherState {
        match self.state {
            RState::Idle => RefresherState::Idle,
            RState::AwaitPk2(_) => RefresherState::AwaitPk2,
            RState::Done { .. } => RefresherState::Done,
        }
    }

    /// The stored keys.
    pub fn store(&self) -> &KeyStore {
        &self.store
    }

    /// The key an INIT to the peer names: the current one, except that in Done it is the
    /// previous one, if there is one, until a handshake completes with the new one.
    /// The exception to that: after a commit on a restricted session that this machine
    /// initiated with an INIT naming a pair key it is the new one (§8.4, draft 38): O
    /// answered restricted, so it does not hold the key named.
    pub fn key_to_name(&self) -> Option<&StoredKey> {
        if matches!(
            self.state,
            RState::Done {
                restricted: false,
                ..
            }
        ) && self.store.previous.is_some()
        {
            return self.store.previous.as_ref();
        }
        self.store.current.as_ref()
    }

    /// The key a received INIT names, if it is the current or the previous one.
    pub fn key_named(&self, id: &[u8; 8]) -> Option<&Secret> {
        self.store.find(id)
    }

    /// When [`Refresher::on_timer`] next has something to do.
    pub fn next_deadline(&self) -> Option<u64> {
        if self.kick {
            // Due at once: an exchange was abandoned for an erased session.
            return Some(0);
        }
        match &self.state {
            RState::AwaitPk2(a) => Some(a.resend.next_ms.min(a.began_ms + EXCHANGE_MS)),
            // The age trigger, until it has fired: once the trigger is pending there is
            // nothing more for a timer to do, and the next Established session starts.
            _ if self.trigger => None,
            _ => self
                .store
                .current
                .as_ref()
                .and_then(|k| k.made_ms)
                .map(|made| made + REFRESH_AFTER_MS),
        }
    }

    /// An operator asked for a refresh: a trigger like any other.
    pub fn request(&mut self) {
        self.trigger = true;
    }

    /// A session in which no exchange ran can carry one from now (§8.4, draft 101: this
    /// machine applied the entry of the key it answered that session under): the timer
    /// pass of this instant starts the exchange a trigger owes.
    pub fn start_now(&mut self) {
        self.kick = true;
    }

    /// Either machine's static KEM key changed in the roster: an exchange under way is
    /// abandoned without an alarm, and another is due.
    pub fn kem_keys_changed(&mut self, pair: Pair) {
        self.pair = pair;
        if matches!(self.state, RState::AwaitPk2(_)) {
            self.state = RState::Idle;
        }
        self.trigger = true;
    }

    fn start<P: Provider>(
        &mut self,
        p: &P,
        session: &SessionInfo,
        random: ExchangeRandom,
        now_ms: u64,
        out: &mut Out,
    ) {
        let Ok((ct_r, ss_r)) = p.kem_encaps(&self.pair.ek_o, &random.kem_randomness) else {
            // The roster's key for O does not validate: nothing can be started.
            return;
        };
        let ct_r = Box::new(ct_r);
        out.send.push((
            session.id,
            Frame::Pk1 {
                xid: random.xid,
                ct_r: ct_r.clone(),
            },
        ));
        self.state = RState::AwaitPk2(Box::new(AwaitPk2 {
            xid: random.xid,
            ct_r,
            ss_r,
            session: *session,
            began_ms: now_ms,
            resend: Resend::start(now_ms),
        }));
        self.trigger = false;
        self.last_began_ms = Some(now_ms);
    }

    /// Starts an exchange if one is due and may run: a trigger is pending, the state is
    /// Idle or Done, and there is a session to run it in.
    fn start_if_due<P: Provider>(
        &mut self,
        p: &P,
        best: Best<'_>,
        random: impl FnOnce() -> ExchangeRandom,
        now_ms: u64,
        out: &mut Out,
    ) {
        if self.store.wants_refresh(REFRESH_AFTER_MS, now_ms) {
            self.trigger = true;
        }
        let Some(session) = best else {
            return;
        };
        // §8.4 (L539): a session counts in which no exchange runs; the trigger stays.
        if !session.exchange_here {
            return;
        }
        if !self.trigger || matches!(self.state, RState::AwaitPk2(_)) {
            return;
        }
        if self.wrong.muted(&session.origin, now_ms) {
            return;
        }
        self.start(p, session, random(), now_ms, out);
    }

    /// A session with O became Established. `named` is the pair key its handshake
    /// used, if any; `best` is the best session with O now (this one included).
    pub fn on_established<P: Provider>(
        &mut self,
        p: &P,
        session: &SessionInfo,
        named: Option<&[u8; 8]>,
        best: Best<'_>,
        random: impl FnOnce() -> ExchangeRandom,
        now_ms: u64,
    ) -> Out {
        let mut out = Out::default();
        if let Some(id) = named {
            let new = self.store.current.as_ref().is_some_and(|k| &k.id == id);
            if let RState::Done { pk3, .. } = &self.state {
                if new {
                    // A handshake completed with the new key: O has it.
                    self.state = RState::Idle;
                } else if let Some(on) = pick(best) {
                    // It used the previous key: O didn't get PK3. The kept one goes on
                    // the session the rule picks (§8.4, draft 78).
                    out.send.push((on, pk3.clone()));
                }
            }
            if self.store.used(id) {
                out.stored_changed = true;
            }
        }
        // §8.4 (draft 78): an exchange in AwaitPK2 in a normal or control-only session
        // that is no longer the one the rule picks, because a newer normal or
        // control-only session became Established, is abandoned. `PK1` and `PK2` are
        // tied to their session and cannot move with the rule, and the older session's
        // other end may be gone 10 s after it was replaced there. A new exchange (a new
        // `xid`) starts below on the session the rule picks now; no `PK1` is sent again
        // on the older one. A restricted session that becomes Established is not this
        // row's event, and an exchange that runs in a restricted session is not its
        // subject: a normal session erases that one, and the exchange goes with it.
        let replaced = session.kind != SessionKind::Restricted
            && matches!(
                &self.state,
                RState::AwaitPk2(a)
                    if a.session.kind != SessionKind::Restricted
                        && !best.is_some_and(|b| b.id == a.session.id)
            );
        if replaced {
            self.state = RState::Idle;
            self.trigger = true;
        }
        // §8.4 (draft 35): an exchange is under way in AwaitPK2, and in Done while the
        // restricted session it committed on still exists.
        let under_way = matches!(
            self.state,
            RState::AwaitPk2(_) | RState::Done { on: Some(_), .. }
        );
        // §8.4 (draft 50): an exchange in AwaitPK2 in a normal session that no longer
        // counts (it is dead) is abandoned for the restricted session.
        let stale = self.awaits_on_a_session_that_does_not_count(best);
        if session.kind == SessionKind::Restricted && stale {
            self.state = RState::Idle;
            self.trigger = true;
        }
        if session.kind == SessionKind::Restricted && !better_exists(best) && !under_way {
            // A restricted session is Established and there is no better one: a trigger
            // (§8.5). A second restricted session (the two slots of §5) that becomes
            // Established while an exchange is under way starts nothing: the exchange
            // stays in the session it began in, and no trigger is left pending to start
            // another after it.
            self.trigger = true;
        }
        self.start_if_due(p, best, random, now_ms, &mut out);
        out
    }

    /// Whether an exchange is in AwaitPK2 in a normal or control-only session while no
    /// such session counts (§8.4: the one it runs in is dead).
    fn awaits_on_a_session_that_does_not_count(&self, best: Best<'_>) -> bool {
        matches!(&self.state, RState::AwaitPk2(a) if a.session.kind != SessionKind::Restricted)
            && !better_exists(best)
    }

    /// The last normal or control-only session with O that counted has stopped
    /// counting: it was erased, or `DEAD_AFTER` has judged it dead. `best` is the best
    /// session with O now. If that is a restricted session, this moment is a trigger
    /// (§8.4, draft 50: the condition comes to hold, whichever happened last), and an
    /// exchange in AwaitPK2 on the dead session is abandoned for it. A hub needs this:
    /// it starts no handshake, so no new restricted session comes to it.
    pub fn on_better_gone<P: Provider>(
        &mut self,
        p: &P,
        best: Best<'_>,
        random: impl FnOnce() -> ExchangeRandom,
        now_ms: u64,
    ) -> Out {
        let mut out = Out::default();
        if !best.is_some_and(|s| s.kind == SessionKind::Restricted) {
            return out;
        }
        // An exchange is under way in a restricted session (§8.4, draft 35).
        let under_way = match &self.state {
            RState::Done { on, .. } => on.is_some(),
            RState::AwaitPk2(a) => a.session.kind == SessionKind::Restricted,
            RState::Idle => false,
        };
        if under_way {
            return out;
        }
        if matches!(self.state, RState::AwaitPk2(_)) {
            // In AwaitPK2 on the session that no longer counts: abandoned.
            self.state = RState::Idle;
        }
        self.trigger = true;
        self.start_if_due(p, best, random, now_ms, &mut out);
        out
    }

    /// The session an exchange is running in was erased.
    pub fn on_session_erased(&mut self, id: u32) {
        self.keyed_restricted.retain(|s| *s != id);
        if matches!(&self.state, RState::AwaitPk2(a) if a.session.id == id) {
            self.state = RState::Idle;
            self.trigger = true;
            // Another Established session may already be there (the peer restarted and
            // its new session came before this one was erased): the timer starts on it.
            self.kick = true;
        }
        if let RState::Done { on, .. } = &mut self.state
            && *on == Some(id)
        {
            // The session it committed on is gone: no exchange is under way any more.
            *on = None;
        }
    }

    /// Runs what is due: a `PK1` resend, the 30 s limit, the age trigger, or a new start
    /// after an exchange was abandoned for an erased session.
    pub fn on_timer<P: Provider>(
        &mut self,
        p: &P,
        best: Best<'_>,
        random: impl FnOnce() -> ExchangeRandom,
        now_ms: u64,
    ) -> Out {
        let mut out = Out::default();
        self.kick = false;
        if let RState::AwaitPk2(a) = &mut self.state {
            if now_ms.saturating_sub(a.began_ms) >= EXCHANGE_MS {
                if a.session.kind == SessionKind::Restricted {
                    out.erase_sessions.push(a.session.id);
                }
                self.state = RState::Idle;
                self.trigger = true;
                return out;
            }
            if a.resend.due(now_ms) {
                out.send.push((
                    a.session.id,
                    Frame::Pk1 {
                        xid: a.xid,
                        ct_r: a.ct_r.clone(),
                    },
                ));
            }
            return out;
        }
        self.start_if_due(p, best, random, now_ms, &mut out);
        out
    }

    /// A pair-key frame arrived on `session`.
    pub fn on_frame<P: Provider>(
        &mut self,
        p: &P,
        session: &SessionInfo,
        frame: &Frame,
        best: Best<'_>,
        random: impl FnOnce() -> ExchangeRandom,
        now_ms: u64,
    ) -> Out {
        let mut out = Out::default();
        if matches!(frame, Frame::PkPing) {
            // §8.5 (draft 51): nothing is done with it, and nothing is counted.
            return out;
        }
        if self.wrong.muted(&session.origin, now_ms) {
            out.ignored = true;
            return out;
        }
        match frame {
            Frame::Pk2 {
                xid,
                ct_o,
                tag_o: received,
            } => self.on_pk2(p, session, xid, ct_o, received, best, now_ms, &mut out),
            Frame::PkAck { xid } => {
                if matches!(&self.state, RState::Done { xid: done, .. } if done == xid) {
                    self.state = RState::Idle;
                }
            }
            Frame::PkReq => {
                if session.kind == SessionKind::Restricted && better_exists(best) {
                    out.ignored = true;
                    return out;
                }
                let recent = self
                    .last_began_ms
                    .is_some_and(|t| now_ms.saturating_sub(t) < PK_REQ_GAP_MS);
                if !matches!(self.state, RState::AwaitPk2(_)) && !recent {
                    self.trigger = true;
                    self.start_if_due(p, best, random, now_ms, &mut out);
                }
            }
            // Only R sends these two; one arriving at R is dropped.
            Frame::Pk1 { .. } | Frame::Pk3 { .. } | Frame::PkPing => {}
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn on_pk2<P: Provider>(
        &mut self,
        p: &P,
        session: &SessionInfo,
        xid: &[u8; XID_LEN],
        ct_o: &[u8; k5p_crypto::KEM_CT_LEN],
        received: &[u8; 32],
        best: Best<'_>,
        now_ms: u64,
        out: &mut Out,
    ) {
        match &self.state {
            RState::Done { xid: done, pk3, .. } if done == xid => {
                // The kept `PK3` again, on the session the rule picks (§8.4, draft 78),
                // whichever session this `PK2` came on; with only restricted sessions,
                // on the one it came in (draft 79).
                if let Some(on) = answer_on(session, best) {
                    out.send.push((on, pk3.clone()));
                }
            }
            RState::AwaitPk2(a) if &a.xid == xid && a.session.id == session.id => {
                let ss_o = p.kem_decaps(&self.pair.dk_mine, ct_o);
                let binding = Binding {
                    th: &a.session.th,
                    peer_id_r: &self.pair.peer_id_r,
                    peer_id_o: &self.pair.peer_id_o,
                    ek_r: &self.pair.ek_r,
                    ek_o: &self.pair.ek_o,
                    ct_r: &a.ct_r,
                    ct_o,
                };
                let keys = derive(p, &binding, &a.ss_r, &ss_o).ok();
                let right = keys
                    .as_ref()
                    .is_some_and(|k| tag_matches(&tag_o(p, &k.tag_key, xid), received));
                match keys {
                    Some(keys) if right => {
                        let pk3 = Frame::Pk3 {
                            xid: *xid,
                            tag_r: tag_r(p, &keys.tag_key, xid),
                        };
                        let id = pair_key_id(p, &keys.pair_key);
                        self.store.commit(StoredKey {
                            key: keys.pair_key,
                            id,
                            made_ms: Some(now_ms),
                        });
                        out.send.push((session.id, pk3.clone()));
                        out.stored_changed = true;
                        out.committed_on = Some(session.id);
                        self.state = RState::Done {
                            xid: *xid,
                            pk3,
                            on: (session.kind == SessionKind::Restricted).then_some(session.id),
                            restricted: session.kind == SessionKind::Restricted
                                && self.keyed_restricted.contains(&session.id),
                        };
                    }
                    _ => {
                        // §8.6: the exchange and the session go; the stored keys stay.
                        out.wrong_tag = Some(self.wrong.record(&session.origin, now_ms));
                        out.erase_sessions.push(session.id);
                        out.alarm = true;
                        self.state = RState::Idle;
                        self.trigger = true;
                    }
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// The other
// ---------------------------------------------------------------------------

struct AwaitPk3 {
    xid: [u8; XID_LEN],
    pending: StoredKey,
    tag_key: Secret,
    pk2: Frame,
    session: u32,
    began_ms: u64,
    resend: Option<Resend>,
}

/// The other's state, as tests and status pages see it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtherState {
    /// No exchange.
    Idle,
    /// `PK2` sent; a pending key is held.
    AwaitPk3,
}

/// The other's side of the exchange with one peer.
pub struct Other {
    pair: Pair,
    store: KeyStore,
    state: Option<Box<AwaitPk3>>,
    last_committed: Option<[u8; XID_LEN]>,
    /// Sessions a `PK_REQ` has been sent on: at most one each.
    asked_on: Vec<u32>,
    /// When the best session was Established, and whether a `PK1` has come since.
    established: Option<(u32, u64)>,
    pk1_since_established: bool,
    /// That session's 5 s mark has been read (§8.4, draft 70): the check of an old key
    /// is made at that one instant and at no later one of the session's life.
    mark_read: bool,
    wrong: WrongTags,
}

impl Other {
    /// The other, with the keys read from disk.
    pub fn new(pair: Pair, store: KeyStore) -> Self {
        Other {
            pair,
            store,
            state: None,
            last_committed: None,
            asked_on: Vec::new(),
            established: None,
            pk1_since_established: false,
            mark_read: false,
            wrong: WrongTags::default(),
        }
    }

    /// Test hook: the secrets held, in INTEROP.md §3.8's words.
    #[cfg(feature = "test-hooks")]
    pub fn held_words(&self) -> Vec<&'static str> {
        let mut words = store_words(&self.store);
        if self.state.is_some() {
            words.extend(["pending", "tag_key"]);
        }
        words
    }

    /// The state.
    pub fn state(&self) -> OtherState {
        if self.state.is_some() {
            OtherState::AwaitPk3
        } else {
            OtherState::Idle
        }
    }

    /// The stored keys.
    pub fn store(&self) -> &KeyStore {
        &self.store
    }

    /// The id of the pending key, if one is held.
    pub fn pending_id(&self) -> Option<[u8; 8]> {
        self.state.as_ref().map(|a| a.pending.id)
    }

    /// The key an INIT to the peer names: the current one.
    pub fn key_to_name(&self) -> Option<&StoredKey> {
        self.store.current.as_ref()
    }

    /// The key a received INIT names, if it is the current, the previous or the pending
    /// one (§4.2).
    pub fn key_named(&self, id: &[u8; 8]) -> Option<&Secret> {
        self.store.find(id).or_else(|| {
            self.state
                .as_ref()
                .filter(|a| &a.pending.id == id)
                .map(|a| &a.pending.key)
        })
    }

    /// When [`Other::on_timer`] next has something to do.
    pub fn next_deadline(&self) -> Option<u64> {
        let exchange = self.state.as_ref().map(|a| {
            let resend = a
                .resend
                .as_ref()
                .map_or(u64::MAX, |r| r.next_ms.min(a.began_ms + EXCHANGE_MS));
            resend.min(a.began_ms + PENDING_MS)
        });
        [exchange, self.ask_mark()].into_iter().flatten().min()
    }

    /// The instant of O's check of an old key, **if it can fire there** (§8.4, draft
    /// 70): the 5 s mark of the session with R that most recently became Established,
    /// when that mark has not been read, O is Idle, no `PK1` has come on that session,
    /// no `PK_REQ` has been sent on it, and the key will be 26 hours old AT the mark
    /// or was made before this process started. The key's age is a condition read at
    /// the mark, not a clock of its own: a key that turns 26 hours old later in the
    /// session's life is nothing due, and the next session's mark reads it.
    fn ask_mark(&self) -> Option<u64> {
        let (session, at) = self.established?;
        if self.mark_read
            || self.state.is_some()
            || self.pk1_since_established
            || self.asked_on.contains(&session)
        {
            return None;
        }
        let mark = at + ASK_WAIT_MS;
        self.store.wants_refresh(ASK_AFTER_MS, mark).then_some(mark)
    }

    /// Either machine's static KEM key changed in the roster: an exchange under way is
    /// abandoned without an alarm.
    pub fn kem_keys_changed(&mut self, pair: Pair) {
        self.pair = pair;
        self.state = None;
    }

    /// Commits the pending key. `session` is the session the commit came on (the `PK3`'s,
    /// or the one a CONF naming the pending key made); the `PK_ACK` goes on `ack_on`, the
    /// session the rule picks (§8.4, draft 78), if there is one.
    fn commit(&mut self, session: u32, ack_on: Option<u32>, out: &mut Out) {
        if let Some(a) = self.state.take() {
            let AwaitPk3 { xid, pending, .. } = *a;
            self.store.commit(pending);
            self.last_committed = Some(xid);
            if let Some(on) = ack_on {
                out.send.push((on, Frame::PkAck { xid }));
            }
            out.stored_changed = true;
            out.committed_on = Some(session);
        }
    }

    fn ask(&mut self, session: u32, out: &mut Out) {
        if !self.asked_on.contains(&session) {
            self.asked_on.push(session);
            out.send.push((session, Frame::PkReq));
        }
    }

    /// A session with R became Established. `named` is the pair key its handshake
    /// used, if any. If it names the pending key, that commits it: this is what a CONF
    /// from R after a lost `PK3` does.
    pub fn on_established(
        &mut self,
        session: &SessionInfo,
        named: Option<&[u8; 8]>,
        now_ms: u64,
    ) -> Out {
        let mut out = Out::default();
        self.established = Some((session.id, now_ms));
        self.pk1_since_established = false;
        self.mark_read = false;
        // §8.4 (drafts 78 and 79): `PK2` belongs to the session `PK1` came in (§8.2).
        // Once a newer normal or control-only session has become Established, that
        // session is a previous one or no longer the one the rule picks, and `PK2` is
        // sent there no more: R abandons that exchange, and its new `PK1` replaces the
        // pending key, which is kept. Nothing else stops it: a session `DEAD_AFTER`
        // has judged dead, with no newer one, is not a previous session.
        if session.kind != SessionKind::Restricted
            && let Some(a) = self.state.as_mut()
            && a.session != session.id
        {
            a.resend = None;
        }
        if let Some(id) = named {
            if self.state.as_ref().is_some_and(|a| &a.pending.id == id) {
                // The session this CONF made is a normal or control-only one, and the
                // one Established last: the session the rule picks (§8.4, draft 79).
                self.commit(session.id, Some(session.id), &mut out);
            }
            if self.store.used(id) {
                out.stored_changed = true;
            }
        }
        out
    }

    /// A session was erased: nothing more is sent on it.
    pub fn on_session_erased(&mut self, id: u32) {
        self.asked_on.retain(|s| *s != id);
        if self.established.is_some_and(|(s, _)| s == id) {
            self.established = None;
        }
    }

    /// Runs what is due: a `PK2` resend, the 30 s and 630 s limits, or a `PK_REQ` for a
    /// key that is 26 hours old or was made before this process started. `best` is the
    /// best session with R now: the `PK_REQ` goes on the session the rule picks (§8.4,
    /// draft 78). The `PK2` is sent again in the session its `PK1` came in, until a newer
    /// normal or control-only session became Established
    /// ([`on_established`](Self::on_established)).
    pub fn on_timer(&mut self, best: Best<'_>, now_ms: u64) -> Out {
        let mut out = Out::default();
        // The session's 5 s mark, read once, at the first run at or after it, with the
        // key's age as it was AT the mark (§8.4, draft 70).
        let mark = self
            .established
            .map(|(session, at)| (session, at + ASK_WAIT_MS))
            .filter(|(_, mark)| !self.mark_read && now_ms >= *mark);
        if let Some((_, mark)) = mark {
            self.mark_read = true;
            if self.state.is_none()
                && !self.pk1_since_established
                && self.store.wants_refresh(ASK_AFTER_MS, mark)
                && let Some(on) = pick(best)
            {
                // On the session the rule picks, whichever the mark was measured on.
                self.ask(on, &mut out);
            }
        }
        if let Some(a) = self.state.as_mut() {
            let age = now_ms.saturating_sub(a.began_ms);
            if age >= PENDING_MS {
                self.state = None;
            } else if age >= EXCHANGE_MS {
                a.resend = None;
            } else if a.resend.as_mut().is_some_and(|r| r.due(now_ms)) {
                // On a session `DEAD_AFTER` has judged dead too (draft 79).
                out.send.push((a.session, a.pk2.clone()));
            }
            return out;
        }
        out
    }

    /// A pair-key frame arrived on `session`. `best` is the best session with R now.
    pub fn on_frame<P: Provider>(
        &mut self,
        p: &P,
        session: &SessionInfo,
        frame: &Frame,
        best: Best<'_>,
        random: impl FnOnce() -> ExchangeRandom,
        now_ms: u64,
    ) -> Out {
        let mut out = Out::default();
        if matches!(frame, Frame::PkPing) {
            // §8.5 (draft 51): nothing is done with it, and nothing is counted.
            return out;
        }
        if self.wrong.muted(&session.origin, now_ms) {
            out.ignored = true;
            return out;
        }
        match frame {
            Frame::Pk1 { .. } | Frame::Pk3 { .. }
                if session.kind == SessionKind::Restricted && better_exists(best) =>
            {
                // O takes pair-key frames from one session only (§8.4).
                out.ignored = true;
            }
            Frame::Pk1 { xid, ct_r } => {
                self.pk1_since_established = true;
                match self.state.as_ref() {
                    Some(a) if &a.xid == xid => {
                        // The same exchange: the same PK2, in the session it belongs to.
                        if a.session == session.id {
                            out.send.push((a.session, a.pk2.clone()));
                        }
                    }
                    _ => {
                        // A new exchange: any pending key is erased first.
                        self.state = None;
                        self.answer(p, session, xid, ct_r, random(), now_ms, &mut out);
                    }
                }
            }
            Frame::Pk3 {
                xid,
                tag_r: received,
            } => match self.state.as_ref() {
                Some(a) if &a.xid == xid => {
                    if tag_matches(&tag_r(p, &a.tag_key, xid), received) {
                        self.commit(session.id, answer_on(session, best), &mut out);
                    } else {
                        out.wrong_tag = Some(self.wrong.record(&session.origin, now_ms));
                        self.state = None;
                        out.erase_sessions.push(session.id);
                        out.alarm = true;
                    }
                }
                // What a `PK3` causes goes on the session the rule picks, whichever
                // session it arrived on, a previous one too (§8.4, draft 78); with only
                // restricted sessions, on the one it came in (draft 79).
                _ if self.last_committed.as_ref() == Some(xid) => {
                    if let Some(on) = answer_on(session, best) {
                        out.send.push((on, Frame::PkAck { xid: *xid }));
                    }
                }
                _ => {
                    if let Some(on) = answer_on(session, best) {
                        self.ask(on, &mut out);
                    }
                }
            },
            // Only O sends these; one arriving at O is dropped.
            Frame::Pk2 { .. } | Frame::PkReq | Frame::PkAck { .. } | Frame::PkPing => {}
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn answer<P: Provider>(
        &mut self,
        p: &P,
        session: &SessionInfo,
        xid: &[u8; XID_LEN],
        ct_r: &[u8; k5p_crypto::KEM_CT_LEN],
        random: ExchangeRandom,
        now_ms: u64,
        out: &mut Out,
    ) {
        let Ok((ct_o, ss_o)) = p.kem_encaps(&self.pair.ek_r, &random.kem_randomness) else {
            return;
        };
        let ss_r = p.kem_decaps(&self.pair.dk_mine, ct_r);
        let binding = Binding {
            th: &session.th,
            peer_id_r: &self.pair.peer_id_r,
            peer_id_o: &self.pair.peer_id_o,
            ek_r: &self.pair.ek_r,
            ek_o: &self.pair.ek_o,
            ct_r,
            ct_o: &ct_o,
        };
        let Ok(keys) = derive(p, &binding, &ss_r, &ss_o) else {
            return;
        };
        let pk2 = Frame::Pk2 {
            xid: *xid,
            ct_o: Box::new(ct_o),
            tag_o: tag_o(p, &keys.tag_key, xid),
        };
        let id = pair_key_id(p, &keys.pair_key);
        out.send.push((session.id, pk2.clone()));
        self.state = Some(Box::new(AwaitPk3 {
            xid: *xid,
            pending: StoredKey {
                key: keys.pair_key,
                id,
                made_ms: Some(now_ms),
            },
            tag_key: keys.tag_key,
            pk2,
            session: session.id,
            began_ms: now_ms,
            resend: Some(Resend::start(now_ms)),
        }));
    }
}
