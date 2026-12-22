//! The initiator's state machine for one peer (`spec/k5p-v1.md` §9.1), with the cookie
//! and fragment rules of §4.6 to §4.8.
//!
//! The machine is driven by its caller: it is told the time, handed each datagram that
//! might be for it, and returns the datagrams to send. It reads no clock, opens no
//! socket and draws no randomness. Where a datagram is sent is the path rules' business:
//! the machine only says what to send to the responder.

use k5p_crypto::{CryptoError, Provider, TAG_LEN, ct_eq};

use crate::handshake::{Dropped, InitRandom, InitiatorDone, InitiatorHandshake, InitiatorPsk};
use crate::keys::{Secret, cookie_seal_key, mac1_key, resp_fragment_key};
use crate::responder::Source;
use crate::wire::{
    COOKIE_REQUEST_LEN, CookieReply, Fragment, FragmentOf, INIT_LEN, Payload1, RESP_LEN, Suite,
    build_cookie_request, build_fragment, fragment_range, set_cookie_request_mac1,
};

/// When the INIT is first resent, after it was first sent (§9.1).
pub const RESEND_1_MS: u64 = 1_000;
/// When the INIT is resent a second time (§9.1).
pub const RESEND_2_MS: u64 = 3_000;
/// When a handshake that has had no valid RESP is given up (§9.1).
pub const GIVE_UP_MS: u64 = 5_000;
/// The first interval between CONF resends; it doubles up to [`CONF_RESEND_MAX_MS`]
/// (§4.5).
pub const CONF_RESEND_FIRST_MS: u64 = 250;
/// The longest interval between CONF resends (§4.5).
pub const CONF_RESEND_MAX_MS: u64 = 2_000;
/// How long the initiator waits for anything to authenticate on the new session after
/// sending CONF (§4.5).
pub const AWAIT_ACK_MS: u64 = 5_000;
/// How long a cookie may be used after it was received (§4.1, §4.6).
pub const COOKIE_LIFE_MS: u64 = 120_000;
/// How many times one handshake resends its INIT at once on a cookie reply (§4.6).
pub const IMMEDIATE_RESENDS: u8 = 4;
/// The wait after the first give-up; it doubles up to [`BACKOFF_MAX_MS`] (§9.1).
pub const BACKOFF_FIRST_MS: u64 = 1_000;
/// The longest wait between attempts, before the random part (§9.1).
pub const BACKOFF_MAX_MS: u64 = 60_000;
/// The longest wait between attempts while NO session with the peer exists, in any slot
/// (§9.1, draft 39): there is nothing to keep working meanwhile, and a path that comes
/// back after a long cut must not wait a minute for the next attempt.
pub const BACKOFF_MAX_NO_SESSION_MS: u64 = 8_000;
/// How long the `small_path` mark lasts when nothing clears it sooner (§4.8).
pub const SMALL_PATH_MS: u64 = 600_000;
/// How long a RESP reassembly entry lives (§4.8).
pub const REASSEMBLY_MS: u64 = 1_000;
/// The most responder addresses of one peer that a cookie or a `small_path` mark is kept
/// for at once (§4.6, §4.8: both are kept "for a responder address"; a relayed path's
/// name is one, `k5p-relay-v1.md` §5, and each relayed path has its own). When another
/// address needs an entry and this many are held, the entry written longest ago is
/// dropped, **but never the current target's** ([`Initiator::set_target`]). An entry
/// is written when its cookie is stored or its mark set; one left with neither is
/// dropped at once.
pub const ADDRESSES_MAX: usize = 16;
/// Where handshakes go before the caller names an address ([`Initiator::set_target`]):
/// `::` and port 0, which is never a responder's. What is kept for it is kept as for any
/// address.
pub const NO_TARGET: Source = Source {
    addr: [0; 16],
    port: 0,
};

/// What the caller supplies to start a handshake.
pub struct Start {
    /// The suite.
    pub suite: Suite,
    /// The network.
    pub network_id: [u8; 32],
    /// This machine's static X25519 secret key.
    pub s_i: Secret,
    /// Payload 1: the roster position, the pair key named, the lanes offered, and the
    /// join fields.
    pub payload1: Payload1,
    /// The random values of this INIT.
    pub random: InitRandom,
}

/// What happened, beyond the datagrams to send.
pub enum Event {
    /// Nothing the caller must act on.
    None,
    /// A RESP was accepted and CONF is being sent: the caller creates the session from
    /// these keys now, because the responder's first packet arrives on it.
    Keyed(Box<InitiatorDone>),
    /// The handshake was given up; another may start after [`Initiator::not_before`].
    GaveUp,
}

/// The result of one step: datagrams for the responder, and an event.
pub struct Step {
    /// Datagrams to send to the responder, in order.
    pub send: Vec<Vec<u8>>,
    /// What happened.
    pub event: Event,
    /// Whether `send` is a resend: datagrams sent because the §9.1 timer of this
    /// handshake fired while it waits for the RESP (the INIT again at 1 s and at 3 s,
    /// whole or in fragments, and the cookie request that goes with it or in its
    /// place). `false` for every other step: the first INIT, the INIT that answers a
    /// cookie reply, the CONF and its repeats, and a step that sends nothing.
    /// `k5p-paths-v1.md` §9 (draft 27) sends a resend on the next relayed path and
    /// everything else on the path of the transmission it belongs to.
    pub resend: bool,
}

impl Step {
    fn nothing() -> Self {
        Step {
            send: Vec::new(),
            event: Event::None,
            resend: false,
        }
    }

    fn sending(send: Vec<Vec<u8>>) -> Self {
        Step {
            send,
            event: Event::None,
            resend: false,
        }
    }

    /// The §9.1 timer's resend of the INIT, or of what goes in its place.
    fn resending(send: Vec<Vec<u8>>) -> Self {
        Step {
            send,
            event: Event::None,
            resend: true,
        }
    }
}

struct StoredCookie {
    value: [u8; 16],
    /// When it stops being used: 120 s after it was received (§4.6).
    until_ms: u64,
}

/// What is kept for one responder address: its cookie and its `small_path` mark.
struct Held {
    addr: Source,
    cookie: Option<StoredCookie>,
    small_until_ms: Option<u64>,
}

impl Held {
    fn empty(&self) -> bool {
        self.cookie.is_none() && self.small_until_ms.is_none()
    }
}

/// The cookies and marks kept for one peer's addresses, at most [`ADDRESSES_MAX`], in
/// the order they were last written: the first was written longest ago.
#[derive(Default)]
struct Kept {
    list: Vec<Held>,
}

impl Kept {
    fn get(&self, to: &Source) -> Option<&Held> {
        self.list.iter().find(|h| h.addr == *to)
    }

    /// The entry for `to`, to be written, made last in the order. A new one is made room
    /// for by the rule of [`ADDRESSES_MAX`]: never by dropping `target`'s.
    fn write(&mut self, target: Source, to: Source) -> &mut Held {
        let held = match self.list.iter().position(|h| h.addr == to) {
            Some(k) => self.list.remove(k),
            None => {
                if self.list.len() >= ADDRESSES_MAX
                    && let Some(k) = self.list.iter().position(|h| h.addr != target)
                {
                    self.list.remove(k);
                }
                Held {
                    addr: to,
                    cookie: None,
                    small_until_ms: None,
                }
            }
        };
        self.list.push(held);
        let last = self.list.len() - 1;
        &mut self.list[last]
    }

    fn cookie(&self, to: &Source, now_ms: u64) -> Option<[u8; 16]> {
        self.get(to)?
            .cookie
            .as_ref()
            .filter(|c| now_ms < c.until_ms)
            .map(|c| c.value)
    }

    fn small(&self, to: &Source, now_ms: u64) -> bool {
        self.get(to)
            .and_then(|h| h.small_until_ms)
            .is_some_and(|until| now_ms < until)
    }

    fn clear_small(&mut self, to: &Source) {
        if let Some(h) = self.list.iter_mut().find(|h| h.addr == *to) {
            h.small_until_ms = None;
        }
        self.list.retain(|h| !h.empty());
    }

    fn forget_cookie(&mut self, to: &Source) {
        if let Some(h) = self.list.iter_mut().find(|h| h.addr == *to) {
            h.cookie = None;
        }
        self.list.retain(|h| !h.empty());
    }

    fn forget_cookies(&mut self) {
        for h in &mut self.list {
            h.cookie = None;
        }
        self.list.retain(|h| !h.empty());
    }
}

struct Reassembly {
    msg_id: u32,
    total: u8,
    first_ms: u64,
    parts: [Option<Vec<u8>>; 4],
}

struct AwaitResp {
    hs: InitiatorHandshake,
    started_ms: u64,
    resent_1: bool,
    resent_2: bool,
    immediate_resends: u8,
    /// The cookie request sent for this handshake, if any, kept for its `mac1`.
    cookie_request: Option<[u8; COOKIE_REQUEST_LEN]>,
    /// Whether a cookie reply has answered the whole INIT.
    init_was_answered: bool,
    /// Set once the INIT is being sent as fragments: the `total` and the next
    /// transmission number.
    fragments: Option<(u8, u32)>,
    /// The addresses the INIT went to as fragments: their cookies are forgotten if the
    /// handshake is given up (§4.6).
    fragments_to: Vec<Source>,
    reassembly: Vec<Reassembly>,
}

struct AwaitAck {
    conf: Vec<u8>,
    started_ms: u64,
    next_conf_ms: u64,
    interval_ms: u64,
}

enum Phase {
    Idle,
    AwaitResp(Box<AwaitResp>),
    AwaitAck(AwaitAck),
}

/// The state a machine reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// No handshake is outstanding.
    Idle,
    /// An INIT has been sent and no valid RESP has arrived.
    AwaitResp,
    /// CONF has been sent and nothing has authenticated on the new session yet.
    AwaitAck,
}

/// The initiator's side of the handshake with one peer.
pub struct Initiator {
    s_r_pub: [u8; 32],
    phase: Phase,
    /// Where handshakes with the peer go now, as the caller last said.
    target: Source,
    /// The cookie and the `small_path` mark of each address (§4.6, §4.8).
    kept: Kept,
    failures: u32,
    not_before_ms: u64,
    /// The next handshake to start is one the back-off does not hold (§8.5's, or one
    /// given by hand).
    unheld_next: bool,
    /// The handshake under way is such a one: if it is given up, or completes
    /// restricted, the count of give-ups stays as it stands (§9.1, draft 40).
    unheld_now: bool,
    /// The longest wait a give-up sets now: [`BACKOFF_MAX_MS`], or
    /// [`BACKOFF_MAX_NO_SESSION_MS`] while no session with the peer exists.
    backoff_cap_ms: u64,
}

impl Initiator {
    /// A machine for the responder whose static key is `s_r_pub`, with no handshake
    /// outstanding.
    pub fn new(s_r_pub: [u8; 32]) -> Self {
        Initiator {
            s_r_pub,
            phase: Phase::Idle,
            target: NO_TARGET,
            kept: Kept::default(),
            failures: 0,
            not_before_ms: 0,
            unheld_next: false,
            unheld_now: false,
            backoff_cap_ms: BACKOFF_MAX_MS,
        }
    }

    /// Test hook: the handshake's secrets in INTEROP.md §3.8's words, while one is
    /// under way: `None` when idle, and none of its own from the CONF on (the new
    /// session's lanes hold what it has then).
    #[cfg(feature = "test-hooks")]
    pub fn held_words(&self) -> Option<Vec<String>> {
        match &self.phase {
            Phase::Idle => None,
            Phase::AwaitResp(a) => Some(a.hs.held_words()),
            Phase::AwaitAck(_) => Some(Vec::new()),
        }
    }

    /// The machine's state.
    pub fn state(&self) -> State {
        match self.phase {
            Phase::Idle => State::Idle,
            Phase::AwaitResp(_) => State::AwaitResp,
            Phase::AwaitAck(_) => State::AwaitAck,
        }
    }

    /// The earliest time a new handshake may start, after a give-up (§9.1).
    pub fn not_before(&self) -> u64 {
        self.not_before_ms
    }

    /// Handshakes with the peer go to `to` from now on (the path rules' choice: another
    /// of its addresses, a relayed path's name in place of a direct address, or back).
    /// Nothing is forgotten: a cookie and the `small_path` mark are kept "for a responder
    /// address" (§4.6, §4.8; relay §5: each relayed path has its own), so the ones of
    /// `to` are used from now on, and those of the address before are kept for it. A
    /// cookie still stops being used at 120 s, and is forgotten sooner only by §4.6's two
    /// rules ([`forget_cookies`](Self::forget_cookies), and a given-up handshake whose
    /// INIT went as fragments).
    pub fn set_target(&mut self, to: Source) {
        self.target = to;
    }

    /// Where handshakes with the peer go now: [`NO_TARGET`] until the caller names one.
    pub fn target(&self) -> Source {
        self.target
    }

    /// Sets or clears the `small_path` mark for the responder address `to` (§4.8), and
    /// for no other. The path rules set it when the path can't carry 1400 bytes and
    /// clear it when it can; a mark that nothing clears lasts 10 minutes.
    pub fn set_small_path(&mut self, to: Source, small: bool, now_ms: u64) {
        if small {
            self.kept.write(self.target, to).small_until_ms = Some(now_ms + SMALL_PATH_MS);
        } else {
            self.kept.clear_small(&to);
        }
    }

    /// Whether the mark is set now for the address handshakes go to.
    pub fn small_path(&self, now_ms: u64) -> bool {
        self.kept.small(&self.target, now_ms)
    }

    /// Whether the mark is set now for the address `to`.
    pub fn small_path_at(&self, to: &Source, now_ms: u64) -> bool {
        self.kept.small(to, now_ms)
    }

    /// Forgets every cookie held for the peer's addresses, whatever its age (§4.6,
    /// draft 48): when `DEAD_AFTER` fires on the session with it, since a peer that
    /// looks gone may have restarted, and a responder that restarts has a new `rk`. The
    /// marks are kept.
    pub fn forget_cookies(&mut self) {
        self.kept.forget_cookies();
    }

    /// Test hook: holds this cookie for the address handshakes go to, as if a cookie
    /// reply had carried it, to be used until `until_ms` (the reference's vectors give a
    /// machine a cookie of a stated age by hand, N58). Only with the `test-hooks`
    /// feature.
    #[cfg(feature = "test-hooks")]
    pub fn give_cookie(&mut self, value: [u8; 16], until_ms: u64) {
        self.kept.write(self.target, self.target).cookie = Some(StoredCookie { value, until_ms });
    }

    /// Test hook: the cookie held for the address handshakes go to, and when it stops
    /// being used.
    #[cfg(feature = "test-hooks")]
    pub fn held_cookie(&self) -> Option<([u8; 16], u64)> {
        self.held_cookie_at(&self.target)
    }

    /// Test hook: the cookie held for the address `to`, and when it stops being used.
    #[cfg(feature = "test-hooks")]
    pub fn held_cookie_at(&self, to: &Source) -> Option<([u8; 16], u64)> {
        let c = self.kept.get(to)?.cookie.as_ref()?;
        Some((c.value, c.until_ms))
    }

    /// Whether a cookie is held that an INIT sent now would use.
    pub fn holds_cookie(&self, now_ms: u64) -> bool {
        self.live_cookie(now_ms).is_some()
    }

    fn live_cookie(&self, now_ms: u64) -> Option<[u8; 16]> {
        self.kept.cookie(&self.target, now_ms)
    }

    /// When the §9.1 timer of the handshake in hand next sends the INIT again (1 s and
    /// 3 s after it began), or what goes in its place; `None` when no such resend is
    /// left (both have gone, the RESP has come, or no handshake is in hand). The give-up
    /// and a CONF's repeats are not resends.
    ///
    /// **A resend is built for the address handshakes go to when the timer fires**
    /// ([`Initiator::set_target`]): that address's cookie keys its `mac2` or its
    /// fragments' `fmac`, and that address's `small_path` mark says whether it goes whole
    /// or in fragments. A caller that sends a resend on another path than the
    /// transmission before it (`k5p-paths-v1.md` §9) names that path's address before
    /// the [`Initiator::on_timer`] that fires at this instant, never after: a resend
    /// built for one address and sent to another carries the wrong cookie, and
    /// fragments under a cookie the responder did not give for that address are dropped
    /// unanswered (§4.6).
    ///
    /// **Whole or fragments, for the address named:** marked small with a cookie held,
    /// fragments; marked small with none, the cookie request alone; not marked small,
    /// whole, **unless the handshake has already gone to fragments and a cookie is held
    /// for the address: then it stays in fragments,** which every path carries, keyed
    /// by that address's cookie. (A stated limit, not a need: such a resend could go
    /// whole.)
    pub fn resend_due(&self) -> Option<u64> {
        match &self.phase {
            Phase::AwaitResp(a) if !a.resent_1 => Some(a.started_ms + RESEND_1_MS),
            Phase::AwaitResp(a) if !a.resent_2 => Some(a.started_ms + RESEND_2_MS),
            _ => None,
        }
    }

    /// The time of the next thing [`Initiator::on_timer`] would do, if any.
    pub fn next_deadline(&self) -> Option<u64> {
        match &self.phase {
            Phase::Idle => None,
            Phase::AwaitResp(a) => Some(if !a.resent_1 {
                a.started_ms + RESEND_1_MS
            } else if !a.resent_2 {
                a.started_ms + RESEND_2_MS
            } else {
                a.started_ms + GIVE_UP_MS
            }),
            Phase::AwaitAck(a) => Some(a.next_conf_ms.min(a.started_ms + AWAIT_ACK_MS)),
        }
    }

    fn cookie_request<P: Provider>(
        &self,
        p: &P,
        sender_index: u32,
    ) -> Result<[u8; COOKIE_REQUEST_LEN], CryptoError> {
        let mut req = build_cookie_request(sender_index);
        let mac1 = p.mac(&mac1_key(p, &self.s_r_pub), &[&req[..48]])?;
        set_cookie_request_mac1(&mut req, &mac1);
        Ok(req)
    }

    fn init_fragments<P: Provider>(
        p: &P,
        init: &[u8; INIT_LEN],
        cookie: &[u8; 16],
        frag_id: u32,
        total: u8,
        transmission: u32,
    ) -> Result<Vec<Vec<u8>>, CryptoError> {
        let mut out = Vec::with_capacity(usize::from(total));
        for index in 0..total {
            let mut f = build_fragment(FragmentOf::Init, total, index, frag_id, transmission, init)
                .map_err(|_| CryptoError)?;
            let covered = f.len() - TAG_LEN;
            let fmac = p.mac(cookie, &[&f[..covered]])?;
            f[covered..].copy_from_slice(&fmac);
            out.push(f);
        }
        Ok(out)
    }

    /// The INIT in the form this handshake sends it now: whole, or as fragments with the
    /// next transmission number.
    fn init_datagrams<P: Provider>(
        a: &mut AwaitResp,
        p: &P,
        cookie: Option<[u8; 16]>,
        to: Source,
    ) -> Result<Vec<Vec<u8>>, CryptoError> {
        if let Some(c) = cookie {
            a.hs.set_cookie(p, &c)?;
        }
        match (a.fragments, cookie) {
            (Some((total, transmission)), Some(c)) => {
                a.fragments = Some((total, transmission + 1));
                if !a.fragments_to.contains(&to) {
                    a.fragments_to.push(to);
                }
                Self::init_fragments(p, a.hs.init(), &c, a.hs.sender_index(), total, transmission)
            }
            _ => Ok(vec![a.hs.init().to_vec()]),
        }
    }

    /// Starts a handshake (§9.1, Idle). Refused unless the machine is idle and the
    /// back-off has passed.
    ///
    /// If the path is marked small and a cookie is held, the INIT goes as fragments; if
    /// it is marked small and no cookie is held, a cookie request goes first and the
    /// INIT follows its reply.
    pub fn start<P: Provider>(
        &mut self,
        p: &P,
        start: Start,
        now_ms: u64,
    ) -> Result<Step, CryptoError> {
        if !matches!(self.phase, Phase::Idle) || now_ms < self.not_before_ms {
            return Err(CryptoError);
        }
        let hs = InitiatorHandshake::start(
            p,
            start.suite,
            &start.network_id,
            start.s_i,
            &self.s_r_pub,
            start.payload1,
            start.random,
        )?;
        let mut a = AwaitResp {
            hs,
            started_ms: now_ms,
            resent_1: false,
            resent_2: false,
            immediate_resends: 0,
            cookie_request: None,
            init_was_answered: false,
            fragments: None,
            fragments_to: Vec::new(),
            reassembly: Vec::new(),
        };
        let cookie = self.live_cookie(now_ms);
        let send = if self.small_path(now_ms) {
            match cookie {
                Some(_) => {
                    a.fragments = Some((2, 0));
                    Self::init_datagrams(&mut a, p, cookie, self.target)?
                }
                None => {
                    let req = self.cookie_request(p, a.hs.sender_index())?;
                    a.cookie_request = Some(req);
                    vec![req.to_vec()]
                }
            }
        } else {
            Self::init_datagrams(&mut a, p, cookie, self.target)?
        };
        self.phase = Phase::AwaitResp(Box::new(a));
        self.unheld_now = std::mem::take(&mut self.unheld_next);
        Ok(Step::sending(send))
    }

    /// Tells the machine whether any session with the peer exists (§9.1, draft 39): with
    /// none, a wait is at most 8 s before its random part. A wait already set that is
    /// longer than that is cut to 8 s from now: the last session went while it ran.
    pub fn set_no_session(&mut self, none: bool, now_ms: u64) {
        self.backoff_cap_ms = if none {
            BACKOFF_MAX_NO_SESSION_MS
        } else {
            BACKOFF_MAX_MS
        };
        if none && self.not_before_ms > now_ms + BACKOFF_MAX_NO_SESSION_MS * 5 / 4 {
            self.not_before_ms = now_ms + BACKOFF_MAX_NO_SESSION_MS;
        }
    }

    /// The wait before the next attempt: 1 s, doubling to 60 s (to 8 s while no session
    /// with the peer exists), plus 0 to 25 %.
    fn back_off(&mut self, now_ms: u64, jitter: u8) {
        let exp = self.failures.min(6);
        let base = (BACKOFF_FIRST_MS << exp).min(self.backoff_cap_ms);
        // A random 0 to 25 % on top, from the caller's byte.
        let extra = base * u64::from(jitter) / (4 * 255);
        self.not_before_ms = now_ms + base + extra;
        // A handshake the back-off did not hold leaves the count as it stands: the next
        // attempt waits by that count, and it is not doubled (§9.1, draft 40).
        if !std::mem::take(&mut self.unheld_now) {
            self.failures = self.failures.saturating_add(1);
        }
    }

    fn give_up(&mut self, now_ms: u64, jitter: u8) -> Step {
        self.phase = Phase::Idle;
        self.back_off(now_ms, jitter);
        Step {
            send: Vec::new(),
            event: Event::GaveUp,
            resend: false,
        }
    }

    /// Runs whatever is due at `now_ms`: an INIT resend, a CONF resend or a give-up.
    /// `jitter` is a random byte, used only when a give-up sets the back-off.
    pub fn on_timer<P: Provider>(
        &mut self,
        p: &P,
        now_ms: u64,
        jitter: u8,
    ) -> Result<Step, CryptoError> {
        self.on_timer_with(p, now_ms, || jitter)
    }

    /// [`on_timer`](Self::on_timer), with the random byte drawn only when a give-up sets
    /// the back-off.
    pub fn on_timer_with<P: Provider>(
        &mut self,
        p: &P,
        now_ms: u64,
        jitter: impl FnOnce() -> u8,
    ) -> Result<Step, CryptoError> {
        let cookie = self.live_cookie(now_ms);
        let small = self.small_path(now_ms);
        let target = self.target;
        match &mut self.phase {
            Phase::Idle => Ok(Step::nothing()),
            Phase::AwaitResp(a) => {
                let age = now_ms.saturating_sub(a.started_ms);
                if age >= GIVE_UP_MS {
                    // §4.6 (draft 48): fragments under a cookie the responder no longer
                    // knows are dropped without an answer, so a handshake whose INIT
                    // went as fragments and is given up forgets the cookie for that
                    // address, and only that one: the next attempt there begins with a
                    // cookie request.
                    for to in &a.fragments_to {
                        self.kept.forget_cookie(to);
                    }
                    return Ok(self.give_up(now_ms, jitter()));
                }
                let second = if age >= RESEND_2_MS && !a.resent_2 {
                    a.resent_1 = true;
                    a.resent_2 = true;
                    true
                } else if age >= RESEND_1_MS && !a.resent_1 {
                    a.resent_1 = true;
                    false
                } else {
                    return Ok(Step::nothing());
                };
                let mut request = build_cookie_request(a.hs.sender_index());
                let mac1 = p.mac(&mac1_key(p, &self.s_r_pub), &[&request[..48]])?;
                set_cookie_request_mac1(&mut request, &mac1);
                if small && cookie.is_none() {
                    // A path marked small and no cookie: only the cookie request is
                    // resent. No INIT, whole or in fragments, goes until a cookie
                    // arrives (§9.1).
                    a.cookie_request = Some(request);
                    return Ok(Step::resending(vec![request.to_vec()]));
                }
                if small && a.fragments.is_none() {
                    a.fragments = Some((2, 0));
                }
                if second && let Some((_, transmission)) = a.fragments {
                    a.fragments = Some((4, transmission));
                }
                let mut send = Self::init_datagrams(a, p, cookie, target)?;
                if !second && cookie.is_none() {
                    a.cookie_request = Some(request);
                    send.push(request.to_vec());
                }
                Ok(Step::resending(send))
            }
            Phase::AwaitAck(a) => {
                if now_ms.saturating_sub(a.started_ms) >= AWAIT_ACK_MS {
                    return Ok(self.give_up(now_ms, jitter()));
                }
                if now_ms >= a.next_conf_ms {
                    a.interval_ms = (a.interval_ms * 2).min(CONF_RESEND_MAX_MS);
                    a.next_conf_ms = now_ms + a.interval_ms;
                    return Ok(Step::sending(vec![a.conf.clone()]));
                }
                Ok(Step::nothing())
            }
        }
    }

    /// Handles a cookie reply (§4.6). One that opens under neither the INIT's `mac1` nor
    /// the cookie request's is dropped.
    pub fn on_cookie_reply<P: Provider>(
        &mut self,
        p: &P,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<Step, Dropped> {
        let reply = CookieReply::parse(datagram)?;
        let Phase::AwaitResp(a) = &mut self.phase else {
            return Err(Dropped::Rule);
        };
        if reply.receiver_index() != a.hs.sender_index() {
            return Err(Dropped::Rule);
        }
        let key = cookie_seal_key(p, &self.s_r_pub);
        let sealed = reply.sealed_cookie();
        let tag: [u8; TAG_LEN] = sealed[16..].try_into().map_err(|_| Dropped::Crypto)?;
        let open = |aad: &[u8]| -> Option<[u8; 16]> {
            let mut c = [0u8; 16];
            c.copy_from_slice(&sealed[..16]);
            p.xaead_open(&key, &reply.nonce(), aad, &mut c, &tag)
                .ok()
                .map(|()| c)
        };
        let for_init = open(&a.hs.mac1());
        let for_request = a.cookie_request.and_then(|req| open(&req[48..]));
        let (value, answered_init) = match (for_init, for_request) {
            (Some(c), _) => (c, true),
            (None, Some(c)) => (c, false),
            (None, None) => return Err(Dropped::Crypto),
        };
        // Kept for the address handshakes go to: the one the INIT or the request went
        // to. (The reply's own source is no guide: on a relayed path it is the name this
        // machine receives under, not the one it sends under, relay §5.)
        let target = self.target;
        self.kept.write(target, target).cookie = Some(StoredCookie {
            value,
            until_ms: now_ms + COOKIE_LIFE_MS,
        });
        if answered_init {
            a.init_was_answered = true;
            if a.immediate_resends >= IMMEDIATE_RESENDS {
                return Ok(Step::nothing());
            }
            a.immediate_resends += 1;
            let send = Self::init_datagrams(a, p, Some(value), target)?;
            return Ok(Step::sending(send));
        }
        // The request was answered. If nothing has answered the whole INIT, the path
        // carries 64 bytes and not 1400: go to fragments.
        if a.init_was_answered {
            return Ok(Step::nothing());
        }
        self.kept.write(target, target).small_until_ms = Some(now_ms + SMALL_PATH_MS);
        if a.fragments.is_none() {
            a.fragments = Some((2, 0));
        }
        let send = Self::init_datagrams(a, p, Some(value), target)?;
        Ok(Step::sending(send))
    }

    /// Handles a whole RESP (§4.3). A RESP that fails any check is dropped and the
    /// handshake stays as it was, timers unchanged.
    pub fn on_resp<P: Provider>(
        &mut self,
        p: &P,
        datagram: &[u8],
        psk: &InitiatorPsk<'_>,
        now_ms: u64,
    ) -> Result<Step, Dropped> {
        let Phase::AwaitResp(a) = &self.phase else {
            return Err(Dropped::Rule);
        };
        let done = a.hs.finish(p, datagram, psk)?;
        let conf = done.conf.to_vec();
        self.phase = Phase::AwaitAck(AwaitAck {
            conf: conf.clone(),
            started_ms: now_ms,
            next_conf_ms: now_ms + CONF_RESEND_FIRST_MS,
            interval_ms: CONF_RESEND_FIRST_MS,
        });
        Ok(Step {
            send: vec![conf],
            event: Event::Keyed(Box::new(done)),
            resend: false,
        })
    }

    /// Handles one RESP fragment (§4.8). When a RESP is complete it is processed as
    /// [`Initiator::on_resp`] would; if that drops it, the entry is erased and the
    /// handshake stays in AwaitResp.
    pub fn on_resp_fragment<P: Provider>(
        &mut self,
        p: &P,
        datagram: &[u8],
        psk: &InitiatorPsk<'_>,
        now_ms: u64,
    ) -> Result<Step, Dropped> {
        let frag = Fragment::parse(datagram)?;
        let Phase::AwaitResp(a) = &mut self.phase else {
            return Err(Dropped::Rule);
        };
        if frag.of() != FragmentOf::Resp
            || frag.frag_id() != a.hs.sender_index()
            || a.fragments.is_none()
        {
            return Err(Dropped::Rule);
        }
        let key: Secret = resp_fragment_key(p, a.hs.rmk())?;
        let want = p.mac(&key[..], &[frag.fmac_input()])?;
        if !ct_eq(&want, &frag.fmac()) {
            return Err(Dropped::Crypto);
        }
        a.reassembly
            .retain(|r| now_ms.saturating_sub(r.first_ms) < REASSEMBLY_MS);
        let msg_id = frag.msg_id();
        if !a.reassembly.iter().any(|r| r.msg_id == msg_id) {
            if a.reassembly.len() >= 2 {
                // A third `msg_id` erases the older of the two.
                a.reassembly.remove(0);
            }
            a.reassembly.push(Reassembly {
                msg_id,
                total: frag.total(),
                first_ms: now_ms,
                parts: [None, None, None, None],
            });
        }
        let Some(entry) = a.reassembly.iter_mut().find(|r| r.msg_id == msg_id) else {
            return Err(Dropped::Rule);
        };
        if entry.total != frag.total() {
            return Ok(Step::nothing());
        }
        let slot = &mut entry.parts[usize::from(frag.index())];
        if slot.is_none() {
            *slot = Some(frag.data().to_vec());
        }
        let total = usize::from(entry.total);
        if entry.parts[..total].iter().any(Option::is_none) {
            return Ok(Step::nothing());
        }
        let mut whole = Vec::with_capacity(RESP_LEN);
        for (index, part) in entry.parts[..total].iter().enumerate() {
            let part = part.as_ref().ok_or(Dropped::Rule)?;
            let range = fragment_range(FragmentOf::Resp, entry.total, index as u8)?;
            if part.len() != range.len() {
                return Err(Dropped::Rule);
            }
            whole.extend_from_slice(part);
        }
        a.reassembly.retain(|r| r.msg_id != msg_id);
        self.on_resp(p, &whole, psk, now_ms)
    }

    /// The new session has had a packet authenticate on it: the handshake is done
    /// (§9.1, AwaitAck). Returns whether the machine was waiting for that.
    pub fn established(&mut self) -> bool {
        if matches!(self.phase, Phase::AwaitAck(_)) {
            self.phase = Phase::Idle;
            self.failures = 0;
            self.not_before_ms = 0;
            self.unheld_now = false;
            true
        } else {
            false
        }
    }

    /// [`established`](Self::established) for a handshake that gave a **restricted**
    /// session: it is done, and for the back-off it counts as a give-up (§9.1, draft
    /// 36). The peer answered, but with a session that carries no data and replaces
    /// none: a dead session this handshake was started for is as dead as before, and
    /// without the wait the next timer pass would start the next handshake.
    pub fn established_restricted(&mut self, now_ms: u64, jitter: u8) -> bool {
        if matches!(self.phase, Phase::AwaitAck(_)) {
            self.phase = Phase::Idle;
            self.back_off(now_ms, jitter);
            true
        } else {
            false
        }
    }

    /// The peer is there after all: a normal or control-only session with it became
    /// Established by its handshake, or a packet authenticated on the session that
    /// looked dead (§9.1). The back-off starts again from nothing.
    pub fn peer_is_there(&mut self) {
        self.failures = 0;
        if matches!(self.phase, Phase::Idle) {
            self.not_before_ms = 0;
        }
    }

    /// The peer's static key changed in the roster while this handshake's CONF was out
    /// (§9.1, draft 101): the handshake goes on to its end, and the next INIT is
    /// addressed to the new key.
    pub fn set_peer_static(&mut self, s_r_pub: [u8; 32]) {
        self.s_r_pub = s_r_pub;
    }

    /// Lets the next handshake start now, whatever the back-off says: the one §8.5 asks
    /// for when a pair-key exchange commits on a restricted session, or one given by hand
    /// (§9.1). The count of give-ups is neither reset nor, if this handshake is given up
    /// too, raised: the wait after it is by the count as it stands.
    pub fn start_is_owed(&mut self) {
        if matches!(self.phase, Phase::Idle) {
            self.not_before_ms = 0;
            self.unheld_next = true;
        }
    }

    /// A CONF from this peer created a normal session and this machine's `peer_id` is
    /// the greater (§5). The outstanding handshake is erased **only in AwaitResp**; one
    /// that has sent CONF is finished and both sessions are kept. Returns whether a
    /// handshake was erased.
    pub fn peer_session_created(&mut self) -> bool {
        if matches!(self.phase, Phase::AwaitResp(_)) {
            self.phase = Phase::Idle;
            true
        } else {
            false
        }
    }

    /// A normal session with the peer has become Established and this handshake's INIT
    /// names no pair key, or one the machine would no longer name (§9.1, draft 91). The
    /// outstanding handshake is erased **only in AwaitResp**, whichever `peer_id` is the
    /// greater; one that has sent CONF is finished. No back-off starts. Returns whether
    /// a handshake was erased.
    pub fn overtaken(&mut self) -> bool {
        if matches!(self.phase, Phase::AwaitResp(_)) {
            self.phase = Phase::Idle;
            true
        } else {
            false
        }
    }

    /// The control plane says `admit(peer)` is no: any handshake is erased (§9.1).
    pub fn admit_revoked(&mut self) {
        self.phase = Phase::Idle;
    }

    /// The handshake was begun with a previous static key whose 24 hours have ended
    /// (§2, draft 42): it is abandoned, and no CONF is sent for it.
    pub fn key_expired(&mut self) {
        self.phase = Phase::Idle;
    }
}
