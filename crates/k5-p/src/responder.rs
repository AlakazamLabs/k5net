//! The responder (`spec/k5p-v1.md` §9.2): what one machine keeps between datagrams, and
//! what it does with an INIT, a cookie request and a CONF.
//!
//! It has no handshake state. Its memory is the two biscuit keys with their first
//! numbers, the two cookie keys, the biscuit counter, and one `last_used` number per
//! principal. Who a peer is comes from a [`Directory`]; how often an INIT may be
//! answered comes from a [`Gate`]. Every random value is an argument.

use std::collections::HashMap;

use k5p_crypto::{KEY_LEN, Provider, TAG_LEN, XNONCE_LEN, Zeroizing, ct_eq};

use crate::fragments::{EntryKey, Reassembly, SeenSet};
use crate::handshake::{
    Dropped, OpenedConf, RespChoice, RespRandom, answer_init, mac1_is_valid, mac2_is_valid,
    open_conf, open_init_with,
};
use crate::keys::{Secret, cookie, cookie_seal_key, resp_fragment_key};
use crate::wire::{
    COOKIE_REPLY_LEN, CookieRequest, Fragment, FragmentOf, INIT_LEN, Init, PrincipalKind, RESP_LEN,
    Suite, WireError, build_cookie_reply, build_fragment,
};

/// How long a biscuit key and a cookie key are current before the next replaces them;
/// the one before stays valid for the same time again (§4.4, §4.6).
pub const KEY_ROTATION_MS: u64 = 120_000;
/// The shortest time between two ACKs sent for repeats of one session's CONF (§4.5).
pub const REPEAT_ACK_MS: u64 = 1_000;

/// The control plane's answer about a principal on a path (§2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// A full session is allowed.
    Yes,
    /// A session is allowed and carries control frames only.
    ControlOnly,
    /// No handshake is answered.
    No,
}

/// Where a datagram came from: the address as 16 bytes in network order (IPv4 as
/// `::ffff:a.b.c.d`) and the port. For a relayed packet it is the name the relay
/// specification gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Source {
    /// The address.
    pub addr: [u8; 16],
    /// The port.
    pub port: u16,
}

/// What the responder asks of the roster and the control plane. It never decides
/// membership itself.
pub trait Directory {
    /// The member or hub whose current static key (or previous one, within its 24
    /// hours) is `s_i`, and whether it may have a session on the path the INIT came on.
    fn member(&self, s_i: &[u8; 32], source: &Source) -> Option<([u8; 16], Admit)>;

    /// The current, previous or pending pair key with `peer` that has this id.
    fn pair_key(&self, peer: &[u8; 16], pair_key_id: &[u8; 8]) -> Option<Secret>;

    /// The `join_psk` of a live invite that is unbound or bound to `s_i`. Only a hub
    /// has invites.
    fn invite(&self, invite_id: &[u8; 8], s_i: &[u8; 32]) -> Option<Secret>;

    /// Binds an unbound invite to `s_i`: called when a join CONF creates a session.
    fn bind_invite(&mut self, invite_id: &[u8; 8], s_i: &[u8; 32]);

    /// How many lanes to agree with a principal that offers `offered`.
    fn lanes(&self, principal: &[u8; 16], offered: u8) -> u8;

    /// This machine's roster epoch and the first 8 bytes of its roster head.
    fn roster(&self) -> (u64, [u8; 8]);

    /// Whether this machine lists a suite: the suites of its own roster record, as it
    /// holds it (§4.1, "Which suite"). The responder answers an INIT in any suite it
    /// lists, and asks nothing more of the suite: not whether it is the pair's.
    fn lists(&self, suite: Suite) -> bool;

    /// A member's INIT that is being answered showed this roster epoch and head in
    /// its payload 1. The responder keeps nothing; a directory may note it.
    fn peer_roster(&self, _principal: &[u8; 16], _epoch: u64, _head: &[u8; 8]) {}
}

/// One datagram as it reached this machine: its bytes, where it came from, and when.
///
/// Built with [`Arrival::new`]. It may gain fields; code outside this crate can't build
/// it any other way, so that is not a breaking change.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Arrival<'a> {
    /// The datagram.
    pub datagram: &'a [u8],
    /// Where it came from.
    pub source: Source,
    /// The caller's continuous clock, in milliseconds.
    pub now_ms: u64,
}

impl<'a> Arrival<'a> {
    /// A datagram, its source and the time.
    pub fn new(datagram: &'a [u8], source: Source, now_ms: u64) -> Self {
        Arrival {
            datagram,
            source,
            now_ms,
        }
    }
}

/// What an INIT looks like before any public-key work (§4.1 steps 3 and 4).
#[derive(Clone, Copy, Debug)]
pub struct InitFacts {
    /// Where it came from.
    pub source: Source,
    /// Its ephemeral key.
    pub e_i: [u8; 32],
    /// `HASH(bytes 0..1384)[0..16]`: the whole INIT except `mac2`.
    pub digest: [u8; 16],
    /// Whether `mac2` is right for this source under the current or the previous cookie
    /// key.
    pub mac2_ok: bool,
}

/// The gate's answer before any public-key work (§4.1 step 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Before {
    /// Go on to open the INIT. `repeat` says the duplicate filter holds this exact INIT.
    Open {
        /// Whether this is a repeat of a remembered INIT.
        repeat: bool,
    },
    /// Send a cookie reply and stop.
    CookieReply,
    /// Drop.
    Drop,
}

/// The gate's answer once the principal is known (§4.1 step 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    /// Build and send the RESP.
    Answer,
    /// Send a cookie reply and stop.
    CookieReply,
    /// Drop.
    Drop,
}

/// The duplicate filter, the budgets and the load rule of §4.6, behind one interface.
///
/// The responder calls [`Gate::before`] before any public-key work and [`Gate::after`]
/// when it knows the principal, and does what it is told.
pub trait Gate {
    /// Step 4: the duplicate filter, the load rule and the source budget.
    fn before(&mut self, facts: &InitFacts, now_ms: u64) -> Before;

    /// Step 7: the principal's budgets, and entering the INIT in the filter.
    fn after(
        &mut self,
        facts: &InitFacts,
        principal: &[u8; 16],
        repeat: bool,
        now_ms: u64,
    ) -> After;

    /// The machine's timer: forget whatever is past its time, with no INIT arriving.
    /// Nothing that [`Gate::before`] and [`Gate::after`] decide may depend on it.
    fn expire(&mut self, _now_ms: u64) {}

    /// When [`Gate::expire`] next has something to forget, if anything.
    fn next_deadline(&self) -> Option<u64> {
        None
    }
}

/// A gate that lets everything through: no filter, no budget, never under load.
///
/// It is for tests of everything else. A responder that runs with it answers every
/// well-formed INIT from a member, which is not what the specification requires.
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenGate;

impl Gate for OpenGate {
    fn before(&mut self, _facts: &InitFacts, _now_ms: u64) -> Before {
        Before::Open { repeat: false }
    }

    fn after(
        &mut self,
        _facts: &InitFacts,
        _principal: &[u8; 16],
        _repeat: bool,
        _now_ms: u64,
    ) -> After {
        After::Answer
    }
}

/// Where the responder's random values come from, each asked for only when it is used:
/// a RESP's when a RESP is built, a nonce when a cookie reply is sealed. A
/// [`ResponderRandom`] holds fixed values for both.
pub trait ResponderDraws {
    /// The values of the RESP being built. `None`: no unused index could be drawn, and
    /// the INIT is dropped (K5P §4, draft 65).
    fn resp(&mut self) -> Option<RespRandom>;
    /// The nonce of the cookie reply being sealed.
    fn cookie_nonce(&mut self) -> [u8; XNONCE_LEN];
}

impl ResponderDraws for ResponderRandom {
    fn resp(&mut self) -> Option<RespRandom> {
        Some(RespRandom {
            sender_index: self.resp.sender_index,
            e_r: Zeroizing::new(*self.resp.e_r),
            kem_randomness: Zeroizing::new(*self.resp.kem_randomness),
        })
    }
    fn cookie_nonce(&mut self) -> [u8; XNONCE_LEN] {
        self.cookie_nonce
    }
}

/// The random values the responder may need for one datagram. Unused ones are dropped.
pub struct ResponderRandom {
    /// For a RESP.
    pub resp: RespRandom,
    /// For a cookie reply's seal.
    pub cookie_nonce: [u8; XNONCE_LEN],
}

/// What the responder sends in answer to an INIT.
#[derive(Debug, PartialEq, Eq)]
pub enum InitAnswer {
    /// A RESP.
    Resp(Box<[u8; RESP_LEN]>),
    /// A cookie reply.
    CookieReply([u8; COOKIE_REPLY_LEN]),
}

/// What a CONF did (§4.5 step 5).
pub enum ConfOutcome {
    /// It created a session: the caller builds it from these keys and sends the ACK to
    /// the address the CONF came from.
    Created(Box<OpenedConf>),
    /// It repeats the CONF of a live session: send the ACK again, and change nothing.
    RepeatAck,
    /// It repeats the CONF of a live session within a second of the last such ACK:
    /// dropped, counted.
    RepeatSuppressed,
}

struct Rotating {
    current: Secret,
    previous: Option<Secret>,
}

impl Rotating {
    fn new(key: Secret) -> Self {
        Rotating {
            current: key,
            previous: None,
        }
    }

    fn rotate(&mut self, key: Secret) {
        let old = core::mem::replace(&mut self.current, key);
        self.previous = Some(old);
    }
}

struct Live {
    biscuit_no: u64,
    last_repeat_ack_ms: Option<u64>,
}

/// The sizes of the responder's two tables for INIT fragments (§4.8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceiveTables {
    /// Digests in the seen-set.
    pub seen: usize,
    /// Places the seen-set's queues and indexes hold besides its digests.
    pub seen_queued: usize,
    /// Reassembly entries.
    pub entries: usize,
    /// Places the reassembly table's indexes hold besides its entries.
    pub entries_queued: usize,
}

/// A static X25519 key pair of this machine.
pub struct StaticKey {
    /// The secret key.
    pub secret: Secret,
    /// The public key.
    pub public: [u8; 32],
}

impl StaticKey {
    /// A key pair from its secret half.
    pub fn new<P: Provider>(p: &P, secret: Secret) -> Self {
        let public = p.dh_public(&secret);
        StaticKey { secret, public }
    }
}

/// What has become of a submitted static key (§4.5 step 4, draft 101).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submitted {
    /// This machine holds a submitted key that is not yet applied.
    Held,
    /// The submitted key it held last was applied: it is the current key.
    Applied,
    /// The submitted key it held last was withdrawn (control §3.4), or none was held.
    Withdrawn,
}

/// The responder's memory between datagrams.
pub struct Responder {
    network_id: [u8; 32],
    current: StaticKey,
    previous: Option<StaticKey>,
    /// A new static key this machine has submitted and not yet seen applied (§2, draft
    /// 42): an INIT addressed to it is answered already.
    pending: Option<StaticKey>,
    /// How the submitted key this machine held last came to its end (§4.5 step 4,
    /// draft 101): applied or withdrawn. `None` if none has ended.
    submitted_ended: Option<Submitted>,
    bk: Rotating,
    /// The instant of the schedule at which the current `bk` and `rk` were made: the
    /// process's start, then the start + n × 120 s (§4.4, draft 70). Never the instant
    /// a rotation happened to be run at.
    made_ms: u64,
    first_no_current: u64,
    first_no_previous: u64,
    rk: Rotating,
    next_biscuit_no: u64,
    last_used: HashMap<[u8; 16], u64>,
    live: HashMap<[u8; 16], Live>,
    seen: SeenSet,
    reassembly: Reassembly,
}

impl Responder {
    /// A responder that has just started: fresh keys, the biscuit counter at 1, and no
    /// memory of any principal. No biscuit from an earlier process opens under it.
    pub fn new(
        network_id: [u8; 32],
        static_key: StaticKey,
        bk: Secret,
        rk: Secret,
        now_ms: u64,
    ) -> Self {
        Responder {
            network_id,
            current: static_key,
            previous: None,
            pending: None,
            submitted_ended: None,
            bk: Rotating::new(bk),
            made_ms: now_ms,
            first_no_current: 1,
            first_no_previous: 1,
            rk: Rotating::new(rk),
            next_biscuit_no: 1,
            last_used: HashMap::new(),
            live: HashMap::new(),
            seen: SeenSet::new(),
            reassembly: Reassembly::new(),
        }
    }

    /// Whether a rotation of the biscuit key and the cookie key is due at `now_ms`: the
    /// next instant of the fixed schedule has come (§4.4, §4.6, draft 70: the process's
    /// start + n × 120 s, a window holding from its instant). After a time with no turn
    /// more than one is due: the caller makes each, in order, while this says so.
    pub fn rotation_due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_rotation_ms()
    }

    /// The instant of the schedule at which the next rotation is due. It is a timer
    /// (§10): it erases a key.
    pub fn next_rotation_ms(&self) -> u64 {
        self.made_ms + KEY_ROTATION_MS
    }

    /// Makes the schedule's next rotation: replaces the biscuit key and the cookie key
    /// with fresh ones, made at [`Responder::next_rotation_ms`], whenever this is run.
    /// The ones before stay valid until the next call; older ones are erased. The
    /// biscuit counter is not reset: the new key's first number is the counter's value
    /// now.
    pub fn rotate(&mut self, bk: Secret, rk: Secret) {
        self.made_ms += KEY_ROTATION_MS;
        self.bk.rotate(bk);
        self.first_no_previous = self.first_no_current;
        self.first_no_current = self.next_biscuit_no;
        self.rk.rotate(rk);
    }

    /// Installs a new static key. The old one is held beside it, and an INIT addressed
    /// to either is answered, until [`Responder::drop_previous_static`] (§2).
    pub fn rotate_static(&mut self, new: StaticKey) {
        let old = core::mem::replace(&mut self.current, new);
        self.previous = Some(old);
    }

    /// Erases the previous static key, 24 hours after the rotation.
    pub fn drop_previous_static(&mut self) {
        self.previous = None;
    }

    /// This machine has submitted a rotation to `new` (§2): from now an INIT addressed
    /// to it is answered, beside the current key. A key submitted earlier and never
    /// applied is replaced.
    pub fn submit_static(&mut self, new: StaticKey) {
        self.pending = Some(new);
    }

    /// The submitted key is withdrawn (control §3.4, draft 134): from now an INIT
    /// addressed to it is dropped, as addressed to no key of this machine's. Nothing
    /// happens if no key was submitted.
    pub fn withdraw_static(&mut self) {
        if self.pending.take().is_some() {
            self.submitted_ended = Some(Submitted::Withdrawn);
        }
    }

    /// What has become of the key a biscuit's `flags` bit 2 speaks of (§4.5 step 4, draft
    /// 101), as far as this machine can tell: it holds a submitted key now; or the one
    /// it held last was applied; or that one was withdrawn. A biscuit says that the key
    /// was a submitted one, not which (§4.4).
    pub fn submitted(&self) -> Submitted {
        if self.pending.is_some() {
            Submitted::Held
        } else {
            self.submitted_ended.unwrap_or(Submitted::Withdrawn)
        }
    }

    /// The submitted key's entry is applied: it is the current key, and the key that
    /// was current is the previous one (an older previous key goes at once: one
    /// previous key at most). Nothing happens if no key was submitted.
    pub fn apply_static(&mut self) {
        if let Some(new) = self.pending.take() {
            let old = core::mem::replace(&mut self.current, new);
            self.previous = Some(old);
            self.submitted_ended = Some(Submitted::Applied);
        }
    }

    /// The static key whose `mac1` a message carries, if either.
    fn addressed<P: Provider>(
        &self,
        p: &P,
        covered: &[u8],
        mac1: &[u8; TAG_LEN],
    ) -> Option<&StaticKey> {
        if mac1_is_valid(p, &self.current.public, covered, mac1) {
            return Some(&self.current);
        }
        [&self.pending, &self.previous]
            .into_iter()
            .flatten()
            .find(|k| mac1_is_valid(p, &k.public, covered, mac1))
    }

    fn cookies<P: Provider>(&self, p: &P, source: &Source) -> Result<Vec<[u8; 16]>, Dropped> {
        let mut out = vec![cookie(p, &self.rk.current, &source.addr, source.port)?];
        if let Some(prev) = &self.rk.previous {
            out.push(cookie(p, prev, &source.addr, source.port)?);
        }
        Ok(out)
    }

    fn cookie_reply<P: Provider>(
        &self,
        p: &P,
        addressed: &StaticKey,
        source: &Source,
        receiver_index: u32,
        mac1: &[u8; TAG_LEN],
        nonce: &[u8; XNONCE_LEN],
    ) -> Result<[u8; COOKIE_REPLY_LEN], Dropped> {
        // The seal is keyed by the static key the message addressed (§4.6).
        let key = cookie_seal_key(p, &addressed.public);
        let mut body = cookie(p, &self.rk.current, &source.addr, source.port)?;
        let tag = p.xaead_seal(&key, nonce, mac1, &mut body);
        let mut sealed = [0u8; 32];
        sealed[..16].copy_from_slice(&body);
        sealed[16..].copy_from_slice(&tag);
        Ok(build_cookie_reply(receiver_index, nonce, &sealed))
    }

    /// Handles a cookie request (§4.7): a cookie reply, always, under load or not, with
    /// no public-key work and no state.
    pub fn on_cookie_request<P: Provider>(
        &self,
        p: &P,
        arrival: &Arrival<'_>,
        nonce: &[u8; XNONCE_LEN],
    ) -> Result<[u8; COOKIE_REPLY_LEN], Dropped> {
        self.on_cookie_request_with(p, arrival, || *nonce)
    }

    /// [`on_cookie_request`](Self::on_cookie_request), with the nonce drawn only once the
    /// request has passed its checks.
    pub fn on_cookie_request_with<P: Provider>(
        &self,
        p: &P,
        arrival: &Arrival<'_>,
        nonce: impl FnOnce() -> [u8; XNONCE_LEN],
    ) -> Result<[u8; COOKIE_REPLY_LEN], Dropped> {
        let (datagram, source) = (arrival.datagram, &arrival.source);
        let req = CookieRequest::parse(datagram)?;
        let mac1 = req.mac1();
        let addressed = self
            .addressed(p, req.mac1_input(), &mac1)
            .ok_or(Dropped::Crypto)?;
        self.cookie_reply(p, addressed, source, req.sender_index(), &mac1, &nonce())
    }

    /// Handles an INIT (§4.1), in the specification's order. A drop changes nothing.
    pub fn on_init<P: Provider, D: Directory, G: Gate>(
        &mut self,
        p: &P,
        arrival: &Arrival<'_>,
        mut random: impl ResponderDraws,
        directory: &D,
        gate: &mut G,
    ) -> Result<InitAnswer, Dropped> {
        self.init_inner(p, arrival, &mut random, directory, gate, false)
            .map(|(answer, _)| answer)
    }

    /// The work of [`Responder::on_init`]. `joined` says the INIT was put together from
    /// fragments, which requires its `mac2` to verify (§4.8 step 6). The second value is
    /// `rmk` when a RESP was built: its fragments' key comes from it.
    fn init_inner<P: Provider, D: Directory, G: Gate>(
        &mut self,
        p: &P,
        arrival: &Arrival<'_>,
        random: &mut dyn ResponderDraws,
        directory: &D,
        gate: &mut G,
        joined: bool,
    ) -> Result<(InitAnswer, Option<Secret>), Dropped> {
        let (datagram, source, now_ms) = (arrival.datagram, &arrival.source, arrival.now_ms);
        // Step 1.
        hook!(step("4.1/1"));
        let init = Init::parse(datagram)?;
        // A suite this machine does not list: dropped here, before `mac1`, with no
        // reply, no budget charged and nothing entered in the duplicate filter.
        if !directory.lists(init.suite()) {
            return Err(Dropped::Wire(WireError::Suite));
        }
        // Step 2.
        hook!(step("4.1/2"));
        let mac1 = init.mac1();
        let addressed = self
            .addressed(p, init.mac1_input(), &mac1)
            .ok_or(Dropped::Crypto)?;
        let previous_static = self
            .previous
            .as_ref()
            .is_some_and(|k| k.public == addressed.public);
        // §4.4 (draft 101): or to a key this machine has submitted and not applied.
        let submitted_static = !previous_static
            && addressed.public != self.current.public
            && self
                .pending
                .as_ref()
                .is_some_and(|k| k.public == addressed.public);
        // Step 3.
        hook!(step(if joined { "4.8/6" } else { "4.1/3" }));
        let mac2_ok = self
            .cookies(p, source)?
            .iter()
            .any(|c| mac2_is_valid(p, c, &init));
        if joined && !mac2_ok {
            return Err(Dropped::Crypto);
        }
        // Step 4, before any public-key work.
        hook!(step("4.1/4"));
        let mut digest = [0u8; 16];
        digest.copy_from_slice(&p.hash(&[init.mac2_input()])[..16]);
        let facts = InitFacts {
            source: *source,
            e_i: init.e_i(),
            digest,
            mac2_ok,
        };
        let repeat = match gate.before(&facts, now_ms) {
            Before::Open { repeat } => repeat,
            Before::CookieReply => {
                let reply = self.cookie_reply(
                    p,
                    addressed,
                    source,
                    init.sender_index(),
                    &mac1,
                    &random.cookie_nonce(),
                )?;
                return Ok((InitAnswer::CookieReply(reply), None));
            }
            Before::Drop => return Err(Dropped::Rule),
        };
        // Step 5.
        hook!(step("4.1/5"));
        let opened = open_init_with(
            p,
            &self.network_id,
            &addressed.secret,
            &addressed.public,
            &init,
        )?;
        // Step 6. First: a machine has no handshake with itself. An INIT whose S_i is one
        // of this machine's own static keys is dropped, whatever else it says.
        hook!(step("4.1/6"));
        if opened.s_i == self.current.public
            || [&self.previous, &self.pending]
                .into_iter()
                .flatten()
                .any(|k| k.public == opened.s_i)
        {
            return Err(Dropped::Rule);
        }
        let join = opened.payload1.join;
        let (kind, principal, psk): (PrincipalKind, [u8; 16], Option<Secret>) = if join {
            if opened.payload1.pair_key_id != [0u8; 8] {
                return Err(Dropped::Rule);
            }
            let join_psk = directory
                .invite(&opened.payload1.invite_id, &opened.s_i)
                .ok_or(Dropped::Rule)?;
            let mut principal = [0u8; 16];
            principal[..8].copy_from_slice(&opened.payload1.invite_id);
            (PrincipalKind::Join, principal, Some(join_psk))
        } else {
            if opened.payload1.invite_id != [0u8; 8] {
                return Err(Dropped::Rule);
            }
            let (peer, admit) = directory.member(&opened.s_i, source).ok_or(Dropped::Rule)?;
            if admit == Admit::No {
                return Err(Dropped::Rule);
            }
            let id = opened.payload1.pair_key_id;
            let psk = if id == [0u8; 8] {
                None
            } else {
                directory.pair_key(&peer, &id)
            };
            (PrincipalKind::Member, peer, psk)
        };
        // Step 7.
        hook!(step("4.1/7"));
        match gate.after(&facts, &principal, repeat, now_ms) {
            After::Answer => {}
            After::CookieReply => {
                let reply = self.cookie_reply(
                    p,
                    addressed,
                    source,
                    init.sender_index(),
                    &mac1,
                    &random.cookie_nonce(),
                )?;
                return Ok((InitAnswer::CookieReply(reply), None));
            }
            After::Drop => return Err(Dropped::Rule),
        }
        // Step 8.
        let (roster_epoch, roster_head) = directory.roster();
        let lanes_agreed = directory.lanes(&principal, opened.payload1.lanes_offered);
        if kind == PrincipalKind::Member {
            directory.peer_roster(
                &principal,
                opened.payload1.roster_epoch,
                &opened.payload1.roster_head,
            );
        }
        // §4.4 (draft 106): whether this machine is behind the initiator on the roster
        // as it answers. The biscuit is all that is kept of it.
        let behind_on_roster = opened.payload1.roster_epoch > roster_epoch;
        let biscuit_no = self.next_biscuit_no;
        let choice = RespChoice {
            kind,
            principal,
            psk: psk.as_deref(),
            lanes_agreed,
            roster_epoch,
            roster_head,
            bk: &self.bk.current,
            biscuit_no,
            previous_static,
            submitted_static,
            behind_on_roster,
        };
        let rmk: Secret = Zeroizing::new(*opened.rmk());
        // §4 (draft 66): no unused index in 33 draws drops the INIT here.
        hook!(step("4/index"));
        let random = random.resp().ok_or(Dropped::Rule)?;
        hook!(step("4.2"));
        let resp = answer_init(p, opened, &choice, random)?;
        // The counter moves only when a RESP was built: a number is never used twice
        // and never skipped for a dropped INIT.
        self.next_biscuit_no += 1;
        Ok((InitAnswer::Resp(Box::new(resp)), Some(rmk)))
    }

    /// How many INITs are being joined from fragments now (§4.8): entries opened and
    /// neither completed nor dropped, counted as the table holds them. For tests and
    /// the machine's status.
    pub fn fragment_entries(&self) -> usize {
        self.reassembly.len()
    }

    /// Forgets what the two fragment tables hold past its time (§4.8: a digest's 240
    /// seconds, an entry's second), with no fragment arriving.
    pub fn expire_tables(&mut self, now_ms: u64) {
        self.seen.expire(now_ms);
        self.reassembly.expire(now_ms);
    }

    /// When [`Responder::expire_tables`] next has something to forget.
    pub fn tables_deadline(&self) -> Option<u64> {
        [self.seen.next_expiry(), self.reassembly.next_expiry()]
            .into_iter()
            .flatten()
            .min()
    }

    /// The sizes of the two fragment tables (§4.8), for tests and the machine's status.
    pub fn tables(&self) -> ReceiveTables {
        ReceiveTables {
            seen: self.seen.len(),
            seen_queued: self.seen.queued(),
            entries: self.reassembly.len(),
            entries_queued: self.reassembly.queued(),
        }
    }

    /// Handles one INIT fragment (§4.8, "Responder, per INIT fragment"). Returns the
    /// datagrams to send when the fragment completed an INIT: the RESP cut into the
    /// same number of fragments, or a cookie reply. A fragment that completes nothing
    /// returns an empty list.
    pub fn on_init_fragment<P: Provider, D: Directory, G: Gate>(
        &mut self,
        p: &P,
        arrival: &Arrival<'_>,
        mut random: impl ResponderDraws,
        directory: &D,
        gate: &mut G,
    ) -> Result<Vec<Vec<u8>>, Dropped> {
        let (datagram, source, now_ms) = (arrival.datagram, &arrival.source, arrival.now_ms);
        // Step 1: the header and the exact length.
        let frag = Fragment::parse(datagram)?;
        if frag.of() != FragmentOf::Init {
            return Err(Dropped::Rule);
        }
        // Step 2: the MAC, under the cookie of the source address.
        hook!(step("4.8/2"));
        let fmac = frag.fmac();
        let mut authentic = false;
        for c in self.cookies(p, source)? {
            if ct_eq(&p.mac(&c, &[frag.fmac_input()])?, &fmac) {
                authentic = true;
            }
        }
        if !authentic {
            return Err(Dropped::Crypto);
        }
        // Step 3: the seen-set. A fragment that passed step 2 is always remembered.
        hook!(step("4.8/3"));
        let mut digest = [0u8; 16];
        digest.copy_from_slice(&p.hash(&[datagram])[..16]);
        if !self.seen.insert(digest, &source.addr, now_ms) {
            return Err(Dropped::Rule);
        }
        // Steps 4 and 5.
        hook!(step("4.8/1"));
        let key = EntryKey {
            addr: source.addr,
            port: source.port,
            frag_id: frag.frag_id(),
            msg_id: frag.msg_id(),
        };
        let total = frag.total();
        let Some(whole) = self
            .reassembly
            .add(key, total, frag.index(), frag.data(), now_ms)
        else {
            return Ok(Vec::new());
        };
        if whole.len() != INIT_LEN {
            return Err(Dropped::Rule);
        }
        // Step 6: the joined bytes are an INIT received from that address.
        let joined = Arrival::new(&whole, *source, now_ms);
        let (answer, rmk) = self.init_inner(p, &joined, &mut random, directory, gate, true)?;
        match (answer, rmk) {
            (InitAnswer::CookieReply(reply), _) => Ok(vec![reply.to_vec()]),
            (InitAnswer::Resp(resp), Some(rmk)) => {
                // Step 7: the RESP goes as fragments with the same `total`.
                let fkey = resp_fragment_key(p, &rmk)?;
                let resp_index = u32::from_le_bytes([resp[4], resp[5], resp[6], resp[7]]);
                let mut out = Vec::with_capacity(usize::from(total));
                for index in 0..total {
                    let mut f = build_fragment(
                        FragmentOf::Resp,
                        total,
                        index,
                        frag.frag_id(),
                        resp_index,
                        &resp[..],
                    )?;
                    let covered = f.len() - TAG_LEN;
                    let mac = p.mac(&fkey[..], &[&f[..covered]])?;
                    f[covered..].copy_from_slice(&mac);
                    out.push(f);
                }
                Ok(out)
            }
            (InitAnswer::Resp(_), None) => Err(Dropped::Rule),
        }
    }

    /// The biscuit key a biscuit number selects, with no trial decryption (§4.4).
    fn key_for(&self, biscuit_no: u64) -> Option<&[u8; KEY_LEN]> {
        if biscuit_no >= self.next_biscuit_no {
            return None;
        }
        if biscuit_no >= self.first_no_current {
            return Some(&self.bk.current);
        }
        if biscuit_no >= self.first_no_previous {
            return self.bk.previous.as_deref();
        }
        None
    }

    /// Handles a CONF (§4.5 steps 1 to 5). `index_in_use` says whether an index already
    /// belongs to another session of this machine.
    pub fn on_conf<P: Provider, D: Directory>(
        &mut self,
        p: &P,
        arrival: &Arrival<'_>,
        directory: &mut D,
        index_in_use: impl Fn(u32) -> bool,
    ) -> Result<ConfOutcome, Dropped> {
        let (datagram, source, now_ms) = (arrival.datagram, &arrival.source, arrival.now_ms);
        // Step 1: the format, before anything is looked up; "a listed `suite`".
        let conf = crate::wire::Conf::parse(datagram)?;
        if !directory.lists(conf.suite()) {
            return Err(Dropped::Wire(WireError::Suite));
        }
        // Steps 2 and 3. The biscuit number is in clear; it alone chooses the key.
        hook!(step("4.5/2"));
        let no = crate::wire::biscuit_no(&conf.biscuit());
        let bk = *self.key_for(no).ok_or(Dropped::Rule)?;
        let opened = open_conf(p, &bk, datagram)?;
        // Step 4.
        hook!(step("4.5/4"));
        let b = &opened.biscuit;
        // A handshake answered under this machine's previous static key completes
        // only while that key is still held (§4.5 step 4, draft 42): its 24 hours are
        // over once it has been dropped.
        if b.previous_static && self.previous.is_none() {
            return Err(Dropped::Rule);
        }
        match b.kind {
            PrincipalKind::Member => {
                let (peer, admit) = directory.member(&b.s_i, source).ok_or(Dropped::Rule)?;
                if peer != b.principal || admit == Admit::No {
                    return Err(Dropped::Rule);
                }
            }
            PrincipalKind::Join => {
                let mut invite_id = [0u8; 8];
                invite_id.copy_from_slice(&b.principal[..8]);
                directory.invite(&invite_id, &b.s_i).ok_or(Dropped::Rule)?;
            }
        }
        // Step 5.
        hook!(step("4.5/5"));
        let last = self.last_used.get(&b.principal).copied().unwrap_or(0);
        if opened.biscuit_no > last {
            if index_in_use(opened.responder_index) {
                return Err(Dropped::Rule);
            }
            if b.kind == PrincipalKind::Join {
                let mut invite_id = [0u8; 8];
                invite_id.copy_from_slice(&b.principal[..8]);
                directory.bind_invite(&invite_id, &b.s_i);
            }
            self.last_used.insert(b.principal, opened.biscuit_no);
            self.live.insert(
                b.principal,
                Live {
                    biscuit_no: opened.biscuit_no,
                    last_repeat_ack_ms: None,
                },
            );
            return Ok(ConfOutcome::Created(Box::new(opened)));
        }
        match self.live.get_mut(&b.principal) {
            Some(live) if live.biscuit_no == opened.biscuit_no => {
                // The ACK that created the session doesn't count toward the limit.
                if live
                    .last_repeat_ack_ms
                    .is_some_and(|t| now_ms.saturating_sub(t) < REPEAT_ACK_MS)
                {
                    return Ok(ConfOutcome::RepeatSuppressed);
                }
                live.last_repeat_ack_ms = Some(now_ms);
                Ok(ConfOutcome::RepeatAck)
            }
            _ => Err(Dropped::Rule),
        }
    }

    /// The session a CONF created has ended: a repeat of that CONF is no longer
    /// answered. `last_used` stays, so the CONF can never create a session again.
    pub fn session_ended(&mut self, principal: &[u8; 16], biscuit_no: u64) {
        if self
            .live
            .get(principal)
            .is_some_and(|l| l.biscuit_no == biscuit_no)
        {
            self.live.remove(principal);
        }
    }

    /// Forgets a principal that left the roster, or an invite that ended.
    pub fn forget(&mut self, principal: &[u8; 16]) {
        self.last_used.remove(principal);
        self.live.remove(principal);
    }
}
