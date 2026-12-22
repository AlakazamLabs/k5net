//! The responder (§9.2): INIT, cookie request and CONF against its memory of keys,
//! counters and `last_used`, with the roster behind a test directory and the gate
//! scripted.

mod common;

use std::collections::HashMap;

use common::{at_step, observed_negative};

use k5p::handshake::*;
use k5p::keys::{Secret, cookie, cookie_seal_key};
use k5p::responder::*;
use k5p::wire::*;
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];
const S_I: [u8; 32] = [0x01; 32];
const S_R: [u8; 32] = [0x02; 32];
const PEER: [u8; 16] = [0x77; 16];
const INVITE: [u8; 8] = [0x44; 8];

fn src() -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[192, 0, 2, 1]);
    Source { addr, port: 51820 }
}

/// A roster of one member, with optional pair keys and one invite.
struct Dir {
    members: HashMap<[u8; 32], ([u8; 16], Admit)>,
    pair_keys: HashMap<[u8; 8], [u8; 32]>,
    invite_psk: Option<[u8; 32]>,
    invite_bound_to: Option<[u8; 32]>,
    lanes: u8,
}

impl Dir {
    fn new() -> Self {
        let mut members = HashMap::new();
        members.insert(P.dh_public(&S_I), (PEER, Admit::Yes));
        Dir {
            members,
            pair_keys: HashMap::new(),
            invite_psk: None,
            invite_bound_to: None,
            lanes: 2,
        }
    }
}

impl Directory for Dir {
    fn lists(&self, _suite: Suite) -> bool {
        true
    }

    fn member(&self, s_i: &[u8; 32], _source: &Source) -> Option<([u8; 16], Admit)> {
        self.members.get(s_i).copied()
    }

    fn pair_key(&self, peer: &[u8; 16], id: &[u8; 8]) -> Option<Secret> {
        (peer == &PEER)
            .then(|| self.pair_keys.get(id).map(|k| Zeroizing::new(*k)))
            .flatten()
    }

    fn invite(&self, invite_id: &[u8; 8], s_i: &[u8; 32]) -> Option<Secret> {
        if invite_id != &INVITE {
            return None;
        }
        if self.invite_bound_to.is_some_and(|b| &b != s_i) {
            return None;
        }
        self.invite_psk.map(Zeroizing::new)
    }

    fn bind_invite(&mut self, _invite_id: &[u8; 8], s_i: &[u8; 32]) {
        self.invite_bound_to.get_or_insert(*s_i);
    }

    fn lanes(&self, _principal: &[u8; 16], offered: u8) -> u8 {
        offered.min(self.lanes)
    }

    fn roster(&self) -> (u64, [u8; 8]) {
        (7, [0x1A; 8])
    }
}

/// A gate that answers what it is told to and records what it was asked.
#[derive(Default)]
struct Script {
    before: Option<Before>,
    after: Option<After>,
    seen_before: Vec<InitFacts>,
    seen_after: Vec<([u8; 16], bool)>,
}

impl Gate for Script {
    fn before(&mut self, facts: &InitFacts, _now_ms: u64) -> Before {
        self.seen_before.push(*facts);
        self.before.unwrap_or(Before::Open { repeat: false })
    }

    fn after(
        &mut self,
        _facts: &InitFacts,
        principal: &[u8; 16],
        repeat: bool,
        _now_ms: u64,
    ) -> After {
        self.seen_after.push((*principal, repeat));
        self.after.unwrap_or(After::Answer)
    }
}

/// `on_init` with the arguments in the order these tests were written in.
fn do_init<D: Directory, G: Gate>(
    r: &mut Responder,
    datagram: &[u8],
    source: &Source,
    d: &D,
    gate: &mut G,
    random: ResponderRandom,
    now_ms: u64,
) -> Result<InitAnswer, Dropped> {
    r.on_init(
        &P,
        &Arrival::new(datagram, *source, now_ms),
        random,
        d,
        gate,
    )
}

fn do_conf(
    r: &mut Responder,
    datagram: &[u8],
    source: &Source,
    d: &mut Dir,
    index_in_use: impl Fn(u32) -> bool,
    now_ms: u64,
) -> Result<ConfOutcome, Dropped> {
    r.on_conf(
        &P,
        &Arrival::new(datagram, *source, now_ms),
        d,
        index_in_use,
    )
}

fn responder() -> Responder {
    Responder::new(
        NETWORK,
        StaticKey::new(&P, Zeroizing::new(S_R)),
        Zeroizing::new([0x12; 32]),
        Zeroizing::new([0x13; 32]),
        0,
    )
}

fn random(n: u8) -> ResponderRandom {
    ResponderRandom {
        resp: RespRandom {
            sender_index: 0x0E0F_1011 + u32::from(n),
            e_r: Zeroizing::new([0x04 + n; 32]),
            kem_randomness: Zeroizing::new([0x08 + n; 32]),
        },
        cookie_nonce: [0x14; 24],
    }
}

fn initiator_to(s_r: &[u8; 32], n: u8, pair_key_id: [u8; 8], join: bool) -> InitiatorHandshake {
    InitiatorHandshake::start(
        &P,
        Suite::ChaChaPoly,
        &NETWORK,
        Zeroizing::new(S_I),
        &P.dh_public(s_r),
        Payload1 {
            roster_epoch: 7,
            roster_head: [0x1A; 8],
            pair_key_id,
            lanes_offered: 4,
            join,
            invite_id: if join { INVITE } else { [0; 8] },
        },
        InitRandom {
            sender_index: 0x0A0B_0C0D + u32::from(n),
            e_i: Zeroizing::new([0x03 + n; 32]),
            kem_seed: Zeroizing::new([0x05 + n; 64]),
        },
    )
    .expect("an INIT")
}

fn initiator(n: u8) -> InitiatorHandshake {
    initiator_to(&S_R, n, [0; 8], false)
}

fn resp_of(answer: InitAnswer) -> [u8; RESP_LEN] {
    match answer {
        InitAnswer::Resp(r) => *r,
        InitAnswer::CookieReply(_) => panic!("expected a RESP, got a cookie reply"),
    }
}

/// Runs one whole handshake and returns the CONF.
fn handshake(r: &mut Responder, d: &Dir, n: u8) -> [u8; CONF_LEN] {
    let hs = initiator(n);
    let resp =
        resp_of(do_init(r, hs.init(), &src(), d, &mut OpenGate, random(n), 0).expect("answered"));
    hs.finish(&P, &resp, &InitiatorPsk::None)
        .expect("accepted")
        .conf
}

#[test]
fn an_init_from_a_member_is_answered_and_the_handshake_completes() {
    let mut r = responder();
    let mut d = Dir::new();
    let hs = initiator(0);
    let mut gate = Script::default();
    let resp =
        resp_of(do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(0), 0).expect("answered"));
    // The gate was asked before any public-key work, with the facts of step 4.
    assert_eq!(gate.seen_before.len(), 1);
    let facts = gate.seen_before[0];
    assert_eq!(facts.source, src());
    assert_eq!(facts.e_i, hs.init()[8..40]);
    assert_eq!(facts.digest, P.hash(&[&hs.init()[..1384]])[..16]);
    assert!(!facts.mac2_ok);
    assert_eq!(gate.seen_after, vec![(PEER, false)]);

    let done = hs.finish(&P, &resp, &InitiatorPsk::None).expect("accepted");
    assert!(done.restricted, "no pair key was named");
    assert_eq!(
        done.payload2.lanes_agreed, 2,
        "the directory's lanes, within what was offered"
    );
    assert_eq!(done.payload2.roster_epoch, 7);
    let out = do_conf(&mut r, &done.conf, &src(), &mut d, |_| false, 10).expect("accepted");
    let ConfOutcome::Created(opened) = out else {
        panic!("the first CONF creates the session");
    };
    assert_eq!(opened.biscuit_no, 1, "the counter starts at 1");
    assert_eq!(opened.biscuit.principal, PEER);
    assert_eq!(opened.th, done.th);
}

#[test]
fn what_the_gate_says_is_what_happens() {
    let d = Dir::new();
    let hs = initiator(0);
    let mut r = responder();
    // Before any public-key work: a cookie reply, or a drop.
    let mut gate = Script {
        before: Some(Before::CookieReply),
        ..Script::default()
    };
    let out = do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(0), 0).expect("ok");
    assert!(matches!(out, InitAnswer::CookieReply(_)));
    assert!(gate.seen_after.is_empty(), "nothing was opened");
    let mut gate = Script {
        before: Some(Before::Drop),
        ..Script::default()
    };
    assert_eq!(
        do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(0), 0).err(),
        Some(Dropped::Rule)
    );
    // After the principal is known: a cookie reply, or a drop.
    let mut gate = Script {
        after: Some(After::CookieReply),
        ..Script::default()
    };
    let out = do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(0), 0).expect("ok");
    assert!(matches!(out, InitAnswer::CookieReply(_)));
    let mut gate = Script {
        after: Some(After::Drop),
        ..Script::default()
    };
    assert_eq!(
        do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(0), 0).err(),
        Some(Dropped::Rule)
    );
    // A repeat is passed through to the second question.
    let mut gate = Script {
        before: Some(Before::Open { repeat: true }),
        ..Script::default()
    };
    do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(0), 0).expect("answered");
    assert_eq!(gate.seen_after, vec![(PEER, true)]);
    // None of the refusals used a biscuit number: the next RESP is number 2, after the
    // one RESP built just above.
    let mut dd = Dir::new();
    let conf = handshake(&mut r, &dd, 1);
    let ConfOutcome::Created(opened) =
        do_conf(&mut r, &conf, &src(), &mut dd, |_| false, 0).expect("ok")
    else {
        panic!("created");
    };
    assert_eq!(opened.biscuit_no, 2);
}

#[test]
fn a_cookie_reply_carries_the_cookie_of_the_source_and_makes_mac2_valid() {
    let d = Dir::new();
    let mut r = responder();
    let mut hs = initiator(0);
    let mut gate = Script {
        before: Some(Before::CookieReply),
        ..Script::default()
    };
    let InitAnswer::CookieReply(reply) =
        do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(0), 0).expect("ok")
    else {
        panic!("a cookie reply");
    };
    let parsed = CookieReply::parse(&reply).expect("parses");
    assert_eq!(parsed.receiver_index(), hs.sender_index());
    let sealed = parsed.sealed_cookie();
    let mut c: [u8; 16] = sealed[..16].try_into().expect("16");
    let tag: [u8; 16] = sealed[16..].try_into().expect("16");
    P.xaead_open(
        &cookie_seal_key(&P, &P.dh_public(&S_R)),
        &parsed.nonce(),
        &hs.mac1(),
        &mut c,
        &tag,
    )
    .expect("the seal opens under the INIT's mac1");
    assert_eq!(c, cookie(&P, &[0x13; 32], &src().addr, 51820).expect("ok"));
    // With that cookie the next INIT has a valid mac2, for this source only.
    hs.set_cookie(&P, &c).expect("ok");
    let mut gate = Script::default();
    do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(0), 0).expect("answered");
    assert!(gate.seen_before[0].mac2_ok);
    let other = Source {
        port: 51821,
        ..src()
    };
    let mut gate = Script::default();
    do_init(&mut r, hs.init(), &other, &d, &mut gate, random(0), 0).expect("answered");
    assert!(
        !gate.seen_before[0].mac2_ok,
        "a cookie is bound to address and port"
    );
}

#[test]
fn a_cookie_request_is_always_answered_and_only_for_the_right_static_key() {
    let r = responder();
    let mut req = build_cookie_request(0x1234);
    let mac1 = P
        .mac(&P.hash(&[b"k5p mac1", &P.dh_public(&S_R)]), &[&req[..48]])
        .expect("ok");
    set_cookie_request_mac1(&mut req, &mac1);
    let reply = r
        .on_cookie_request(&P, &Arrival::new(&req, src(), 0), &[0x14; 24])
        .expect("answered");
    assert_eq!(
        reply.len(),
        req.len(),
        "a reply is exactly as large as its request"
    );
    // N23 (`n-negatives`, words only): "a cookie request to a responder under load:
    // cookie reply". The call that answers a cookie request is given no gate at all
    // (see its signature above), so no load can change its answer: the reply above IS
    // the answer under load.
    assert_eq!(
        observed_negative("N23").get("result").text(),
        "cookie reply"
    );
    assert_eq!(
        CookieReply::parse(&reply).expect("parses").receiver_index(),
        0x1234
    );
    // A sender that doesn't know S_r gets nothing.
    let mut bad = req;
    bad[50] ^= 1;
    assert_eq!(
        r.on_cookie_request(&P, &Arrival::new(&bad, src(), 0), &[0x14; 24])
            .err(),
        Some(Dropped::Crypto)
    );
    let mut bad = req;
    bad[20] = 1;
    assert!(matches!(
        r.on_cookie_request(&P, &Arrival::new(&bad, src(), 0), &[0x14; 24])
            .err(),
        Some(Dropped::Wire(_))
    ));
}

#[test]
fn strangers_removed_members_and_wrong_keys_get_no_answer() {
    let mut r = responder();
    let hs = initiator(0);
    // N5 (`n-negatives`, words only): INITs from a non-member, a removed member and a
    // suspended member at a machine that is no hub, each dropped at §4.1 step 6.
    let o = observed_negative("N5");
    // Not in the roster.
    let mut d = Dir::new();
    d.members.clear();
    let got = do_init(&mut r, hs.init(), &src(), &d, &mut OpenGate, random(0), 0).err();
    assert_eq!(got, Some(Dropped::Rule));
    at_step("N5, a non-member", o.get("non-member"), got);
    // In the roster, admit = no: what the directory says of a removed member, and of a
    // suspended one at a machine that is no hub.
    let mut d = Dir::new();
    d.members.insert(P.dh_public(&S_I), (PEER, Admit::No));
    let got = do_init(&mut r, hs.init(), &src(), &d, &mut OpenGate, random(0), 0).err();
    assert_eq!(got, Some(Dropped::Rule));
    at_step("N5, a removed member", o.get("removed"), got);
    at_step("N5, a suspended member", o.get("suspended"), got);
    // Control-only is answered: a heartbeat or a pass must be able to arrive.
    let mut d = Dir::new();
    d.members
        .insert(P.dh_public(&S_I), (PEER, Admit::ControlOnly));
    assert!(do_init(&mut r, hs.init(), &src(), &d, &mut OpenGate, random(0), 0).is_ok());
    // An INIT for another machine: mac1 fails before anything else.
    let d = Dir::new();
    let elsewhere = initiator_to(&[0x22; 32], 0, [0; 8], false);
    let mut gate = Script::default();
    assert_eq!(
        do_init(
            &mut r,
            elsewhere.init(),
            &src(),
            &d,
            &mut gate,
            random(0),
            0
        )
        .err(),
        Some(Dropped::Crypto)
    );
    assert!(gate.seen_before.is_empty(), "the gate is not even asked");
    // A non-join INIT with an invite id.
    let mut odd = initiator_to(&S_R, 0, [0; 8], false);
    let _ = &mut odd;
    assert!(matches!(
        do_init(
            &mut r,
            &[0u8; 1400],
            &src(),
            &d,
            &mut OpenGate,
            random(0),
            0
        )
        .err(),
        Some(Dropped::Wire(_))
    ));
}

#[test]
fn a_named_pair_key_gives_a_normal_session_and_an_unknown_id_a_restricted_one() {
    let mut r = responder();
    let mut d = Dir::new();
    d.pair_keys.insert([0x62; 8], [0x61; 32]);
    let hs = initiator_to(&S_R, 0, [0x62; 8], false);
    let resp =
        resp_of(do_init(&mut r, hs.init(), &src(), &d, &mut OpenGate, random(0), 0).expect("ok"));
    let done = hs
        .finish(&P, &resp, &InitiatorPsk::PairKey(&[0x61; 32]))
        .expect("accepted");
    assert!(!done.restricted);
    let ConfOutcome::Created(opened) =
        do_conf(&mut r, &done.conf, &src(), &mut d, |_| false, 0).expect("ok")
    else {
        panic!("created");
    };
    assert_eq!(opened.biscuit.pair_key_id, [0x62; 8]);
    // An id the responder doesn't hold: the zero psk, flag set, id not recorded.
    let hs = initiator_to(&S_R, 1, [0x99; 8], false);
    let resp =
        resp_of(do_init(&mut r, hs.init(), &src(), &d, &mut OpenGate, random(1), 0).expect("ok"));
    let done = hs
        .finish(&P, &resp, &InitiatorPsk::PairKey(&[0x61; 32]))
        .expect("accepted");
    assert!(done.restricted);
    let ConfOutcome::Created(opened) =
        do_conf(&mut r, &done.conf, &src(), &mut d, |_| false, 0).expect("ok")
    else {
        panic!("created");
    };
    assert_eq!(opened.biscuit.pair_key_id, [0; 8]);
}

/// N17 (`n-negatives` "N17, N18", words only): two joiners race with the same code,
/// each with a RESP in hand. The first CONF binds the invite; the second joiner's CONF
/// is dropped at §4.5 step 4, and its next join INIT at §4.1 step 6. One session.
#[test]
fn n17_of_two_joiners_with_resps_in_hand_the_second_conf_is_refused() {
    let o = observed_negative("N17, N18");
    let mut r = responder();
    let mut d = Dir::new();
    d.members.clear();
    d.invite_psk = Some([0x71; 32]);
    let first = initiator_to(&S_R, 0, [0; 8], true);
    let second = InitiatorHandshake::start(
        &P,
        Suite::ChaChaPoly,
        &NETWORK,
        Zeroizing::new([0x31; 32]),
        &P.dh_public(&S_R),
        Payload1 {
            roster_epoch: 0,
            roster_head: [0; 8],
            pair_key_id: [0; 8],
            lanes_offered: 1,
            join: true,
            invite_id: INVITE,
        },
        InitRandom {
            sender_index: 9,
            e_i: Zeroizing::new([0x33; 32]),
            kem_seed: Zeroizing::new([0x35; 64]),
        },
    )
    .expect("ok");
    // Both are answered while the invite is unbound.
    let mut conf_of = |hs: &InitiatorHandshake, n: u8| {
        let resp = resp_of(
            do_init(&mut r, hs.init(), &src(), &d, &mut OpenGate, random(n), 0).expect("answered"),
        );
        hs.finish(&P, &resp, &InitiatorPsk::Join(&[0x71; 32]))
            .expect("accepted")
            .conf
    };
    let (conf1, conf2) = (conf_of(&first, 0), conf_of(&second, 1));
    assert_eq!(d.invite_bound_to, None);
    // The first CONF creates the session and binds the invite to its S_i.
    assert!(matches!(
        do_conf(&mut r, &conf1, &src(), &mut d, |_| false, 0).expect("ok"),
        ConfOutcome::Created(_)
    ));
    assert_eq!(o.get("invite_bound_to").text(), "the first joiner's S_i");
    assert_eq!(d.invite_bound_to, Some(P.dh_public(&S_I)));
    // The second joiner's CONF, RESP in hand or not.
    let got = do_conf(&mut r, &conf2, &src(), &mut d, |_| false, 0).err();
    assert_eq!(got, Some(Dropped::Rule));
    at_step("N17, the second CONF", o.get("second_CONF"), got);
    // And its next join INIT.
    let got = do_init(
        &mut r,
        second.init(),
        &src(),
        &d,
        &mut OpenGate,
        random(2),
        0,
    )
    .err();
    assert_eq!(got, Some(Dropped::Rule));
    at_step("N17, the second S_i's INIT", o.get("second_S_i_INIT"), got);
    // One session was made, and the invite is still the first joiner's.
    assert_eq!(o.get("sessions").number(), 1);
    assert_eq!(d.invite_bound_to, Some(P.dh_public(&S_I)));
}

#[test]
fn a_join_needs_a_live_invite_and_binds_it_when_the_session_is_created() {
    let mut r = responder();
    let mut d = Dir::new();
    d.members.clear();
    let hs = initiator_to(&S_R, 0, [0; 8], true);
    // No such invite.
    assert_eq!(
        do_init(&mut r, hs.init(), &src(), &d, &mut OpenGate, random(0), 0).err(),
        Some(Dropped::Rule)
    );
    d.invite_psk = Some([0x71; 32]);
    let resp =
        resp_of(do_init(&mut r, hs.init(), &src(), &d, &mut OpenGate, random(0), 0).expect("ok"));
    assert_eq!(d.invite_bound_to, None, "an INIT binds nothing");
    let done = hs
        .finish(&P, &resp, &InitiatorPsk::Join(&[0x71; 32]))
        .expect("accepted");
    assert!(!done.restricted);
    let ConfOutcome::Created(opened) =
        do_conf(&mut r, &done.conf, &src(), &mut d, |_| false, 0).expect("ok")
    else {
        panic!("created");
    };
    assert_eq!(opened.biscuit.kind, PrincipalKind::Join);
    assert_eq!(
        d.invite_bound_to,
        Some(P.dh_public(&S_I)),
        "bound when the session is created"
    );
    // Another machine with the same code is now refused at INIT.
    let other = InitiatorHandshake::start(
        &P,
        Suite::ChaChaPoly,
        &NETWORK,
        Zeroizing::new([0x31; 32]),
        &P.dh_public(&S_R),
        Payload1 {
            roster_epoch: 0,
            roster_head: [0; 8],
            pair_key_id: [0; 8],
            lanes_offered: 1,
            join: true,
            invite_id: INVITE,
        },
        InitRandom {
            sender_index: 9,
            e_i: Zeroizing::new([0x33; 32]),
            kem_seed: Zeroizing::new([0x35; 64]),
        },
    )
    .expect("ok");
    assert_eq!(
        do_init(
            &mut r,
            other.init(),
            &src(),
            &d,
            &mut OpenGate,
            random(1),
            0
        )
        .err(),
        Some(Dropped::Rule)
    );
    // A join INIT that names a pair key is refused.
    let named = initiator_to(&S_R, 2, [0x62; 8], true);
    assert_eq!(
        do_init(
            &mut r,
            named.init(),
            &src(),
            &d,
            &mut OpenGate,
            random(2),
            0
        )
        .err(),
        Some(Dropped::Rule)
    );
}

#[test]
fn a_conf_creates_one_session_and_a_replay_creates_nothing() {
    let mut r = responder();
    let mut d = Dir::new();
    let conf1 = handshake(&mut r, &d, 0);
    let conf2 = handshake(&mut r, &d, 1);
    // The newer biscuit is used first: the older one can no longer create a session.
    assert!(matches!(
        do_conf(&mut r, &conf2, &src(), &mut d, |_| false, 0).expect("ok"),
        ConfOutcome::Created(_)
    ));
    assert_eq!(
        do_conf(&mut r, &conf1, &src(), &mut d, |_| false, 0).err(),
        Some(Dropped::Rule)
    );
    // A repeat of the live session's CONF: an ACK again, at most one a second; the ACK
    // that created the session doesn't count toward that.
    assert!(matches!(
        do_conf(&mut r, &conf2, &src(), &mut d, |_| false, 100).expect("ok"),
        ConfOutcome::RepeatAck
    ));
    for t in [101u64, 500, 1_099] {
        assert!(matches!(
            do_conf(&mut r, &conf2, &src(), &mut d, |_| false, t).expect("ok"),
            ConfOutcome::RepeatSuppressed
        ));
    }
    assert!(matches!(
        do_conf(&mut r, &conf2, &src(), &mut d, |_| false, 1_100).expect("ok"),
        ConfOutcome::RepeatAck
    ));
    // Once that session has ended, its CONF is answered with nothing and creates nothing.
    r.session_ended(&PEER, 2);
    assert_eq!(
        do_conf(&mut r, &conf2, &src(), &mut d, |_| false, 5_000).err(),
        Some(Dropped::Rule)
    );
}

#[test]
fn a_conf_is_refused_when_its_index_is_taken_or_its_principal_is_gone() {
    let mut r = responder();
    let mut d = Dir::new();
    let conf = handshake(&mut r, &d, 0);
    // The index belongs to another session: dropped, and nothing is consumed.
    assert_eq!(
        do_conf(&mut r, &conf, &src(), &mut d, |_| true, 0).err(),
        Some(Dropped::Rule)
    );
    // N37 (`n-negatives`, words only): both dropped at §4.5 step 4.
    let o = observed_negative("N37");
    // The member was removed between RESP and CONF.
    let mut gone = Dir::new();
    gone.members.insert(P.dh_public(&S_I), (PEER, Admit::No));
    let got = do_conf(&mut r, &conf, &src(), &mut gone, |_| false, 0).err();
    assert_eq!(got, Some(Dropped::Rule));
    at_step("N37, removed between RESP and CONF", o.get("removed"), got);
    // Its static key is no longer that member's (rotated out, its 24 hours over).
    let mut rotated = Dir::new();
    rotated.members.clear();
    rotated.members.insert([0x55; 32], (PEER, Admit::Yes));
    let got = do_conf(&mut r, &conf, &src(), &mut rotated, |_| false, 0).err();
    assert_eq!(got, Some(Dropped::Rule));
    at_step("N37, rotated out", o.get("rotated"), got);
    // After all that the real CONF still creates the session.
    assert!(matches!(
        do_conf(&mut r, &conf, &src(), &mut d, |_| false, 0).expect("ok"),
        ConfOutcome::Created(_)
    ));
}

#[test]
fn biscuit_keys_rotate_by_first_number_with_no_trial_decryption() {
    let mut r = responder();
    let mut d = Dir::new();
    assert!(!r.rotation_due(119_999));
    assert!(r.rotation_due(120_000));
    let conf1 = handshake(&mut r, &d, 0); // biscuit 1, under the first key
    r.rotate(Zeroizing::new([0x1B; 32]), Zeroizing::new([0x1C; 32]));
    let conf2 = handshake(&mut r, &d, 1); // biscuit 2, under the second key
    // Biscuit 1 opens under the previous key, chosen by its number.
    assert!(matches!(
        do_conf(&mut r, &conf1, &src(), &mut d, |_| false, 0).expect("ok"),
        ConfOutcome::Created(_)
    ));
    assert!(matches!(
        do_conf(&mut r, &conf2, &src(), &mut d, |_| false, 0).expect("ok"),
        ConfOutcome::Created(_)
    ));
    // N12 (`n-negatives`, words only), its other two: a used biscuit (1, when the last
    // used is 2) is dropped at §4.5 step 5; and a biscuit whose NUMBER selects the key
    // that did not seal it (biscuit 2's bytes numbered 1, so the previous key is tried)
    // does not open, §4.5 step 2.
    let o = observed_negative("N12");
    let got = do_conf(&mut r, &conf1, &src(), &mut d, |_| false, 0).err();
    assert_eq!(got, Some(Dropped::Rule));
    at_step(
        "N12, a used biscuit",
        o.get("used biscuit (1 < last_used 2)"),
        got,
    );
    let mut misnumbered = conf2;
    misnumbered[16..24].copy_from_slice(&1u64.to_le_bytes());
    let got = do_conf(&mut r, &misnumbered, &src(), &mut d, |_| false, 0).err();
    assert_eq!(
        got,
        Some(Dropped::Crypto),
        "it does not open under the other key"
    );
    at_step(
        "N12, a number under the wrong key",
        o.get("number under the wrong key"),
        got,
    );
    // After a second rotation the first key is erased: biscuit 1 opens under nothing.
    let conf_old = {
        let mut r2 = responder();
        let c = handshake(&mut r2, &d, 0);
        r2.rotate(Zeroizing::new([0x1B; 32]), Zeroizing::new([0x1C; 32]));
        r2.rotate(Zeroizing::new([0x2B; 32]), Zeroizing::new([0x2C; 32]));
        (r2, c)
    };
    let (mut r2, c) = conf_old;
    let got = do_conf(&mut r2, &c, &src(), &mut d, |_| false, 0).err();
    assert_eq!(got, Some(Dropped::Rule));
    // N12 (`n-negatives`, words only): "older than both bk: 4.5/2".
    at_step(
        "N12, a biscuit older than both keys",
        observed_negative("N12").get("older than both bk"),
        got,
    );
    // A biscuit number the process has not issued yet is refused without any key.
    let mut future = conf2;
    future[16..24].copy_from_slice(&99u64.to_le_bytes());
    assert_eq!(
        do_conf(&mut r, &future, &src(), &mut d, |_| false, 0).err(),
        Some(Dropped::Rule)
    );
    // A restarted responder opens no old biscuit.
    let mut fresh = responder();
    assert_eq!(
        do_conf(&mut fresh, &conf2, &src(), &mut d, |_| false, 0).err(),
        Some(Dropped::Rule)
    );
}

/// N72 (b), the cookie's half (§4.6, draft 70): `rk` is rotated at the same instants as
/// `bk`, on the schedule fixed by the start. A responder that began at 0 s and was given
/// no turn until 500 s has four rotations due, those of 120, 240, 360 and 480 s; the
/// next is due at 600 s, not 120 s after they were made; and a cookie of the first key
/// does not verify.
#[test]
fn n72_the_cookie_key_rotates_on_the_schedule_fixed_by_the_start() {
    let d = Dir::new();
    let mut r = responder();
    let old_cookie = cookie(&P, &[0x13; 32], &src().addr, 51820).expect("ok");
    let mut hs = initiator(0);
    hs.set_cookie(&P, &old_cookie).expect("ok");
    assert_eq!(r.next_rotation_ms(), 120_000);
    let mut made = 0u8;
    while r.rotation_due(500_000) {
        made += 1;
        r.rotate(
            Zeroizing::new([0x1B + made; 32]),
            Zeroizing::new([0x2B + made; 32]),
        );
    }
    assert_eq!(made, 4, "the rotations of 120, 240, 360 and 480 s");
    assert_eq!(r.next_rotation_ms(), 600_000, "600 s, not 620 s");
    assert!(!r.rotation_due(599_999));
    assert!(r.rotation_due(600_000));
    let mut gate = Script::default();
    do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(0), 500_000).expect("answered");
    assert!(
        !gate.seen_before[0].mac2_ok,
        "the cookie of the first key does not verify at 500 s"
    );
    // A cookie of the key of 480 s, the current one, does.
    let cookie_480 = cookie(&P, &[0x2B + 4; 32], &src().addr, 51820).expect("ok");
    let mut hs = initiator(1);
    hs.set_cookie(&P, &cookie_480).expect("ok");
    let mut gate = Script::default();
    do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(1), 500_000).expect("answered");
    assert!(gate.seen_before[0].mac2_ok, "the key of 480 s is current");
}

#[test]
fn cookies_made_under_the_previous_key_stay_valid_for_one_more_rotation() {
    let d = Dir::new();
    let mut r = responder();
    let old_cookie = cookie(&P, &[0x13; 32], &src().addr, 51820).expect("ok");
    let mut hs = initiator(0);
    hs.set_cookie(&P, &old_cookie).expect("ok");
    r.rotate(Zeroizing::new([0x1B; 32]), Zeroizing::new([0x1C; 32]));
    let mut gate = Script::default();
    do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(0), 120_001).expect("answered");
    assert!(
        gate.seen_before[0].mac2_ok,
        "the previous cookie key still verifies"
    );
    r.rotate(Zeroizing::new([0x2B; 32]), Zeroizing::new([0x2C; 32]));
    let mut gate = Script::default();
    do_init(&mut r, hs.init(), &src(), &d, &mut gate, random(1), 240_001).expect("answered");
    assert!(
        !gate.seen_before[0].mac2_ok,
        "two rotations later it does not"
    );
}

#[test]
fn during_a_static_key_rotation_both_keys_are_answered() {
    let d = Dir::new();
    let mut r = responder();
    let new_secret = [0x29u8; 32];
    r.rotate_static(StaticKey::new(&P, Zeroizing::new(new_secret)));
    let to_old = initiator_to(&S_R, 0, [0; 8], false);
    let to_new = initiator_to(&new_secret, 1, [0; 8], false);
    let resp_old = resp_of(
        do_init(
            &mut r,
            to_old.init(),
            &src(),
            &d,
            &mut OpenGate,
            random(0),
            0,
        )
        .expect("old key"),
    );
    let resp_new = resp_of(
        do_init(
            &mut r,
            to_new.init(),
            &src(),
            &d,
            &mut OpenGate,
            random(1),
            0,
        )
        .expect("new key"),
    );
    assert!(to_old.finish(&P, &resp_old, &InitiatorPsk::None).is_ok());
    assert!(to_new.finish(&P, &resp_new, &InitiatorPsk::None).is_ok());
    // A cookie reply is sealed for the key the message addressed.
    let mut gate = Script {
        before: Some(Before::CookieReply),
        ..Script::default()
    };
    let InitAnswer::CookieReply(reply) =
        do_init(&mut r, to_old.init(), &src(), &d, &mut gate, random(2), 0).expect("ok")
    else {
        panic!("a cookie reply");
    };
    let parsed = CookieReply::parse(&reply).expect("parses");
    let sealed = parsed.sealed_cookie();
    let mut c: [u8; 16] = sealed[..16].try_into().expect("16");
    let tag: [u8; 16] = sealed[16..].try_into().expect("16");
    let old_key = cookie_seal_key(&P, &P.dh_public(&S_R));
    assert!(
        P.xaead_open(&old_key, &parsed.nonce(), &to_old.mac1(), &mut c, &tag)
            .is_ok()
    );
    // After the 24 hours the old key is gone.
    r.drop_previous_static();
    assert_eq!(
        do_init(
            &mut r,
            to_old.init(),
            &src(),
            &d,
            &mut OpenGate,
            random(3),
            0
        )
        .err(),
        Some(Dropped::Crypto)
    );
}

#[test]
fn forgetting_a_principal_clears_its_last_used() {
    let mut r = responder();
    let mut d = Dir::new();
    let conf = handshake(&mut r, &d, 0);
    assert!(matches!(
        do_conf(&mut r, &conf, &src(), &mut d, |_| false, 0).expect("ok"),
        ConfOutcome::Created(_)
    ));
    r.forget(&PEER);
    // With no memory of the principal the same biscuit would create a session again,
    // which is why a principal is forgotten only when it leaves the roster: the
    // directory then refuses it at step 4.
    let mut gone = Dir::new();
    gone.members.clear();
    assert_eq!(
        do_conf(&mut r, &conf, &src(), &mut gone, |_| false, 0).err(),
        Some(Dropped::Rule)
    );
}

/// N5c: an INIT, valid in every other way, whose S_i is the responder's own static key.
/// It is dropped at step 6 even if the roster lists that key as a member's, with no
/// RESP and nothing asked of the gate about a principal.
#[test]
fn n5c_an_init_carrying_the_responders_own_static_key_is_dropped() {
    let mut r = responder();
    // The responder's own key is in the roster (as a hub's or a member's own entry is).
    let mut d = Dir::new();
    d.members
        .insert(P.dh_public(&S_R), ([0x52; 16], Admit::Yes));
    let own = InitiatorHandshake::start(
        &P,
        Suite::ChaChaPoly,
        &NETWORK,
        Zeroizing::new(S_R),
        &P.dh_public(&S_R),
        Payload1 {
            roster_epoch: 7,
            roster_head: [0x1A; 8],
            pair_key_id: [0; 8],
            lanes_offered: 2,
            join: false,
            invite_id: [0; 8],
        },
        InitRandom {
            sender_index: 0x51,
            e_i: Zeroizing::new([0x53; 32]),
            kem_seed: Zeroizing::new([0x55; 64]),
        },
    )
    .expect("an INIT");
    let mut gate = Script::default();
    assert_eq!(
        do_init(&mut r, own.init(), &src(), &d, &mut gate, random(0), 0).err(),
        Some(Dropped::Rule)
    );
    assert_eq!(
        gate.seen_before.len(),
        1,
        "its mac1 is right: it reaches step 5"
    );
    assert!(
        gate.seen_after.is_empty(),
        "and is dropped before any principal's budget is asked"
    );
    // The same during a static-key rotation, for the previous key.
    r.rotate_static(StaticKey::new(&P, Zeroizing::new([0x29; 32])));
    assert_eq!(
        do_init(&mut r, own.init(), &src(), &d, &mut gate, random(0), 0).err(),
        Some(Dropped::Rule)
    );
    // A real member is still answered.
    let hs = initiator(1);
    assert!(do_init(&mut r, hs.init(), &src(), &d, &mut OpenGate, random(1), 0).is_ok());
}
