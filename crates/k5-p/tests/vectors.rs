//! The reference vectors of `spec/vectors/` (K5P §10), byte for byte. They come from an
//! independent implementation written from the specification alone; a difference here is
//! first a question about the specification.

mod common;

use std::collections::HashMap;

use common::{Json, same, vector};
use k5p::handshake::*;
use k5p::join::{invite_id, join_psk, normalize_code};
use k5p::keys::{
    Secret, biscuit_key, cookie, cookie_seal_key, lane_key, lane_secret, next_lane_secret,
    resp_fragment_key,
};
use k5p::lane::{RecvLane, SendLane};
use k5p::responder::*;
use k5p::state::{SymmetricState, aead_of};
use k5p::wire::*;
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];
const S_I: [u8; 32] = [0x01; 32];
const S_R: [u8; 32] = [0x02; 32];

fn source() -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[192, 0, 2, 1]);
    Source { addr, port: 51820 }
}

/// The roster of the vectors: one member, the initiator, and the pair keys it has.
struct Roster {
    s_i: [u8; 32],
    peer: [u8; 16],
    pair_keys: HashMap<[u8; 8], [u8; 32]>,
    /// A live invite: its id and join key.
    invite: Option<([u8; 8], [u8; 32])>,
    /// The static key the invite is bound to.
    bound: Option<[u8; 32]>,
}

impl Directory for Roster {
    fn lists(&self, _suite: Suite) -> bool {
        true
    }

    fn member(&self, s_i: &[u8; 32], _source: &Source) -> Option<([u8; 16], Admit)> {
        (s_i == &self.s_i).then_some((self.peer, Admit::Yes))
    }

    fn pair_key(&self, peer: &[u8; 16], id: &[u8; 8]) -> Option<Secret> {
        if peer != &self.peer {
            return None;
        }
        self.pair_keys.get(id).map(|k| Zeroizing::new(*k))
    }

    fn invite(&self, invite_id: &[u8; 8], s_i: &[u8; 32]) -> Option<Secret> {
        let (id, psk) = self.invite.as_ref()?;
        if id != invite_id || self.bound.is_some_and(|b| &b != s_i) {
            return None;
        }
        Some(Zeroizing::new(*psk))
    }

    fn bind_invite(&mut self, _invite_id: &[u8; 8], s_i: &[u8; 32]) {
        self.bound.get_or_insert(*s_i);
    }

    fn lanes(&self, _principal: &[u8; 16], offered: u8) -> u8 {
        offered.min(2)
    }

    fn roster(&self) -> (u64, [u8; 8]) {
        (7, [0x1A; 8])
    }
}

/// The fixed inputs of one handshake (§10).
struct Inputs {
    e_i: u8,
    kem_seed: u8,
    initiator_index: [u8; 4],
    e_r: u8,
    kem_randomness: u8,
    responder_index: [u8; 4],
    /// The responder's static secret key the INIT is addressed to.
    s_r: [u8; 32],
    /// For a join: the invite's id and its join key.
    join: Option<([u8; 8], [u8; 32])>,
}

const FIRST: Inputs = Inputs {
    e_i: 0x03,
    kem_seed: 0x05,
    initiator_index: [0x0A, 0x0B, 0x0C, 0x0D],
    e_r: 0x04,
    kem_randomness: 0x08,
    responder_index: [0x0E, 0x0F, 0x10, 0x11],
    s_r: S_R,
    join: None,
};

const SECOND: Inputs = Inputs {
    e_i: 0x1D,
    kem_seed: 0x1F,
    initiator_index: [0x21, 0x22, 0x23, 0x24],
    e_r: 0x1E,
    kem_randomness: 0x20,
    responder_index: [0x25, 0x26, 0x27, 0x28],
    s_r: S_R,
    join: None,
};

/// The second handshake's inputs, addressed to the rotated responder (V13).
const TO_ROTATED: Inputs = Inputs {
    s_r: [0x29; 32],
    ..SECOND
};

fn suite_of(n: u8) -> Suite {
    match n {
        1 => Suite::AesGcm,
        2 => Suite::ChaChaPoly,
        other => panic!("no suite {other}"),
    }
}

fn start(suite: Suite, inputs: &Inputs, pair_key_id: [u8; 8]) -> InitiatorHandshake {
    InitiatorHandshake::start(
        &P,
        suite,
        &NETWORK,
        Zeroizing::new(S_I),
        &P.dh_public(&inputs.s_r),
        Payload1 {
            roster_epoch: 7,
            roster_head: [0x1A; 8],
            pair_key_id,
            lanes_offered: 2,
            join: inputs.join.is_some(),
            invite_id: inputs.join.map_or([0; 8], |(id, _)| id),
        },
        InitRandom {
            sender_index: u32::from_le_bytes(inputs.initiator_index),
            e_i: Zeroizing::new([inputs.e_i; 32]),
            kem_seed: Zeroizing::new([inputs.kem_seed; 64]),
        },
    )
    .expect("an INIT")
}

fn random(inputs: &Inputs) -> ResponderRandom {
    ResponderRandom {
        resp: RespRandom {
            sender_index: u32::from_le_bytes(inputs.responder_index),
            e_r: Zeroizing::new([inputs.e_r; 32]),
            kem_randomness: Zeroizing::new([inputs.kem_randomness; 32]),
        },
        cookie_nonce: [0x14; 24],
    }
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

/// One handshake against the vector `v` (one suite's part of a file): every message's
/// bytes, both sides' secrets, the lane chains, the ACK and the per-phase packets.
fn run_handshake(
    v: &Json,
    suite: Suite,
    inputs: &Inputs,
    r: &mut Responder,
    roster: &mut Roster,
    pair_key: Option<([u8; 8], [u8; 32])>,
    with_cookie: Option<[u8; 16]>,
) {
    // A session is normal exactly when a pair key was named and accepted.
    let normal = pair_key.is_some();
    let alg = aead_of(suite);
    let mut hs = start(suite, inputs, pair_key.map_or([0; 8], |(id, _)| id));
    if let Some(c) = with_cookie {
        hs.set_cookie(&P, &c).expect("ok");
    }
    same("INIT mac2", &hs.init()[1384..], v.get("INIT").get("mac2"));
    same("INIT", hs.init(), v.get("INIT").get("bytes"));
    same("INIT mac1", &hs.mac1(), v.get("INIT").get("mac1"));
    same("rmk", hs.rmk(), v.get("INIT").get("rmk"));

    let answer = r
        .on_init(
            &P,
            &Arrival::new(hs.init(), source(), 0),
            random(inputs),
            roster,
            &mut OpenGate,
        )
        .expect("the responder answers");
    let InitAnswer::Resp(resp) = answer else {
        panic!("a RESP was expected");
    };
    same("RESP", &resp[..], v.get("RESP").get("bytes"));

    let psk = match (&pair_key, &inputs.join) {
        (Some((_, key)), _) => InitiatorPsk::PairKey(key),
        (None, Some((_, join_psk))) => InitiatorPsk::Join(join_psk),
        (None, None) => InitiatorPsk::None,
    };
    let done = hs
        .finish(&P, &resp[..], &psk)
        .expect("the initiator accepts the RESP");
    assert_eq!(done.restricted, !normal && inputs.join.is_none());
    assert_eq!(
        u64::from(done.restricted),
        v.get("RESP").get("restricted flag").number()
    );
    let session = v.get("session");
    same("th (initiator)", &done.th, session.get("th"));
    same(
        "c_i2r (initiator)",
        &done.secrets.c_i2r[..],
        session.get("c_i2r"),
    );
    same(
        "c_r2i (initiator)",
        &done.secrets.c_r2i[..],
        session.get("c_r2i"),
    );
    same(
        "exporter (initiator)",
        &done.secrets.exporter[..],
        session.get("exporter"),
    );
    same("CONF", &done.conf, v.get("CONF"));

    let outcome = r
        .on_conf(&P, &Arrival::new(&done.conf, source(), 0), roster, |_| {
            false
        })
        .expect("the responder accepts the CONF");
    let ConfOutcome::Created(opened) = outcome else {
        panic!("the CONF creates the session");
    };
    assert_eq!(opened.biscuit_no, v.get("RESP").get("biscuit_no").number());
    same(
        "biscuit plaintext",
        &opened.biscuit.encode(),
        v.get("RESP").get("biscuit plaintext"),
    );
    same("th (responder)", &opened.th, session.get("th"));
    same(
        "c_i2r (responder)",
        &opened.secrets.c_i2r[..],
        session.get("c_i2r"),
    );
    same(
        "c_r2i (responder)",
        &opened.secrets.c_r2i[..],
        session.get("c_r2i"),
    );
    same(
        "exporter (responder)",
        &opened.secrets.exporter[..],
        session.get("exporter"),
    );

    // The lane chains, phases 0 to 5, both lanes, both directions.
    for (dir, c_d) in [("i2r", &done.secrets.c_i2r), ("r2i", &done.secrets.c_r2i)] {
        for lane in 0..2u8 {
            let chain = session.get(&format!("lane {lane} {dir}")).list();
            assert_eq!(chain.len(), 6);
            let mut ls = lane_secret(&P, c_d, lane).expect("ok");
            for (phase, want) in chain.iter().enumerate() {
                assert_eq!(want.get("phase").number(), phase as u64);
                let what = format!("lane {lane} {dir} phase {phase}");
                same(&format!("{what} ls"), &ls[..], want.get("ls"));
                let key = lane_key(&P, &ls).expect("ok");
                same(&format!("{what} key"), &key.key[..], want.get("key"));
                same(&format!("{what} iv"), &key.iv, want.get("iv"));
                ls = next_lane_secret(&P, &ls).expect("ok");
            }
        }
    }

    // The ACK: the responder's lane 0, counter 0, empty.
    let initiator_index = u32::from_le_bytes(inputs.initiator_index);
    let responder_index = u32::from_le_bytes(inputs.responder_index);
    assert_eq!(done.responder_index, responder_index);
    let mut ack_lane = SendLane::new(
        &P,
        alg,
        0,
        lane_secret(&P, &opened.secrets.c_r2i, 0).expect("ok"),
        0,
    )
    .expect("ok");
    let ack = ack_lane
        .seal(&P, Class::Ip, false, initiator_index, &[], 0)
        .expect("seals");
    same("ACK", &ack, v.get("ACK"));

    // One packet per phase, initiator to responder, sealed by the sending lanes and
    // opened by the receiving ones.
    let mut tx = Vec::new();
    let mut rx = Vec::new();
    for lane in 0..2u8 {
        let first = if lane == 0 { 1 } else { 0 };
        let ls = lane_secret(&P, &done.secrets.c_i2r, lane).expect("ok");
        tx.push(SendLane::new(&P, alg, lane, ls, first).expect("ok"));
        let ls = lane_secret(&P, &opened.secrets.c_i2r, lane).expect("ok");
        rx.push(RecvLane::new(&P, alg, ls, 0).expect("ok"));
    }
    rx[0].mark_received(0); // CONF
    let mut last_phase = [0u64; 2];
    for want in v.get("transport, one packet per phase").list() {
        let lane = want.get("lane").number() as usize;
        let phase = want.get("phase").number();
        while last_phase[lane] < phase {
            tx[lane].advance(&P).expect("the next phase");
            last_phase[lane] += 1;
        }
        assert_eq!(tx[lane].next_counter(), want.get("counter").number());
        let plaintext = want.get("plaintext").bytes();
        let packet = tx[lane]
            .seal(&P, Class::Ip, false, responder_index, &plaintext, 0)
            .expect("seals");
        same(
            &format!("the packet of lane {lane} phase {phase}"),
            &packet,
            want.get("packet"),
        );
        let t = Transport::parse(&packet).expect("parses");
        let opened_packet = rx[lane]
            .open(&P, &t.header, t.aad, t.sealed, 0)
            .expect("opens");
        assert_eq!(&opened_packet[..], &plaintext[..]);
        assert_eq!(u64::from(rx[lane].phase()), phase);
    }
    let kinds = v.get("session kind (initiator, responder)").list();
    let kind = if inputs.join.is_some() {
        "join"
    } else if normal {
        "normal"
    } else {
        "restricted"
    };
    assert_eq!((kinds[0].text(), kinds[1].text()), (kind, kind));
}

fn roster_of(file: &Json) -> Roster {
    let who = file.get("identities").get("initiator");
    assert_eq!(who.get("S").array::<32>(), P.dh_public(&S_I));
    assert_eq!(
        file.get("identities")
            .get("responder")
            .get("S")
            .array::<32>(),
        P.dh_public(&S_R)
    );
    Roster {
        s_i: P.dh_public(&S_I),
        peer: who.get("peer_id").array(),
        pair_keys: HashMap::new(),
        invite: None,
        bound: None,
    }
}

#[test]
fn v1_the_start_of_the_transcript() {
    let file = vector("v01-restricted");
    for n in [1u8, 2] {
        let v = file.get(&format!("suite {n}"));
        let trace = v.get("trace: initiator, INIT").list();
        let state = SymmetricState::new(&P, suite_of(n), &NETWORK, &P.dh_public(&S_R));
        // `new` runs the first three steps: the name, the prologue, and S_r.
        assert_eq!(trace[2].get("step").text(), "MixHash(S_r)");
        same("h after MixHash(S_r)", state.h(), trace[2].get("h"));
        same("ck after MixHash(S_r)", state.ck(), trace[2].get("ck"));
    }
}

#[test]
fn v1_a_restricted_handshake_and_its_session() {
    let file = vector("v01-restricted");
    assert_eq!(file.get("id").text(), "V1");
    for n in [1u8, 2] {
        let mut roster = roster_of(&file);
        let mut r = responder();
        run_handshake(
            file.get(&format!("suite {n}")),
            suite_of(n),
            &FIRST,
            &mut r,
            &mut roster,
            None,
            None,
        );
    }
}

#[test]
fn v2_the_next_handshake_names_the_pair_key() {
    let first = vector("v01-restricted");
    let file = vector("v02-pair-key-named");
    assert_eq!(file.get("id").text(), "V2");
    for n in [1u8, 2] {
        // V1, V8 and V2 are one run: the responder has already used biscuit 1.
        let mut roster = roster_of(&first);
        let mut r = responder();
        run_handshake(
            first.get(&format!("suite {n}")),
            suite_of(n),
            &FIRST,
            &mut r,
            &mut roster,
            None,
            None,
        );
        // V8's result, taken from the vector: the pair key and its id.
        let v = file.get(&format!("suite {n}"));
        let id: [u8; 8] = v.get("pair_key_id named").array();
        let key: [u8; 32] = v.get("pair_key (psk)").array();
        roster.pair_keys.insert(id, key);
        run_handshake(
            v,
            suite_of(n),
            &SECOND,
            &mut r,
            &mut roster,
            Some((id, key)),
            None,
        );
    }
}

#[test]
fn v10_key_update_and_the_look_ahead() {
    let file = vector("v10-key-update");
    for n in [1u8, 2] {
        let v = file.get(&format!("suite {n}"));
        let ls0: [u8; 32] = v.get("ls[0] (lane 1, i2r)").array();
        let mut ls = Zeroizing::new(ls0);
        let chain = v.get("chain").list();
        for (phase, want) in chain.iter().enumerate() {
            same(&format!("ls of phase {phase}"), &ls[..], want.get("ls"));
            let key = lane_key(&P, &ls).expect("ok");
            same(
                &format!("key of phase {phase}"),
                &key.key[..],
                want.get("key"),
            );
            same(&format!("iv of phase {phase}"), &key.iv, want.get("iv"));
            ls = next_lane_secret(&P, &ls).expect("ok");
        }
        for want in v.get("look-ahead keys").list() {
            let phase = want.get("phase").number() as usize;
            assert_eq!(want.get("key").text(), chain[phase].get("key").text());
            assert_eq!(want.get("iv").text(), chain[phase].get("iv").text());
        }
        // A receiver at phase 0 that has received only counter 0 takes the packet marked
        // phase 3, with one AEAD attempt, and moves to phase 3 with phase 2 as previous.
        let mut rx = RecvLane::new(&P, aead_of(suite_of(n)), Zeroizing::new(ls0), 0).expect("ok");
        rx.mark_received(0);
        let packet = v.get("look-ahead packet (phase 3, counter 10)").bytes();
        let t = Transport::parse(&packet).expect("parses");
        assert_eq!(
            (t.header.lane, t.header.phase, t.header.counter),
            (1, 3, 10)
        );
        let plain = rx
            .open(&P, &t.header, t.aad, t.sealed, 0)
            .expect("accepted through the look-ahead");
        assert_eq!(&plain[..], &[0xA3u8; 32][..]);
        let after = v.get("receiver after it");
        assert_eq!(u64::from(rx.phase()), after.get("current phase").number());
        assert!(rx.has_previous_key());
        assert_eq!(rx.highest(), Some(after.get("hi").number()));
        // The same packet again is a replay.
        assert!(rx.open(&P, &t.header, t.aad, t.sealed, 0).is_err());
    }
}

/// A gate that is under load: a cookie reply unless `mac2` verified.
struct UnderLoad;

impl Gate for UnderLoad {
    fn before(&mut self, facts: &InitFacts, _now_ms: u64) -> Before {
        if facts.mac2_ok {
            Before::Open { repeat: false }
        } else {
            Before::CookieReply
        }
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

#[test]
fn v4_the_cookie_path() {
    let ids = vector("v01-restricted");
    let file = vector("v04-v05-cookie");
    for n in [1u8, 2] {
        let v = file.get(&format!("suite {n}"));
        let mut roster = roster_of(&ids);
        let mut r = responder();
        let hs = start(suite_of(n), &FIRST, [0; 8]);
        same(
            "the INIT without mac2",
            hs.init(),
            v.get("INIT without mac2"),
        );
        let answer = r
            .on_init(
                &P,
                &Arrival::new(hs.init(), source(), 0),
                random(&FIRST),
                &roster,
                &mut UnderLoad,
            )
            .expect("answered");
        let InitAnswer::CookieReply(reply) = answer else {
            panic!("a cookie reply was expected");
        };
        same("the cookie reply", &reply, v.get("cookie reply"));
        let c = cookie(&P, &[0x13; 32], &source().addr, source().port).expect("ok");
        same("the cookie", &c, v.get("cookie"));
        same(
            "the cookie seal key",
            &cookie_seal_key(&P, &P.dh_public(&S_R)),
            v.get("cookie seal key = HASH(\"k5p cookie\" ‖ S_r)"),
        );
        // What the reply carries opens to that cookie under the INIT's mac1.
        let parsed = CookieReply::parse(&reply).expect("parses");
        let sealed = parsed.sealed_cookie();
        let mut opened: [u8; 16] = sealed[..16].try_into().expect("16");
        let tag: [u8; 16] = sealed[16..].try_into().expect("16");
        P.xaead_open(
            &cookie_seal_key(&P, &P.dh_public(&S_R)),
            &parsed.nonce(),
            &hs.mac1(),
            &mut opened,
            &tag,
        )
        .expect("opens");
        assert_eq!(opened, c);
        // The cookie reply used no biscuit number: the handshake with mac2 has number 1.
        run_handshake(
            v.get("V4 handshake with mac2"),
            suite_of(n),
            &FIRST,
            &mut r,
            &mut roster,
            None,
            Some(c),
        );
    }
}

#[test]
fn v5_a_cookie_request_and_its_reply() {
    let file = vector("v04-v05-cookie");
    for n in [1u8, 2] {
        let v = file.get(&format!("suite {n}"));
        let mut req = build_cookie_request(u32::from_le_bytes(FIRST.initiator_index));
        let key = P.hash(&[b"k5p mac1", &P.dh_public(&S_R)]);
        let mac1 = P.mac(&key, &[&req[..48]]).expect("ok");
        set_cookie_request_mac1(&mut req, &mac1);
        same("the cookie request", &req, v.get("V5 cookie request"));
        let reply = responder()
            .on_cookie_request(&P, &Arrival::new(&req, source(), 0), &[0x14; 24])
            .expect("answered");
        same(
            "its reply",
            &reply,
            v.get("V5 cookie reply (aad = the request's mac1)"),
        );
    }
}

#[test]
fn v7_a_conf_opens_under_the_previous_biscuit_key() {
    let ids = vector("v01-restricted");
    let file = vector("v07-v15-biscuit");
    for n in [1u8, 2] {
        let v = file.get(&format!("suite {n}"));
        let mut roster = roster_of(&ids);
        let mut r = responder();
        let hs = start(suite_of(n), &FIRST, [0; 8]);
        let answer = r
            .on_init(
                &P,
                &Arrival::new(hs.init(), source(), 0),
                random(&FIRST),
                &roster,
                &mut OpenGate,
            )
            .expect("answered");
        let InitAnswer::Resp(resp) = answer else {
            panic!("a RESP was expected");
        };
        let done = hs
            .finish(&P, &resp[..], &InitiatorPsk::None)
            .expect("accepted");
        same("CONF", &done.conf, v.get("CONF"));
        same("the biscuit", &done.conf[16..168], v.get("biscuit"));
        same("th", &done.th, v.get("th = HASH(h ‖ biscuit)"));
        // The biscuit key rotates after the RESP: the new key's first number is 2.
        let new_bk: [u8; 32] = v.get("bk after rotation (current)").array();
        r.rotate(Zeroizing::new(new_bk), Zeroizing::new([0x1C; 32]));
        assert_eq!(v.get("first_no(current)").number(), 2);
        let outcome = r
            .on_conf(
                &P,
                &Arrival::new(&done.conf, source(), 120_000),
                &mut roster,
                |_| false,
            )
            .expect("opened with the previous key");
        let ConfOutcome::Created(opened) = outcome else {
            panic!("the CONF creates the session");
        };
        assert_eq!(opened.biscuit_no, v.get("biscuit_no").number());
        same(
            "the biscuit's plaintext",
            &opened.biscuit.encode(),
            v.get("biscuit plaintext"),
        );
        same("th (responder)", &opened.th, v.get("session").get("th"));
        same(
            "c_i2r (responder)",
            &opened.secrets.c_i2r[..],
            v.get("session").get("c_i2r"),
        );
        // Under the current key alone it would not open.
        assert!(open_conf(&P, &new_bk, &done.conf).is_err());
    }
}

#[test]
fn v15_one_biscuit_key_gives_a_key_for_each_suite() {
    let file = vector("v07-v15-biscuit");
    let bk: [u8; 32] = file.get("bk").array();
    same(
        "bk_suite 1",
        &biscuit_key(&P, &bk, Suite::AesGcm).expect("ok")[..],
        file.get("bk_suite(bk, 1)"),
    );
    same(
        "bk_suite 2",
        &biscuit_key(&P, &bk, Suite::ChaChaPoly).expect("ok")[..],
        file.get("bk_suite(bk, 2)"),
    );
}

#[test]
fn v6_and_v18_fragments_at_each_total() {
    let ids = vector("v01-restricted");
    let file = vector("v06-v18-fragments");
    for n in [1u8, 2] {
        for total in [2u8, 3, 4] {
            let v = file
                .get(&format!("suite {n}"))
                .get(&format!("total {total}"));
            let what = format!("suite {n}, total {total}");
            // The initiator's side: the INIT with mac2, cut and MACed under the cookie.
            let c: [u8; 16] = v.get("INIT fragment key (the cookie)").array();
            let mut hs = start(suite_of(n), &FIRST, [0; 8]);
            hs.set_cookie(&P, &c).expect("ok");
            same(
                &format!("{what}: the INIT"),
                hs.init(),
                v.get("INIT (whole, with mac2)"),
            );
            let want = v.get("INIT fragments").list();
            assert_eq!(want.len(), usize::from(total));
            let mut init_fragments = Vec::new();
            for index in 0..total {
                let mut f = build_fragment(
                    FragmentOf::Init,
                    total,
                    index,
                    hs.sender_index(),
                    0,
                    hs.init(),
                )
                .expect("a fragment");
                let covered = f.len() - 16;
                let mac = P.mac(&c, &[&f[..covered]]).expect("ok");
                f[covered..].copy_from_slice(&mac);
                same(
                    &format!("{what}: INIT fragment {index}"),
                    &f,
                    &want[usize::from(index)],
                );
                init_fragments.push(f);
            }
            // The responder's side: nothing until the last fragment, then the RESP cut
            // the same number of ways.
            let roster = roster_of(&ids);
            let mut r = responder();
            let mut out = Vec::new();
            for (i, f) in init_fragments.iter().enumerate() {
                out = r
                    .on_init_fragment(
                        &P,
                        &Arrival::new(f, source(), 0),
                        random(&FIRST),
                        &roster,
                        &mut OpenGate,
                    )
                    .expect("a fragment that passes");
                assert_eq!(
                    out.is_empty(),
                    i + 1 < init_fragments.len(),
                    "{what}: fragment {i}"
                );
            }
            let want = v.get("RESP fragments").list();
            assert_eq!(out.len(), want.len());
            for (i, (got, want)) in out.iter().zip(want).enumerate() {
                same(&format!("{what}: RESP fragment {i}"), got, want);
            }
            same(
                &format!("{what}: the first RESP fragment's fmac"),
                &out[0][out[0].len() - 16..],
                v.get("fmac of the first RESP fragment"),
            );
            // V18: rmk and the key for RESP fragments.
            same(&format!("{what}: rmk"), hs.rmk(), v.get("rmk"));
            same(
                &format!("{what}: the RESP-fragment key"),
                &resp_fragment_key(&P, hs.rmk()).expect("ok")[..],
                v.get("RESP-fragment key = HKDF-Expand(rmk, \"k5p resp frag\", 32)"),
            );
            // Joined, the RESP fragments are the vector's RESP, which the initiator accepts.
            let mut whole = Vec::new();
            for f in &out {
                whole.extend_from_slice(Fragment::parse(f).expect("parses").data());
            }
            same(&format!("{what}: the RESP"), &whole, v.get("RESP (whole)"));
            let done = hs
                .finish(&P, &whole, &InitiatorPsk::None)
                .expect("accepted");
            same(&format!("{what}: CONF"), &done.conf, v.get("CONF"));
            // A replayed fragment is dropped by the seen-set.
            let again = r.on_init_fragment(
                &P,
                &Arrival::new(&init_fragments[0], source(), 1),
                random(&FIRST),
                &roster,
                &mut OpenGate,
            );
            assert_eq!(again.err(), Some(Dropped::Rule));
        }
    }
}

#[test]
fn v13_during_a_static_key_rotation_both_keys_are_answered() {
    let ids = vector("v01-restricted");
    let file = vector("v13-rotation");
    for n in [1u8, 2] {
        let v = file.get(&format!("suite {n}"));
        same("the old S_r", &P.dh_public(&S_R), v.get("old S_r"));
        same(
            "the new S_r",
            &P.dh_public(&TO_ROTATED.s_r),
            v.get("new S_r"),
        );
        // peer_id comes from the device keys, so it is the same before and after.
        assert_eq!(
            v.get("peer_id (both)").array::<16>(),
            ids.get("identities")
                .get("responder")
                .get("peer_id")
                .array::<16>()
        );
        let mut roster = roster_of(&ids);
        let mut r = responder();
        r.rotate_static(StaticKey::new(&P, Zeroizing::new(TO_ROTATED.s_r)));
        // An INIT to the old key with V1's inputs, then one to the new key with the
        // second handshake's; the responder's biscuit numbers are 1 and 2.
        run_handshake(
            v.get("to the old S_r"),
            suite_of(n),
            &FIRST,
            &mut r,
            &mut roster,
            None,
            None,
        );
        run_handshake(
            v.get("to the new S_r"),
            suite_of(n),
            &TO_ROTATED,
            &mut r,
            &mut roster,
            None,
            None,
        );
    }
}

#[test]
fn v3_and_v14_a_join_and_the_invite_it_binds() {
    let ids = vector("v01-restricted");
    let file = vector("v03-v14-join");
    for n in [1u8, 2] {
        let v = file.get(&format!("suite {n}"));
        // The code as a person might type it: lower case, hyphens, O for 0, I and L for 1.
        let code = normalize_code(v.get("join code").text()).expect("a code");
        same("the code's bytes", &code, v.get("code bytes"));
        assert_eq!(normalize_code("o123-4567 89ab-cdef-ghjk"), Some(code));
        assert_eq!(normalize_code("0i23456789ABCDEFGHJK"), Some(code));
        assert_eq!(normalize_code("0L23456789ABCDEFGHJK"), Some(code));
        assert_eq!(normalize_code("0123456789ABCDEFGHJ"), None, "19 characters");
        assert_eq!(
            normalize_code("0123456789ABCDEFGHJKM"),
            None,
            "21 characters"
        );
        assert_eq!(
            normalize_code("0123456789ABCDEFGHJU"),
            None,
            "U is not in the alphabet"
        );
        let id = invite_id(&P, &NETWORK, &code);
        same("invite_id", &id, v.get("invite_id"));
        let psk = join_psk(&P, &NETWORK, &code, &id).expect("ok");
        same("join_psk", &psk[..], v.get("join_psk"));
        // The whole handshake, keyed by the join key. The joiner is not a member.
        let mut roster = roster_of(&ids);
        roster.invite = Some((id, *psk));
        assert!(matches!(v.get("invite bound before CONF"), Json::Null));
        let joining = Inputs {
            join: Some((id, *psk)),
            ..FIRST
        };
        let mut r = responder();
        run_handshake(v, suite_of(n), &joining, &mut r, &mut roster, None, None);
        // V14: the CONF bound the invite to the biscuit's S_i.
        same(
            "the static key the invite is bound to",
            &roster.bound.expect("bound when the session was created"),
            v.get("invite bound after CONF (biscuit S_i)"),
        );
        assert_eq!(roster.bound, Some(P.dh_public(&S_I)));
        // A wrong code: the joiner derives another key and its payload 2 doesn't open.
        let wrong = normalize_code("1123456789ABCDEFGHJK").expect("a code");
        let wrong_psk = join_psk(&P, &NETWORK, &wrong, &id).expect("ok");
        let hs = start(suite_of(n), &joining, [0; 8]);
        let resp = match r
            .on_init(
                &P,
                &Arrival::new(hs.init(), source(), 0),
                random(&FIRST),
                &roster,
                &mut OpenGate,
            )
            .expect("the hub answers: it can't tell")
        {
            InitAnswer::Resp(resp) => resp,
            InitAnswer::CookieReply(_) => panic!("a RESP was expected"),
        };
        assert_eq!(
            hs.finish(&P, &resp[..], &InitiatorPsk::Join(&wrong_psk))
                .err(),
            Some(Dropped::Crypto)
        );
        assert!(hs.finish(&P, &resp[..], &InitiatorPsk::Join(&psk)).is_ok());
    }
}
