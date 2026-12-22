//! The negative vectors of `spec/vectors/n-negatives.json` that the handshake code can
//! express, with the reference's bytes where it records them. Each must be dropped with
//! no reply and no change, and the real message must still work afterwards.
//!
//! Not here: the vectors about the duplicate filter and the budgets (N7 to N11, N9b to
//! N9g, N20b to N20f), which need the real gate; the transport ones (N24 to N27), which
//! are in `tests/lane.rs`; and those about sessions and the pair key.

mod common;

use common::{Json, at_step, same, vector};
use k5p::handshake::*;
use k5p::keys::{Secret, cookie, mac1_key};
use k5p::responder::*;
use k5p::wire::*;
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];
const S_I: [u8; 32] = [0x01; 32];
const S_R: [u8; 32] = [0x02; 32];
const INDEX_I: u32 = u32::from_le_bytes([0x0A, 0x0B, 0x0C, 0x0D]);

fn source() -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[192, 0, 2, 1]);
    Source { addr, port: 51820 }
}

struct Roster {
    peer: [u8; 16],
}

impl Directory for Roster {
    fn lists(&self, _suite: Suite) -> bool {
        true
    }

    fn member(&self, s_i: &[u8; 32], _source: &Source) -> Option<([u8; 16], Admit)> {
        (s_i == &P.dh_public(&S_I)).then_some((self.peer, Admit::Yes))
    }

    fn pair_key(&self, _peer: &[u8; 16], _id: &[u8; 8]) -> Option<Secret> {
        None
    }

    fn invite(&self, _invite_id: &[u8; 8], _s_i: &[u8; 32]) -> Option<Secret> {
        None
    }

    fn bind_invite(&mut self, _invite_id: &[u8; 8], _s_i: &[u8; 32]) {}

    fn lanes(&self, _principal: &[u8; 16], offered: u8) -> u8 {
        offered.min(2)
    }

    fn roster(&self) -> (u64, [u8; 8]) {
        (7, [0x1A; 8])
    }
}

fn roster() -> Roster {
    let ids = vector("v01-restricted");
    Roster {
        peer: ids
            .get("identities")
            .get("initiator")
            .get("peer_id")
            .array(),
    }
}

/// A gate that counts how often it is asked, and can be put under load.
#[derive(Default)]
struct Counting {
    under_load: bool,
    asked: u32,
}

impl Gate for Counting {
    fn before(&mut self, facts: &InitFacts, _now_ms: u64) -> Before {
        self.asked += 1;
        if self.under_load && !facts.mac2_ok {
            Before::CookieReply
        } else {
            Before::Open { repeat: false }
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

fn responder() -> Responder {
    Responder::new(
        NETWORK,
        StaticKey::new(&P, Zeroizing::new(S_R)),
        Zeroizing::new([0x12; 32]),
        Zeroizing::new([0x13; 32]),
        0,
    )
}

fn random() -> ResponderRandom {
    ResponderRandom {
        resp: RespRandom {
            sender_index: u32::from_le_bytes([0x0E, 0x0F, 0x10, 0x11]),
            e_r: Zeroizing::new([0x04; 32]),
            kem_randomness: Zeroizing::new([0x08; 32]),
        },
        cookie_nonce: [0x14; 24],
    }
}

/// V1's initiator, suite 2: the suite the negative vectors use.
fn initiator() -> InitiatorHandshake {
    InitiatorHandshake::start(
        &P,
        Suite::ChaChaPoly,
        &NETWORK,
        Zeroizing::new(S_I),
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
            sender_index: INDEX_I,
            e_i: Zeroizing::new([0x03; 32]),
            kem_seed: Zeroizing::new([0x05; 64]),
        },
    )
    .expect("an INIT")
}

fn observed(id: &str) -> Json {
    let file = vector("n-negatives");
    file.get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == id)
        .unwrap_or_else(|| panic!("no vector {id}"))
        .get("observed")
        .clone()
}

fn on_init(r: &mut Responder, datagram: &[u8], gate: &mut Counting) -> Result<InitAnswer, Dropped> {
    r.on_init(
        &P,
        &Arrival::new(datagram, source(), 0),
        random(),
        &roster(),
        gate,
    )
}

/// The real RESP to V1's INIT, from a fresh responder.
fn real_resp(hs: &InitiatorHandshake) -> Vec<u8> {
    match on_init(&mut responder(), hs.init(), &mut Counting::default()).expect("answered") {
        InitAnswer::Resp(r) => r.to_vec(),
        InitAnswer::CookieReply(_) => panic!("a RESP was expected"),
    }
}

/// An INIT's `mac1` put right after its bytes were changed.
fn fix_init_mac1(init: &mut [u8]) {
    let mac = P
        .mac(&mac1_key(&P, &P.dh_public(&S_R)), &[&init[..1368]])
        .expect("ok");
    init[1368..1384].copy_from_slice(&mac);
}

#[test]
fn n1_a_wrong_mac1_is_dropped_everywhere() {
    let o = observed("N1");
    let bytes = o.get("bytes");
    // INIT: dropped at step 2, before the gate is asked.
    let mut r = responder();
    let mut gate = Counting::default();
    assert_eq!(
        on_init(&mut r, &bytes.get("INIT").bytes(), &mut gate).err(),
        Some(Dropped::Crypto)
    );
    assert_eq!(gate.asked, 0);
    // Cookie request.
    let req = bytes.get("cookie request").bytes();
    assert_eq!(
        r.on_cookie_request(&P, &Arrival::new(&req, source(), 0), &[0x14; 24])
            .err(),
        Some(Dropped::Crypto)
    );
    // RESP: one MAC, and the handshake still waits; the real RESP is then accepted.
    let hs = initiator();
    let forged = bytes.get("RESP").bytes();
    assert_eq!(
        hs.check_resp(&P, &Resp::parse(&forged).expect("well formed"))
            .err(),
        Some(Dropped::Crypto)
    );
    assert_eq!(
        hs.finish(&P, &forged, &InitiatorPsk::None).err(),
        Some(Dropped::Crypto)
    );
    assert!(hs.finish(&P, &real_resp(&hs), &InitiatorPsk::None).is_ok());
}

#[test]
fn n2_a_cookie_of_another_port_or_address_does_not_verify() {
    let o = observed("N2");
    let bytes = o.get("bytes");
    let mut other_addr = source().addr;
    other_addr[15] = 2;
    same(
        "the cookie of port 51821",
        &cookie(&P, &[0x13; 32], &source().addr, 51821).expect("ok"),
        bytes.get("cookie of port 51821"),
    );
    same(
        "the cookie of 192.0.2.2",
        &cookie(&P, &[0x13; 32], &other_addr, 51820).expect("ok"),
        bytes.get("cookie of 192.0.2.2"),
    );
    let mut r = responder();
    let mut gate = Counting {
        under_load: true,
        asked: 0,
    };
    let wrong_port = bytes.get("INIT with the port-51821 cookie").bytes();
    assert!(matches!(
        on_init(&mut r, &wrong_port, &mut gate),
        Ok(InitAnswer::CookieReply(_))
    ));
    let mut hs = initiator();
    hs.set_cookie(
        &P,
        &cookie(&P, &[0x13; 32], &other_addr, 51820).expect("ok"),
    )
    .expect("ok");
    assert!(matches!(
        on_init(&mut r, hs.init(), &mut gate),
        Ok(InitAnswer::CookieReply(_))
    ));
    // With the cookie of its own address and port it is answered.
    hs.set_cookie(
        &P,
        &cookie(&P, &[0x13; 32], &source().addr, 51820).expect("ok"),
    )
    .expect("ok");
    assert!(matches!(
        on_init(&mut r, hs.init(), &mut gate),
        Ok(InitAnswer::Resp(_))
    ));
}

#[test]
fn n3_low_order_points_are_dropped() {
    let o = observed("N3");
    let hs = initiator();
    let resp = real_resp(&hs);
    for point in o.get("low_order_points").list() {
        let point: [u8; 32] = point.array();
        // As E_i, with mac1 put right: dropped at step 5, after the gate was asked.
        let mut init = hs.init().to_vec();
        init[8..40].copy_from_slice(&point);
        fix_init_mac1(&mut init);
        let mut gate = Counting::default();
        assert_eq!(
            on_init(&mut responder(), &init, &mut gate).err(),
            Some(Dropped::Crypto)
        );
        assert_eq!(gate.asked, 1);
        // As E_r, with RESP's mac1 put right.
        let mut forged = resp.clone();
        forged[12..44].copy_from_slice(&point);
        let mac = P.mac(hs.rmk(), &[&forged[..1340]]).expect("ok");
        forged[1340..1356].copy_from_slice(&mac);
        assert!(
            hs.check_resp(&P, &Resp::parse(&forged).expect("well formed"))
                .is_ok(),
            "its mac1 is right"
        );
        assert_eq!(
            hs.finish(&P, &forged, &InitiatorPsk::None).err(),
            Some(Dropped::Crypto)
        );
    }
    assert!(hs.finish(&P, &resp, &InitiatorPsk::None).is_ok());
}

#[test]
fn n4_an_encapsulation_key_with_a_coefficient_out_of_range_is_dropped() {
    let o = observed("N4");
    let init = o.get("INIT").bytes();
    let mut r = responder();
    let mut gate = Counting::default();
    assert_eq!(
        on_init(&mut r, &init, &mut gate).err(),
        Some(Dropped::Crypto)
    );
    assert_eq!(gate.asked, 1, "its mac1 is right: it fails at step 5");
    // Nothing was consumed: the real INIT gets biscuit number 1.
    let hs = initiator();
    let InitAnswer::Resp(resp) = on_init(&mut r, hs.init(), &mut gate).expect("answered") else {
        panic!("a RESP was expected");
    };
    let done = hs
        .finish(&P, &resp[..], &InitiatorPsk::None)
        .expect("accepted");
    assert_eq!(done.conf[16..24], 1u64.to_le_bytes());
}

#[test]
fn n13_a_conf_with_a_bad_tag_or_another_suite_creates_nothing() {
    let o = observed("N13");
    let mut r = responder();
    let hs = initiator();
    let InitAnswer::Resp(resp) =
        on_init(&mut r, hs.init(), &mut Counting::default()).expect("answered")
    else {
        panic!("a RESP was expected");
    };
    let done = hs
        .finish(&P, &resp[..], &InitiatorPsk::None)
        .expect("accepted");
    let mut d = roster();
    let bad_tag = o.get("bytes").get("bad tag").bytes();
    assert_eq!(bad_tag.len(), done.conf.len());
    assert_ne!(bad_tag[..], done.conf[..]);
    assert_eq!(
        r.on_conf(&P, &Arrival::new(&bad_tag, source(), 0), &mut d, |_| false)
            .err(),
        Some(Dropped::Crypto)
    );
    let other_suite = o.get("bytes").get("other suite").bytes();
    assert!(
        r.on_conf(&P, &Arrival::new(&other_suite, source(), 0), &mut d, |_| {
            false
        })
        .is_err()
    );
    // Neither used the biscuit: the real CONF still creates the session.
    assert!(matches!(
        r.on_conf(&P, &Arrival::new(&done.conf, source(), 0), &mut d, |_| {
            false
        }),
        Ok(ConfOutcome::Created(_))
    ));
}

/// V1's INIT (with or without `mac2`) cut into `total` fragments MACed under the cookie.
fn init_fragments(hs: &InitiatorHandshake, total: u8) -> Vec<Vec<u8>> {
    let c = cookie(&P, &[0x13; 32], &source().addr, 51820).expect("ok");
    (0..total)
        .map(|index| {
            let mut f =
                build_fragment(FragmentOf::Init, total, index, INDEX_I, 0, hs.init()).expect("ok");
            let covered = f.len() - 16;
            let mac = P.mac(&c, &[&f[..covered]]).expect("ok");
            f[covered..].copy_from_slice(&mac);
            f
        })
        .collect()
}

fn on_fragment(r: &mut Responder, f: &[u8]) -> Result<Vec<Vec<u8>>, Dropped> {
    r.on_init_fragment(
        &P,
        &Arrival::new(f, source(), 0),
        random(),
        &roster(),
        &mut Counting::default(),
    )
}

#[test]
fn n19_malformed_or_forged_init_fragments_are_dropped() {
    let mut hs = initiator();
    hs.set_cookie(
        &P,
        &cookie(&P, &[0x13; 32], &source().addr, 51820).expect("ok"),
    )
    .expect("ok");
    let good = init_fragments(&hs, 2);
    let mut r = responder();
    // The case is words only: for each fragment it records the step at which the
    // reference dropped it. This crate's drop must be of that step's kind.
    let o = observed("N19");
    // A bad fmac: step 2.
    let mut f = good[0].clone();
    let last = f.len() - 1;
    f[last] ^= 1;
    let got = on_fragment(&mut r, &f).err();
    assert_eq!(got, Some(Dropped::Crypto));
    at_step("N19, a bad fmac", o.get("bad fmac"), got);
    // One byte short; total 1 or 5; index >= total: step 1.
    let short = &good[0][..good[0].len() - 1];
    let got = on_fragment(&mut r, short).err();
    assert!(matches!(got, Some(Dropped::Wire(_))));
    at_step("N19, one byte short", o.get("one byte short"), got);
    for (total, index, key) in [
        (1u8, 0u8, "total 1"),
        (5, 0, "total 5"),
        (2, 2, "index 2 of total 2"),
    ] {
        let mut f = good[0].clone();
        f[3] = (index << 4) | total;
        let got = on_fragment(&mut r, &f).err();
        assert!(
            matches!(got, Some(Dropped::Wire(_))),
            "total {total}, index {index}"
        );
        at_step(&format!("N19, {key}"), o.get(key), got);
    }
    // None of them left anything behind: the real two fragments join and are answered.
    assert_eq!(
        on_fragment(&mut r, &good[0]).expect("kept"),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(on_fragment(&mut r, &good[1]).expect("joined").len(), 2);
}

#[test]
fn n22_a_joined_init_with_a_wrong_mac2_is_dropped() {
    // The fragments are valid; the INIT inside them has no mac2.
    let hs = initiator();
    let fragments = init_fragments(&hs, 3);
    let mut r = responder();
    assert_eq!(on_fragment(&mut r, &fragments[0]).expect("kept").len(), 0);
    assert_eq!(on_fragment(&mut r, &fragments[1]).expect("kept").len(), 0);
    let got = on_fragment(&mut r, &fragments[2]).err();
    assert_eq!(got, Some(Dropped::Crypto));
    // The record (words only): dropped at §4.8 step 6, the joined INIT's mac2.
    at_step("N22", observed("N22").get("step"), got);
}

#[test]
fn n33_datagrams_of_absurd_sizes_are_dropped_without_a_panic() {
    let mut r = responder();
    let mut d = roster();
    let mut huge = vec![0u8; 65_507];
    huge[0] = 1;
    // The record (words only) names where each is dropped: "4/len" for the empty and the
    // 15-byte datagram, "4.1/1" for 65,507 bytes of type INIT.
    let o = observed("N33");
    for (datagram, key) in [
        (&[][..], "empty"),
        (&[0u8; 15][..], "15 bytes"),
        (&huge[..], "65,507 bytes, type INIT"),
    ] {
        let a = Arrival::new(datagram, source(), 0);
        let got = r
            .on_init(&P, &a, random(), &d, &mut Counting::default())
            .err();
        assert!(matches!(got, Some(Dropped::Wire(_))));
        at_step(&format!("N33, {key}"), o.get(key), got);
        assert!(matches!(
            r.on_init_fragment(&P, &a, random(), &d, &mut Counting::default())
                .err(),
            Some(Dropped::Wire(_))
        ));
        assert!(matches!(
            r.on_cookie_request(&P, &a, &[0x14; 24]).err(),
            Some(Dropped::Wire(_))
        ));
        assert!(matches!(
            r.on_conf(&P, &a, &mut d, |_| false).err(),
            Some(Dropped::Wire(_))
        ));
        assert!(Transport::parse(datagram).is_err());
        assert!(
            initiator()
                .finish(&P, datagram, &InitiatorPsk::None)
                .is_err()
        );
    }
}

/// The RESP to V1's INIT with payload 2 or the biscuit's kind replaced.
#[cfg(feature = "test-hooks")]
fn tampered_resp(
    hs: &InitiatorHandshake,
    payload2: Option<[u8; 24]>,
    biscuit_kind: Option<u8>,
) -> Vec<u8> {
    let init = Init::parse(hs.init()).expect("parses");
    let opened = open_init(&P, &NETWORK, &S_R, &init).expect("opens");
    let choice = RespChoice {
        kind: PrincipalKind::Member,
        principal: roster().peer,
        psk: None,
        lanes_agreed: 2,
        roster_epoch: 7,
        roster_head: [0x1A; 8],
        bk: &[0x12; 32],
        biscuit_no: 1,
        previous_static: false,
        submitted_static: false,
        behind_on_roster: false,
    };
    k5p::test_hooks::answer_init_tampered(
        &P,
        opened,
        &choice,
        random().resp,
        payload2,
        biscuit_kind,
    )
    .expect("sealed")
    .to_vec()
}

/// N6: a non-zero reserved bit or byte in each message. The names are the reference's;
/// if it gains a case, this test fails until the case is covered.
///
/// The four cases inside a sealed field (payload 1, payload 2, the biscuit) need bytes
/// no honest sender seals. With the `test-hooks` feature they are sealed for real and go
/// through the receiving code, as the reference's did; without it (the default build,
/// which has no such hook) they are checked at the decoder that code calls. The gate
/// runs this test both ways.
#[test]
fn n6_every_reserved_bit_and_byte_is_refused() {
    let hs = initiator();
    let resp = real_resp(&hs);
    let done = hs.finish(&P, &resp, &InitiatorPsk::None).expect("accepted");
    let mut covered: Vec<&str> = Vec::new();
    let mut case = |name: &'static str, refused: bool| {
        assert!(refused, "{name}");
        covered.push(name);
    };

    let wire_drop = |r: Option<Dropped>| matches!(r, Some(Dropped::Wire(_)));
    let mut init = hs.init().to_vec();
    init[3] = 1;
    case(
        "INIT header flags = 1",
        wire_drop(on_init(&mut responder(), &init, &mut Counting::default()).err()),
    );
    let mut init = hs.init().to_vec();
    init[1] = 2;
    case(
        "INIT version = 2",
        wire_drop(on_init(&mut responder(), &init, &mut Counting::default()).err()),
    );

    let payload1 = Payload1 {
        roster_epoch: 7,
        roster_head: [0x1A; 8],
        pair_key_id: [0; 8],
        lanes_offered: 2,
        join: false,
        invite_id: [0; 8],
    };
    let mut p1_reserved = payload1.encode();
    p1_reserved[63] = 1;
    let mut p1_flags = payload1.encode();
    p1_flags[25] |= 2;
    for (name, raw) in [
        ("payload1 reserved byte 63 = 1", p1_reserved),
        ("payload1 flags bit 1", p1_flags),
    ] {
        #[cfg(feature = "test-hooks")]
        let refused = {
            let ends = k5p::test_hooks::Ends {
                suite: Suite::ChaChaPoly,
                network_id: &NETWORK,
                s_i: Zeroizing::new(S_I),
                s_r_pub: &P.dh_public(&S_R),
            };
            let random = InitRandom {
                sender_index: INDEX_I,
                e_i: Zeroizing::new([0x03; 32]),
                kem_seed: Zeroizing::new([0x05; 64]),
            };
            let bad = k5p::test_hooks::init_with_payload1(&P, ends, payload1, raw, random)
                .expect("sealed");
            let mut gate = Counting::default();
            let dropped = on_init(&mut responder(), bad.init(), &mut gate).err();
            // Its mac1 is right and it opens: it is refused at step 5, by the payload.
            gate.asked == 1 && dropped == Some(Dropped::Wire(WireError::Reserved))
        };
        #[cfg(not(feature = "test-hooks"))]
        let refused = Payload1::decode(&raw) == Err(WireError::Reserved);
        case(name, refused);
    }

    let mut bad = resp.clone();
    bad[3] |= 2;
    case(
        "RESP flags bit 1",
        wire_drop(hs.finish(&P, &bad, &InitiatorPsk::None).err()),
    );
    let mut bad = resp.clone();
    bad[1356] = 1;
    case(
        "RESP mac2 not zero",
        wire_drop(hs.finish(&P, &bad, &InitiatorPsk::None).err()),
    );

    let mut p2 = done.payload2.encode();
    p2[17] = 1;
    #[cfg(feature = "test-hooks")]
    let refused = {
        let bad = tampered_resp(&hs, Some(p2), None);
        hs.finish(&P, &bad, &InitiatorPsk::None).err() == Some(Dropped::Wire(WireError::Reserved))
    };
    #[cfg(not(feature = "test-hooks"))]
    let refused = Payload2::decode(&p2, 2) == Err(WireError::Reserved);
    case("payload2 reserved byte = 1", refused);

    let mut req = build_cookie_request(INDEX_I);
    let mac1 = P
        .mac(&mac1_key(&P, &P.dh_public(&S_R)), &[&req[..48]])
        .expect("ok");
    set_cookie_request_mac1(&mut req, &mac1);
    let good_reply = responder()
        .on_cookie_request(&P, &Arrival::new(&req, source(), 0), &[0x14; 24])
        .expect("answered");
    let mut bad = req;
    bad[2] = 1;
    case(
        "cookie request reserved byte = 1",
        wire_drop(
            responder()
                .on_cookie_request(&P, &Arrival::new(&bad, source(), 0), &[0x14; 24])
                .err(),
        ),
    );
    let mut bad = good_reply;
    bad[1] = 1;
    case(
        "cookie reply reserved byte = 1",
        CookieReply::parse(&bad).err() == Some(WireError::Reserved),
    );

    let header = TransportHeader {
        class: Class::Ip,
        probe: false,
        lane: 0,
        phase: 0,
        receiver_index: 1,
        counter: 1,
    };
    let mut packet = header.encode().to_vec();
    packet.extend_from_slice(&[0u8; 16]);
    packet[1] |= 8;
    case(
        "transport flags bit 3",
        Transport::parse(&packet).err() == Some(WireError::Reserved),
    );

    let mut conf = done.conf;
    conf[2] = 1;
    let mut r = responder();
    on_init(&mut r, hs.init(), &mut Counting::default()).expect("answered");
    case(
        "CONF lane = 1",
        wire_drop(
            r.on_conf(&P, &Arrival::new(&conf, source(), 0), &mut roster(), |_| {
                false
            })
            .err(),
        ),
    );

    #[cfg(feature = "test-hooks")]
    let refused = {
        // A RESP whose biscuit says kind 2, sealed with the right key. The initiator
        // can't see inside it and sends it back; the responder refuses the CONF.
        let bad = tampered_resp(&hs, None, Some(2));
        let conf = hs
            .finish(&P, &bad, &InitiatorPsk::None)
            .expect("the initiator accepts it")
            .conf;
        let mut r = responder();
        on_init(&mut r, hs.init(), &mut Counting::default()).expect("answered");
        matches!(
            r.on_conf(&P, &Arrival::new(&conf, source(), 0), &mut roster(), |_| {
                false
            })
            .err(),
            Some(Dropped::Wire(_))
        )
    };
    #[cfg(not(feature = "test-hooks"))]
    let refused = {
        let opened = open_conf(&P, &[0x12; 32], &done.conf).expect("opens");
        let mut biscuit = opened.biscuit.encode();
        biscuit[0] = 2;
        BiscuitPlain::decode(&biscuit).is_err()
    };
    case("biscuit kind = 2 (sealed with the right bk)", refused);

    let mut frame = vec![0u8; 16];
    frame[..4].copy_from_slice(&CONTROL_MARKER);
    frame[4] = 0x10;
    frame[10] = 1;
    assert!(
        ControlFrame::parse(&frame).is_ok(),
        "the frame is otherwise well formed"
    );
    frame[5] = 1;
    case(
        "control frame reserved byte = 1",
        ControlFrame::parse(&frame).err() == Some(WireError::Reserved),
    );

    let o = observed("N6");
    let Json::Object(theirs) = &o else {
        panic!("N6's record is an object");
    };
    let theirs: Vec<&str> = theirs.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        covered, theirs,
        "the cases covered, against the reference's list"
    );
}

/// N5c, with the reference's bytes: an INIT, valid in every other way, whose `S_i` is the
/// responder's own static key. It is made with the responder's own secret and set 1's
/// other inputs; this crate builds the same bytes, and the responder drops it at step 6,
/// for its current key and, during a rotation, for its previous one.
#[test]
fn n5c_an_init_carrying_the_responders_own_static_key() {
    let o = observed("N5c");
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
            sender_index: INDEX_I,
            e_i: Zeroizing::new([0x03; 32]),
            kem_seed: Zeroizing::new([0x05; 64]),
        },
    )
    .expect("an INIT");
    same("the INIT", own.init(), o.get("INIT"));
    let theirs = o.get("INIT").bytes();
    // Dropped at step 6: its mac1 is right, the gate is asked once before the public-key
    // work, and never about a principal (the test gate would answer; nothing is sent).
    assert_eq!(o.get("own_current_key").text(), "4.1/6");
    let mut r = responder();
    let mut gate = Counting::default();
    assert_eq!(
        on_init(&mut r, &theirs, &mut gate).err(),
        Some(Dropped::Rule)
    );
    assert_eq!(gate.asked, 1);
    // During a rotation the previous key is this machine's own too.
    assert_eq!(o.get("own_previous_key").text(), "4.1/6");
    r.rotate_static(StaticKey::new(&P, Zeroizing::new([0x29; 32])));
    assert_eq!(
        on_init(&mut r, &theirs, &mut gate).err(),
        Some(Dropped::Rule)
    );
    // Nothing was consumed: a real member's INIT still gets biscuit number 1.
    let hs = initiator();
    let InitAnswer::Resp(resp) = on_init(&mut r, hs.init(), &mut gate).expect("answered") else {
        panic!("a RESP was expected");
    };
    let done = hs
        .finish(&P, &resp[..], &InitiatorPsk::None)
        .expect("accepted");
    assert_eq!(done.conf[16..24], 1u64.to_le_bytes());
}
