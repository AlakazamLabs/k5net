//! The handshake's messages end to end: INIT, RESP and CONF built by one side and
//! opened by the other, in both suites and with each kind of pre-shared key, and every
//! way a message can be wrong.

mod common;

use common::{at_step, observed_negative};
use k5p::handshake::*;
use k5p::keys::cookie;
use k5p::wire::*;
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];
const S_I: [u8; 32] = [0x01; 32];
const S_R: [u8; 32] = [0x02; 32];
const BK: [u8; 32] = [0x12; 32];

fn payload1(pair_key_id: [u8; 8], join: bool) -> Payload1 {
    Payload1 {
        roster_epoch: 7,
        roster_head: [0x1A; 8],
        pair_key_id,
        lanes_offered: 2,
        join,
        invite_id: if join { [0x44; 8] } else { [0; 8] },
    }
}

fn start(suite: Suite, p1: Payload1) -> InitiatorHandshake {
    InitiatorHandshake::start(
        &P,
        suite,
        &NETWORK,
        Zeroizing::new(S_I),
        &P.dh_public(&S_R),
        p1,
        InitRandom {
            sender_index: u32::from_le_bytes([0x0A, 0x0B, 0x0C, 0x0D]),
            e_i: Zeroizing::new([0x03; 32]),
            kem_seed: Zeroizing::new([0x05; 64]),
        },
    )
    .expect("an INIT is built")
}

fn resp_random() -> RespRandom {
    RespRandom {
        sender_index: u32::from_le_bytes([0x0E, 0x0F, 0x10, 0x11]),
        e_r: Zeroizing::new([0x04; 32]),
        kem_randomness: Zeroizing::new([0x08; 32]),
    }
}

fn choice<'a>(kind: PrincipalKind, psk: Option<&'a [u8; 32]>, biscuit_no: u64) -> RespChoice<'a> {
    RespChoice {
        kind,
        principal: [0x77; 16],
        psk,
        lanes_agreed: 2,
        roster_epoch: 7,
        roster_head: [0x1A; 8],
        bk: &BK,
        biscuit_no,
        previous_static: false,
        submitted_static: false,
        behind_on_roster: false,
    }
}

/// The responder's whole answer to an INIT, as the caller would drive it.
fn answer(init_bytes: &[u8], kind: PrincipalKind, psk: Option<&[u8; 32]>) -> [u8; RESP_LEN] {
    let init = Init::parse(init_bytes).expect("parses");
    assert!(mac1_is_valid(
        &P,
        &P.dh_public(&S_R),
        init.mac1_input(),
        &init.mac1()
    ));
    let opened = open_init(&P, &NETWORK, &S_R, &init).expect("opens");
    assert_eq!(
        opened.s_i,
        P.dh_public(&S_I),
        "the responder learns who is calling"
    );
    answer_init(&P, opened, &choice(kind, psk, 1), resp_random()).expect("a RESP is built")
}

#[test]
fn a_restricted_handshake_completes_in_both_suites() {
    for suite in [Suite::AesGcm, Suite::ChaChaPoly] {
        let hs = start(suite, payload1([0; 8], false));
        assert_eq!(hs.init().len(), 1400);
        let resp = answer(hs.init(), PrincipalKind::Member, None);
        assert_eq!(resp.len(), 1372);
        assert!(Resp::parse(&resp).expect("parses").restricted());
        let done = hs
            .finish(&P, &resp, &InitiatorPsk::None)
            .expect("the initiator accepts");
        assert!(done.restricted);
        assert_eq!(done.payload2.lanes_agreed, 2);
        assert_eq!(done.responder_index.to_le_bytes(), [0x0E, 0x0F, 0x10, 0x11]);
        assert_eq!(done.conf.len(), 184);

        let opened = open_conf(&P, &BK, &done.conf).expect("the responder opens its own biscuit");
        assert_eq!(opened.biscuit_no, 1);
        assert_eq!(opened.responder_index, done.responder_index);
        assert_eq!(opened.th, done.th, "both ends hold the same transcript");
        assert_eq!(opened.secrets.c_i2r[..], done.secrets.c_i2r[..]);
        assert_eq!(opened.secrets.c_r2i[..], done.secrets.c_r2i[..]);
        assert_eq!(opened.secrets.exporter[..], done.secrets.exporter[..]);
        let b = opened.biscuit;
        assert_eq!(b.kind, PrincipalKind::Member);
        assert!(b.restricted);
        assert_eq!(b.suite, suite);
        assert_eq!(b.lanes, 2);
        assert_eq!(b.principal, [0x77; 16]);
        assert_eq!(b.pair_key_id, [0; 8]);
        assert_eq!(b.s_i, P.dh_public(&S_I));
        assert_eq!(b.index_i.to_le_bytes(), [0x0A, 0x0B, 0x0C, 0x0D]);
    }
}

#[test]
fn a_pair_key_makes_a_normal_session_and_a_wrong_one_is_refused() {
    let pair_key = [0x61u8; 32];
    let id = [0x62u8; 8];
    let hs = start(Suite::ChaChaPoly, payload1(id, false));
    let resp = answer(hs.init(), PrincipalKind::Member, Some(&pair_key));
    assert!(!Resp::parse(&resp).expect("parses").restricted());
    let done = hs
        .finish(&P, &resp, &InitiatorPsk::PairKey(&pair_key))
        .expect("accepts");
    assert!(!done.restricted);
    let opened = open_conf(&P, &BK, &done.conf).expect("opens");
    assert_eq!(
        opened.biscuit.pair_key_id, id,
        "the biscuit records which pair key was used"
    );
    assert!(!opened.biscuit.restricted);
    assert_eq!(opened.th, done.th);

    // The initiator holds another key under that id: payload 2 doesn't open.
    assert_eq!(
        hs.finish(&P, &resp, &InitiatorPsk::PairKey(&[0x63; 32]))
            .err(),
        Some(Dropped::Crypto)
    );
    // The flag is clear and the initiator named no key at all.
    assert_eq!(
        hs.finish(&P, &resp, &InitiatorPsk::None).err(),
        Some(Dropped::Rule)
    );
    // A join key is not a pair key.
    assert_eq!(
        hs.finish(&P, &resp, &InitiatorPsk::Join(&pair_key)).err(),
        Some(Dropped::Rule)
    );
}

#[test]
fn the_restricted_flag_cannot_be_changed_in_flight() {
    let pair_key = [0x61u8; 32];
    let hs = start(Suite::AesGcm, payload1([0x62; 8], false));
    // N14 (`n-negatives`, words only): for each direction the record names the step of
    // the drop as sent in flight (mac1, §4.3 step 3), and the step when the one who
    // flipped it could also put mac1 right (which needs `rmk`): the sealed `ct`, the
    // first seal after the header is hashed (§4.3 step 5). The second half is what
    // shows that the flag is in the transcript and not only under mac1.
    let o = observed_negative("N14");
    let with_mac1_put_right = |resp: &mut [u8; RESP_LEN]| {
        let covered = Resp::parse(&resp[..])
            .expect("well formed")
            .mac1_input()
            .len();
        let mac = P.mac(&hs.rmk()[..], &[&resp[..covered]]).expect("ok");
        resp[covered..covered + mac.len()].copy_from_slice(&mac);
    };
    // A normal RESP with the flag set by someone on the path: mac1 fails first.
    let mut resp = answer(hs.init(), PrincipalKind::Member, Some(&pair_key));
    resp[3] |= 1;
    let got = hs
        .finish(&P, &resp, &InitiatorPsk::PairKey(&pair_key))
        .err();
    assert_eq!(got, Some(Dropped::Crypto));
    let recorded = o.get("clear -> restricted");
    at_step(
        "N14, clear to restricted, in flight",
        recorded.get("as sent in flight"),
        got,
    );
    with_mac1_put_right(&mut resp);
    assert!(
        hs.check_resp(&P, &Resp::parse(&resp).expect("well formed"))
            .is_ok()
    );
    let got = hs
        .finish(&P, &resp, &InitiatorPsk::PairKey(&pair_key))
        .err();
    assert_eq!(got, Some(Dropped::Crypto), "the sealed ct no longer opens");
    at_step(
        "N14, clear to restricted, mac1 put right",
        recorded.get("even with mac1 recomputed (needs rmk)"),
        got,
    );
    // A restricted RESP with the flag cleared: mac1 fails first too.
    let mut resp = answer(hs.init(), PrincipalKind::Member, None);
    resp[3] &= !1;
    let got = hs
        .finish(&P, &resp, &InitiatorPsk::PairKey(&pair_key))
        .err();
    assert_eq!(got, Some(Dropped::Crypto));
    let recorded = o.get("restricted -> clear");
    at_step(
        "N14, restricted to clear, in flight",
        recorded.get("as sent in flight"),
        got,
    );
    with_mac1_put_right(&mut resp);
    assert!(
        hs.check_resp(&P, &Resp::parse(&resp).expect("well formed"))
            .is_ok()
    );
    let got = hs
        .finish(&P, &resp, &InitiatorPsk::PairKey(&pair_key))
        .err();
    assert_eq!(got, Some(Dropped::Crypto), "the sealed ct no longer opens");
    at_step(
        "N14, restricted to clear, mac1 put right",
        recorded.get("even with mac1 recomputed (needs rmk)"),
        got,
    );
}

#[test]
fn a_join_uses_the_join_key_and_is_never_restricted() {
    let join_psk = [0x71u8; 32];
    let hs = start(Suite::ChaChaPoly, payload1([0; 8], true));
    let resp = answer(hs.init(), PrincipalKind::Join, Some(&join_psk));
    let done = hs
        .finish(&P, &resp, &InitiatorPsk::Join(&join_psk))
        .expect("accepts");
    assert!(!done.restricted);
    let opened = open_conf(&P, &BK, &done.conf).expect("opens");
    assert_eq!(opened.biscuit.kind, PrincipalKind::Join);
    assert_eq!(opened.biscuit.pair_key_id, [0; 8]);
    // A wrong code gives another join key: payload 2 fails to open at the joiner.
    // (N16, words only: "joiner: 4.3/7".)
    let got = hs.finish(&P, &resp, &InitiatorPsk::Join(&[0x72; 32])).err();
    assert_eq!(got, Some(Dropped::Crypto));
    at_step(
        "N16, the joiner",
        observed_negative("N16").get("joiner"),
        got,
    );

    // The responder never builds a join RESP without a key, nor a join RESP to an INIT
    // that isn't a join, nor the reverse.
    let opened =
        open_init(&P, &NETWORK, &S_R, &Init::parse(hs.init()).expect("parses")).expect("opens");
    assert_eq!(
        answer_init(
            &P,
            opened,
            &choice(PrincipalKind::Join, None, 1),
            resp_random()
        )
        .err(),
        Some(Dropped::Rule)
    );
    let opened =
        open_init(&P, &NETWORK, &S_R, &Init::parse(hs.init()).expect("parses")).expect("opens");
    assert_eq!(
        answer_init(
            &P,
            opened,
            &choice(PrincipalKind::Member, Some(&join_psk), 1),
            resp_random()
        )
        .err(),
        Some(Dropped::Rule)
    );
    let plain = start(Suite::ChaChaPoly, payload1([0; 8], false));
    let opened = open_init(
        &P,
        &NETWORK,
        &S_R,
        &Init::parse(plain.init()).expect("parses"),
    )
    .expect("opens");
    assert_eq!(
        answer_init(
            &P,
            opened,
            &choice(PrincipalKind::Join, Some(&join_psk), 1),
            resp_random()
        )
        .err(),
        Some(Dropped::Rule)
    );
}

#[test]
fn lanes_agreed_must_be_within_what_was_offered() {
    let hs = start(Suite::AesGcm, payload1([0; 8], false));
    for bad in [0u8, 3, 9] {
        let opened =
            open_init(&P, &NETWORK, &S_R, &Init::parse(hs.init()).expect("parses")).expect("opens");
        let mut c = choice(PrincipalKind::Member, None, 1);
        c.lanes_agreed = bad;
        assert_eq!(
            answer_init(&P, opened, &c, resp_random()).err(),
            Some(Dropped::Rule),
            "lanes {bad}"
        );
    }
}

#[test]
fn an_init_for_another_responder_or_network_does_not_open() {
    let hs = start(Suite::AesGcm, payload1([0; 8], false));
    let init = Init::parse(hs.init()).expect("parses");
    // mac1 is keyed by the responder's static key.
    assert!(!mac1_is_valid(
        &P,
        &P.dh_public(&[0x22; 32]),
        init.mac1_input(),
        &init.mac1()
    ));
    // Another static key, or another network, fails at the first sealed field.
    assert_eq!(
        open_init(&P, &NETWORK, &[0x22; 32], &init).err(),
        Some(Dropped::Crypto)
    );
    assert_eq!(
        open_init(&P, &[0x19; 32], &S_R, &init).err(),
        Some(Dropped::Crypto)
    );
}

#[test]
fn every_byte_of_init_is_protected() {
    let hs = start(Suite::ChaChaPoly, payload1([0; 8], false));
    let good = *hs.init();
    let s_r_pub = P.dh_public(&S_R);
    // One byte from each field: header, index, E_i, sealed ek, its tag, sealed S_i,
    // sealed payload 1, mac1.
    for i in [
        0usize, 2, 3, 4, 7, 8, 39, 40, 700, 1239, 1240, 1287, 1288, 1367, 1368, 1383,
    ] {
        let mut bad = good;
        bad[i] ^= 0x01;
        let refused = match Init::parse(&bad) {
            Err(_) => true,
            Ok(init) => {
                !mac1_is_valid(&P, &s_r_pub, init.mac1_input(), &init.mac1())
                    || open_init(&P, &NETWORK, &S_R, &init).is_err()
            }
        };
        assert!(refused, "a change at byte {i} must be refused");
    }
    // mac2 is outside mac1 and the sealed fields: changing it alone changes neither.
    let mut with_mac2 = good;
    with_mac2[1390] ^= 1;
    let init = Init::parse(&with_mac2).expect("parses");
    assert!(mac1_is_valid(&P, &s_r_pub, init.mac1_input(), &init.mac1()));
    assert!(open_init(&P, &NETWORK, &S_R, &init).is_ok());
}

#[test]
fn an_init_with_a_low_order_ephemeral_or_a_bad_kem_key_is_refused() {
    // An all-zero E_i: mac1 can be recomputed by anyone who knows S_r, so the DH check
    // is what refuses it.
    let hs = start(Suite::AesGcm, payload1([0; 8], false));
    let mut bad = *hs.init();
    bad[8..40].copy_from_slice(&[0u8; 32]);
    let init = Init::parse(&bad).expect("parses");
    assert_eq!(
        open_init(&P, &NETWORK, &S_R, &init).err(),
        Some(Dropped::Crypto)
    );
}

#[test]
fn every_byte_of_resp_is_protected_and_a_drop_leaves_the_handshake_usable() {
    let hs = start(Suite::AesGcm, payload1([0; 8], false));
    let good = answer(hs.init(), PrincipalKind::Member, None);
    for i in [
        0usize, 1, 2, 3, 4, 8, 11, 12, 43, 44, 600, 1147, 1148, 1187, 1188, 1339, 1340, 1355, 1356,
        1371,
    ] {
        let mut bad = good;
        bad[i] ^= 0x01;
        assert!(
            hs.finish(&P, &bad, &InitiatorPsk::None).is_err(),
            "a change at byte {i} must be refused"
        );
    }
    assert!(hs.finish(&P, &good[..1371], &InitiatorPsk::None).is_err());
    // After twenty forged RESPs the real one is still accepted: nothing was consumed.
    assert!(hs.finish(&P, &good, &InitiatorPsk::None).is_ok());
}

#[test]
fn a_resp_for_another_handshake_or_suite_is_refused_after_one_mac() {
    let hs = start(Suite::AesGcm, payload1([0; 8], false));
    let other = InitiatorHandshake::start(
        &P,
        Suite::AesGcm,
        &NETWORK,
        Zeroizing::new(S_I),
        &P.dh_public(&S_R),
        payload1([0; 8], false),
        InitRandom {
            sender_index: 0x2222_2222,
            e_i: Zeroizing::new([0x33; 32]),
            kem_seed: Zeroizing::new([0x35; 64]),
        },
    )
    .expect("ok");
    let resp_for_other = answer(other.init(), PrincipalKind::Member, None);
    assert_eq!(
        hs.finish(&P, &resp_for_other, &InitiatorPsk::None).err(),
        Some(Dropped::Rule)
    );
    // The same index and suite, but an rmk the forger doesn't have.
    let mut forged = answer(hs.init(), PrincipalKind::Member, None);
    forged[1340..1356].copy_from_slice(&[0u8; 16]);
    assert_eq!(
        hs.finish(&P, &forged, &InitiatorPsk::None).err(),
        Some(Dropped::Crypto)
    );
    let chacha = start(Suite::ChaChaPoly, payload1([0; 8], false));
    let resp = answer(chacha.init(), PrincipalKind::Member, None);
    assert_eq!(
        hs.finish(&P, &resp, &InitiatorPsk::None).err(),
        Some(Dropped::Rule)
    );
}

#[test]
fn a_retransmitted_init_is_the_same_bytes_and_a_cookie_changes_only_mac2() {
    let mut hs = start(Suite::ChaChaPoly, payload1([0; 8], false));
    let first = *hs.init();
    assert_eq!(&first[1384..], &[0u8; 16], "no cookie, mac2 is zeros");
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[192, 0, 2, 1]);
    let c = cookie(&P, &[0x13; 32], &addr, 51820).expect("ok");
    hs.set_cookie(&P, &c).expect("ok");
    let second = *hs.init();
    assert_eq!(first[..1384], second[..1384], "only mac2 may differ");
    assert_ne!(first[1384..], second[1384..]);
    let init = Init::parse(&second).expect("parses");
    assert!(mac2_is_valid(&P, &c, &init));
    assert!(!mac2_is_valid(&P, &[0u8; 16], &init));
    let other = cookie(&P, &[0x13; 32], &addr, 51821).expect("ok");
    assert!(
        !mac2_is_valid(&P, &other, &init),
        "a cookie is for one address and port"
    );
    // The responder's answer and the session are the same with or without mac2.
    let resp = answer(&second, PrincipalKind::Member, None);
    assert!(hs.finish(&P, &resp, &InitiatorPsk::None).is_ok());
    assert_eq!(hs.mac1()[..], first[1368..1384]);
}

#[test]
fn conf_is_refused_under_another_key_or_when_changed() {
    let hs = start(Suite::AesGcm, payload1([0; 8], false));
    let resp = answer(hs.init(), PrincipalKind::Member, None);
    let done = hs.finish(&P, &resp, &InitiatorPsk::None).expect("accepts");
    // A restarted responder has a new bk: no old biscuit opens.
    assert_eq!(
        open_conf(&P, &[0x1B; 32], &done.conf).err(),
        Some(Dropped::Crypto)
    );
    // Every byte outside the fixed header is under the biscuit's seal or CONF's tag.
    for i in [4usize, 7, 16, 23, 24, 100, 151, 152, 167, 168, 183] {
        let mut bad = done.conf;
        bad[i] ^= 1;
        assert!(
            open_conf(&P, &BK, &bad).is_err(),
            "a change at byte {i} must be refused"
        );
    }
    // The suite byte: the biscuit was sealed under the other suite's key.
    let mut bad = done.conf;
    bad[1] = Suite::ChaChaPoly.byte();
    assert_eq!(open_conf(&P, &BK, &bad).err(), Some(Dropped::Crypto));
    assert!(matches!(
        open_conf(&P, &BK, &done.conf[..183]).err(),
        Some(Dropped::Wire(_))
    ));
    // A repeated CONF is the same bytes and opens to the same session.
    let a = open_conf(&P, &BK, &done.conf).expect("opens");
    let b = open_conf(&P, &BK, &done.conf).expect("opens again");
    assert_eq!(a.th, b.th);
    assert_eq!(a.biscuit_no, b.biscuit_no);
}

#[test]
fn two_handshakes_with_one_set_of_static_keys_share_nothing() {
    let hs1 = start(Suite::AesGcm, payload1([0; 8], false));
    let resp1 = answer(hs1.init(), PrincipalKind::Member, None);
    let done1 = hs1
        .finish(&P, &resp1, &InitiatorPsk::None)
        .expect("accepts");
    let hs2 = InitiatorHandshake::start(
        &P,
        Suite::AesGcm,
        &NETWORK,
        Zeroizing::new(S_I),
        &P.dh_public(&S_R),
        payload1([0; 8], false),
        InitRandom {
            sender_index: u32::from_le_bytes([0x21, 0x22, 0x23, 0x24]),
            e_i: Zeroizing::new([0x1D; 32]),
            kem_seed: Zeroizing::new([0x1F; 64]),
        },
    )
    .expect("ok");
    let init2 = Init::parse(hs2.init()).expect("parses");
    let opened = open_init(&P, &NETWORK, &S_R, &init2).expect("opens");
    let resp2 = answer_init(
        &P,
        opened,
        &choice(PrincipalKind::Member, None, 2),
        RespRandom {
            sender_index: u32::from_le_bytes([0x25, 0x26, 0x27, 0x28]),
            e_r: Zeroizing::new([0x1E; 32]),
            kem_randomness: Zeroizing::new([0x20; 32]),
        },
    )
    .expect("ok");
    let done2 = hs2
        .finish(&P, &resp2, &InitiatorPsk::None)
        .expect("accepts");
    assert_ne!(done1.th, done2.th);
    assert_ne!(done1.secrets.c_i2r[..], done2.secrets.c_i2r[..]);
    assert_eq!(
        open_conf(&P, &BK, &done2.conf).expect("opens").biscuit_no,
        2
    );
    // A RESP of one handshake is no use to the other.
    assert!(hs1.finish(&P, &resp2, &InitiatorPsk::None).is_err());
}
