//! The initiator's state machine (§9.1), driven against a responder built from the
//! handshake functions: timers, cookies, fragments, CONF and its resends, give-up and
//! back-off.

mod common;

use common::{at_step_named, observed_negative};
use k5p::handshake::*;
use k5p::initiator::*;
use k5p::keys::{cookie, cookie_seal_key, resp_fragment_key, resp_mac_key};
use k5p::responder::Source;
use k5p::wire::*;
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];
const S_I: [u8; 32] = [0x01; 32];
const S_R: [u8; 32] = [0x02; 32];
const BK: [u8; 32] = [0x12; 32];
const RK: [u8; 32] = [0x13; 32];

fn addr() -> [u8; 16] {
    let mut a = [0u8; 16];
    a[10..12].copy_from_slice(&[0xff, 0xff]);
    a[12..].copy_from_slice(&[192, 0, 2, 1]);
    a
}

fn the_cookie() -> [u8; 16] {
    cookie(&P, &RK, &addr(), 51820).expect("ok")
}

fn start_params() -> Start {
    Start {
        suite: Suite::ChaChaPoly,
        network_id: NETWORK,
        s_i: Zeroizing::new(S_I),
        payload1: Payload1 {
            roster_epoch: 7,
            roster_head: [0x1A; 8],
            pair_key_id: [0; 8],
            lanes_offered: 2,
            join: false,
            invite_id: [0; 8],
        },
        random: InitRandom {
            sender_index: u32::from_le_bytes([0x0A, 0x0B, 0x0C, 0x0D]),
            e_i: Zeroizing::new([0x03; 32]),
            kem_seed: Zeroizing::new([0x05; 64]),
        },
    }
}

fn machine() -> Initiator {
    Initiator::new(P.dh_public(&S_R))
}

/// The responder's RESP to a whole INIT.
fn resp_to(init_bytes: &[u8]) -> [u8; RESP_LEN] {
    let init = Init::parse(init_bytes).expect("parses");
    let opened = open_init(&P, &NETWORK, &S_R, &init).expect("opens");
    answer_init(
        &P,
        opened,
        &RespChoice {
            kind: PrincipalKind::Member,
            principal: [0x77; 16],
            psk: None,
            lanes_agreed: 2,
            roster_epoch: 7,
            roster_head: [0x1A; 8],
            bk: &BK,
            biscuit_no: 1,
            previous_static: false,
            submitted_static: false,
            behind_on_roster: false,
        },
        RespRandom {
            sender_index: u32::from_le_bytes([0x0E, 0x0F, 0x10, 0x11]),
            e_r: Zeroizing::new([0x04; 32]),
            kem_randomness: Zeroizing::new([0x08; 32]),
        },
    )
    .expect("a RESP")
}

/// The responder's cookie reply to a message with this index and `mac1`.
fn cookie_reply(receiver_index: u32, mac1: &[u8]) -> [u8; COOKIE_REPLY_LEN] {
    let key = cookie_seal_key(&P, &P.dh_public(&S_R));
    let nonce = [0x14; 24];
    let mut c = the_cookie();
    let tag = P.xaead_seal(&key, &nonce, mac1, &mut c);
    let mut sealed = [0u8; 32];
    sealed[..16].copy_from_slice(&c);
    sealed[16..].copy_from_slice(&tag);
    build_cookie_reply(receiver_index, &nonce, &sealed)
}

fn index() -> u32 {
    u32::from_le_bytes([0x0A, 0x0B, 0x0C, 0x0D])
}

#[test]
fn the_plain_path_init_resp_conf_established() {
    let mut m = machine();
    assert_eq!(m.state(), State::Idle);
    assert_eq!(m.next_deadline(), None);
    let step = m.start(&P, start_params(), 10_000).expect("starts");
    assert_eq!(step.send.len(), 1);
    assert_eq!(step.send[0].len(), 1400);
    assert_eq!(
        &step.send[0][1384..],
        &[0u8; 16],
        "no cookie is held: mac2 is zeros"
    );
    assert_eq!(m.state(), State::AwaitResp);
    assert_eq!(m.next_deadline(), Some(11_000));

    let resp = resp_to(&step.send[0]);
    let step = m
        .on_resp(&P, &resp, &InitiatorPsk::None, 10_050)
        .expect("accepted");
    assert_eq!(m.state(), State::AwaitAck);
    assert_eq!(step.send.len(), 1);
    assert_eq!(step.send[0].len(), 184);
    let Event::Keyed(done) = step.event else {
        panic!("a valid RESP gives the session's keys");
    };
    assert!(done.restricted);
    assert!(
        open_conf(&P, &BK, &step.send[0]).is_ok(),
        "the responder accepts the CONF"
    );
    assert_eq!(m.next_deadline(), Some(10_300));
    assert!(m.established());
    assert_eq!(m.state(), State::Idle);
    assert!(
        !m.established(),
        "only a machine in AwaitAck is waiting for that"
    );
}

#[test]
fn a_second_start_is_refused_while_one_is_outstanding() {
    let mut m = machine();
    m.start(&P, start_params(), 0).expect("starts");
    assert!(m.start(&P, start_params(), 1).is_err());
}

#[test]
fn init_is_resent_at_1_s_and_3_s_with_the_same_bytes_and_given_up_at_5_s() {
    let mut m = machine();
    let first = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    assert!(m.on_timer(&P, 999, 0).expect("ok").send.is_empty());
    let at_1 = m.on_timer(&P, 1_000, 0).expect("ok").send;
    assert_eq!(
        at_1.len(),
        2,
        "the INIT again, and a cookie request because no cookie is held"
    );
    assert_eq!(at_1[0], first, "a retransmitted INIT is the same bytes");
    assert_eq!(at_1[1].len(), 64);
    let req = CookieRequest::parse(&at_1[1]).expect("a cookie request");
    assert_eq!(req.sender_index(), index());
    assert!(mac1_is_valid(
        &P,
        &P.dh_public(&S_R),
        req.mac1_input(),
        &req.mac1()
    ));
    assert!(
        m.on_timer(&P, 1_001, 0).expect("ok").send.is_empty(),
        "once"
    );
    assert_eq!(m.next_deadline(), Some(3_000));
    let at_3 = m.on_timer(&P, 3_000, 0).expect("ok").send;
    assert_eq!(at_3, vec![first.clone()]);
    assert_eq!(m.next_deadline(), Some(5_000));
    assert!(m.on_timer(&P, 4_999, 0).expect("ok").send.is_empty());
    let step = m.on_timer(&P, 5_000, 0).expect("ok");
    assert!(matches!(step.event, Event::GaveUp));
    assert_eq!(m.state(), State::Idle);
    // A RESP that arrives after the give-up is for nothing.
    assert_eq!(
        m.on_resp(&P, &resp_to(&first), &InitiatorPsk::None, 5_001)
            .err(),
        Some(Dropped::Rule)
    );
}

#[test]
fn back_off_doubles_from_1_s_to_60_s_plus_up_to_a_quarter() {
    let mut m = machine();
    let mut now = 0u64;
    let mut waits = Vec::new();
    for _ in 0..9 {
        m.start(&P, start_params(), now).expect("starts");
        now += 5_000;
        m.on_timer(&P, now, 0).expect("ok");
        waits.push(m.not_before() - now);
        assert!(
            m.start(&P, start_params(), m.not_before() - 1).is_err(),
            "not before the back-off"
        );
        now = m.not_before();
    }
    assert_eq!(
        waits,
        [
            1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000
        ]
    );
    // The random part adds at most a quarter.
    let mut m = machine();
    m.start(&P, start_params(), 0).expect("starts");
    m.on_timer(&P, 5_000, 255).expect("ok");
    assert_eq!(m.not_before(), 5_000 + 1_000 + 250);
    // Success clears the back-off.
    let mut m = machine();
    m.start(&P, start_params(), 0).expect("starts");
    m.on_timer(&P, 5_000, 0).expect("ok");
    let init = m
        .start(&P, start_params(), 6_000)
        .expect("starts")
        .send
        .remove(0);
    m.on_resp(&P, &resp_to(&init), &InitiatorPsk::None, 6_010)
        .expect("accepted");
    assert!(m.established());
    assert_eq!(m.not_before(), 0);
}

#[test]
fn forged_resps_change_nothing_and_the_real_one_is_still_accepted() {
    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let real = resp_to(&init);
    for i in 0..200usize {
        let mut forged = real;
        forged[12 + (i % 1300)] ^= 0x55;
        assert!(m.on_resp(&P, &forged, &InitiatorPsk::None, 10).is_err());
        assert_eq!(m.state(), State::AwaitResp);
        assert_eq!(m.next_deadline(), Some(1_000), "timers are unchanged");
    }
    assert!(m.on_resp(&P, &real, &InitiatorPsk::None, 20).is_ok());
}

/// N15 and N36 (`n-negatives`, words and one counted number): "10,000 forged RESPs for
/// the live receiver_index (random E_r and mac1), then the real RESP". The record: each
/// dropped at §4.3 step 3 (one MAC each), and the real one accepted.
#[test]
fn n15_n36_ten_thousand_forged_resps_cost_one_mac_each_and_the_real_one_is_accepted() {
    let o = observed_negative("N15, N36");
    let forged = o.get("forged").text();
    let (count, step) = forged
        .split_once(" dropped at ")
        .expect("a count and a step");
    let count: u32 = count.replace(',', "").parse().expect("a number");
    assert_eq!(count, 10_000, "N15, N36: the record's count has moved");
    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let real = resp_to(&init);
    let covered = Resp::parse(&real).expect("well formed").mac1_input().len();
    for n in 0..count {
        // The live receiver_index and a well-formed header; an E_r and a mac1 of its
        // own for each.
        let mut forged = real;
        for (at, byte) in forged[12..44].iter_mut().enumerate() {
            *byte = (n.wrapping_mul(2_654_435_761).rotate_left(at as u32) >> 3) as u8 ^ at as u8;
        }
        for (at, byte) in forged[covered..covered + 16].iter_mut().enumerate() {
            *byte = (n.wrapping_mul(40_503).rotate_left(at as u32 * 3)) as u8 ^ 0xA5;
        }
        let got = m.on_resp(&P, &forged, &InitiatorPsk::None, 10).err();
        assert_eq!(got, Some(Dropped::Crypto), "forged RESP {n}");
        if n == 0 || n == count - 1 {
            at_step_named("N15, N36, a forged RESP", step, got);
        }
        assert_eq!(m.state(), State::AwaitResp);
        assert_eq!(m.next_deadline(), Some(1_000), "timers are unchanged");
    }
    assert_eq!(o.get("real").text(), "accepted");
    assert!(m.on_resp(&P, &real, &InitiatorPsk::None, 20).is_ok());
}

#[test]
fn a_cookie_reply_to_the_init_makes_one_immediate_resend_with_mac2_at_most_four_times() {
    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let reply = cookie_reply(index(), &init[1368..1384]);
    for n in 0..4 {
        let send = m.on_cookie_reply(&P, &reply, 100 + n).expect("opens").send;
        assert_eq!(send.len(), 1, "resend {n}");
        assert_eq!(send[0][..1384], init[..1384], "only mac2 differs");
        let parsed = Init::parse(&send[0]).expect("parses");
        assert!(mac2_is_valid(&P, &the_cookie(), &parsed));
    }
    assert!(
        m.on_cookie_reply(&P, &reply, 200)
            .expect("opens")
            .send
            .is_empty(),
        "a fifth is not resent"
    );
    assert_eq!(m.next_deadline(), Some(1_000), "timers are unchanged");
    // The timed resend carries mac2 too, and no cookie request goes with it now.
    let at_1 = m.on_timer(&P, 1_000, 0).expect("ok").send;
    assert_eq!(at_1.len(), 1);
    assert!(mac2_is_valid(
        &P,
        &the_cookie(),
        &Init::parse(&at_1[0]).expect("parses")
    ));
}

#[test]
fn a_cookie_reply_that_opens_under_nothing_or_names_another_handshake_is_dropped() {
    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let good = cookie_reply(index(), &init[1368..1384]);
    let mut bad = good;
    bad[40] ^= 1;
    assert_eq!(m.on_cookie_reply(&P, &bad, 1).err(), Some(Dropped::Crypto));
    assert_eq!(
        m.on_cookie_reply(&P, &cookie_reply(index(), &[0u8; 16]), 1)
            .err(),
        Some(Dropped::Crypto)
    );
    assert_eq!(
        m.on_cookie_reply(&P, &cookie_reply(0x1234, &init[1368..1384]), 1)
            .err(),
        Some(Dropped::Rule)
    );
    let mut idle = machine();
    assert_eq!(
        idle.on_cookie_reply(&P, &good, 1).err(),
        Some(Dropped::Rule)
    );
}

#[test]
fn a_held_cookie_goes_into_the_next_init_until_it_is_120_s_old() {
    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    m.on_cookie_reply(&P, &cookie_reply(index(), &init[1368..1384]), 100)
        .expect("opens");
    m.on_resp(&P, &resp_to(&init), &InitiatorPsk::None, 200)
        .expect("accepted");
    assert!(m.established());
    let again = m
        .start(&P, start_params(), 100 + 119_999)
        .expect("starts")
        .send
        .remove(0);
    assert!(mac2_is_valid(
        &P,
        &the_cookie(),
        &Init::parse(&again).expect("parses")
    ));
    m.on_resp(&P, &resp_to(&again), &InitiatorPsk::None, 120_100)
        .expect("accepted");
    assert!(m.established());
    let later = m
        .start(&P, start_params(), 100 + 120_000)
        .expect("starts")
        .send
        .remove(0);
    assert_eq!(&later[1384..], &[0u8; 16], "a cookie 120 s old is not used");
}

/// Joins INIT fragments as the responder would, checking each `fmac` under the cookie.
fn join_init_fragments(frags: &[Vec<u8>]) -> (Vec<u8>, u8, u32) {
    let mut whole = Vec::new();
    let mut total = 0;
    let mut msg_id = 0;
    for (i, f) in frags.iter().enumerate() {
        let p = Fragment::parse(f).expect("a fragment");
        assert_eq!(p.of(), FragmentOf::Init);
        assert_eq!(usize::from(p.index()), i);
        assert_eq!(p.frag_id(), index());
        assert_eq!(
            P.mac(&the_cookie(), &[p.fmac_input()]).expect("ok"),
            p.fmac(),
            "fmac is keyed by the cookie"
        );
        total = p.total();
        msg_id = p.msg_id();
        whole.extend_from_slice(p.data());
    }
    assert_eq!(frags.len(), usize::from(total));
    (whole, total, msg_id)
}

/// Cuts a RESP into fragments as the responder would.
fn resp_fragments(init_whole: &[u8], resp: &[u8; RESP_LEN], total: u8) -> Vec<Vec<u8>> {
    let init = Init::parse(init_whole).expect("parses");
    let opened_ck = {
        // rmk comes from the state after INIT; recompute it the long way round.
        let hs = InitiatorHandshake::start(
            &P,
            Suite::ChaChaPoly,
            &NETWORK,
            Zeroizing::new(S_I),
            &P.dh_public(&S_R),
            start_params().payload1,
            start_params().random,
        )
        .expect("ok");
        *hs.rmk()
    };
    let _ = (init, resp_mac_key::<RustCrypto>);
    let key = resp_fragment_key(&P, &opened_ck).expect("ok");
    let resp_index = Resp::parse(resp).expect("parses").sender_index();
    (0..total)
        .map(|i| {
            let mut f = build_fragment(FragmentOf::Resp, total, i, index(), resp_index, resp)
                .expect("builds");
            let covered = f.len() - 16;
            let fmac = P.mac(&key[..], &[&f[..covered]]).expect("ok");
            f[covered..].copy_from_slice(&fmac);
            f
        })
        .collect()
}

#[test]
fn a_small_path_goes_cookie_request_then_fragments_and_completes() {
    let mut m = machine();
    m.set_small_path(NO_TARGET, true, 0);
    assert!(m.small_path(0));
    let step = m.start(&P, start_params(), 0).expect("starts");
    assert_eq!(step.send.len(), 1);
    assert_eq!(
        step.send[0].len(),
        64,
        "no cookie is held: a cookie request goes first"
    );
    let req = CookieRequest::parse(&step.send[0]).expect("a cookie request");
    let frags = m
        .on_cookie_reply(&P, &cookie_reply(req.sender_index(), &req.mac1()), 30)
        .expect("opens")
        .send;
    assert_eq!(frags.len(), 2, "total = 2 first");
    assert_eq!(frags[0].len(), 728);
    let (init, total, msg_id) = join_init_fragments(&frags);
    assert_eq!(
        (total, msg_id),
        (2, 0),
        "the first sending as fragments is transmission 0"
    );
    let parsed = Init::parse(&init).expect("the joined bytes are an INIT");
    assert!(
        mac2_is_valid(&P, &the_cookie(), &parsed),
        "the whole INIT carries a valid mac2"
    );

    let resp = resp_to(&init);
    let rfrags = resp_fragments(&init, &resp, 2);
    assert!(
        m.on_resp_fragment(&P, &rfrags[1], &InitiatorPsk::None, 60)
            .expect("ok")
            .send
            .is_empty()
    );
    assert_eq!(m.state(), State::AwaitResp);
    let step = m
        .on_resp_fragment(&P, &rfrags[0], &InitiatorPsk::None, 61)
        .expect("ok");
    assert_eq!(
        m.state(),
        State::AwaitAck,
        "the second fragment completes the RESP, in any order"
    );
    assert!(matches!(step.event, Event::Keyed(_)));
    assert!(open_conf(&P, &BK, &step.send[0]).is_ok());
}

#[test]
fn fragment_resends_count_transmissions_and_the_3_s_resend_uses_four() {
    let mut m = machine();
    m.set_small_path(NO_TARGET, true, 0);
    let req = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let req = CookieRequest::parse(&req).expect("ok");
    let first = m
        .on_cookie_reply(&P, &cookie_reply(req.sender_index(), &req.mac1()), 10)
        .expect("opens")
        .send;
    let (init0, t0, id0) = join_init_fragments(&first);
    let at_1 = m.on_timer(&P, 1_000, 0).expect("ok").send;
    let (init1, t1, id1) = join_init_fragments(&at_1);
    let at_3 = m.on_timer(&P, 3_000, 0).expect("ok").send;
    assert_eq!(at_3.len(), 4);
    assert_eq!(at_3[0].len(), 378);
    let (init3, t3, id3) = join_init_fragments(&at_3);
    assert_eq!((t0, id0), (2, 0));
    assert_eq!(
        (t1, id1),
        (2, 1),
        "the 1 s resend keeps total and is a new transmission"
    );
    assert_eq!((t3, id3), (4, 2), "the 3 s resend uses total 4");
    assert_eq!(init0, init1);
    assert_eq!(init0, init3, "every transmission carries the same INIT");
}

#[test]
fn a_cookie_request_answered_when_the_whole_init_is_not_marks_the_path_small() {
    // §9.1: the INIT went whole, the 1 s resend added a cookie request, and only the
    // request is answered: the path carries 64 bytes and not 1400.
    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let at_1 = m.on_timer(&P, 1_000, 0).expect("ok").send;
    let req = CookieRequest::parse(&at_1[1]).expect("a cookie request");
    assert!(!m.small_path(1_050));
    let frags = m
        .on_cookie_reply(&P, &cookie_reply(req.sender_index(), &req.mac1()), 1_050)
        .expect("opens")
        .send;
    assert_eq!(frags.len(), 2);
    assert!(m.small_path(1_050));
    assert!(!m.small_path(1_050 + 600_000), "the mark lasts 10 minutes");
    let (joined, _, _) = join_init_fragments(&frags);
    assert_eq!(joined[..1384], init[..1384]);
}

#[test]
fn resp_fragments_are_refused_when_forged_misaddressed_or_unasked_for() {
    let mut m = machine();
    m.set_small_path(NO_TARGET, true, 0);
    let req = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let req = CookieRequest::parse(&req).expect("ok");
    let frags = m
        .on_cookie_reply(&P, &cookie_reply(req.sender_index(), &req.mac1()), 10)
        .expect("opens")
        .send;
    let (init, _, _) = join_init_fragments(&frags);
    let resp = resp_to(&init);
    let rfrags = resp_fragments(&init, &resp, 2);
    // One byte of data changed: the fmac fails before anything is stored.
    let mut forged = rfrags[0].clone();
    forged[100] ^= 1;
    assert_eq!(
        m.on_resp_fragment(&P, &forged, &InitiatorPsk::None, 20)
            .err(),
        Some(Dropped::Crypto)
    );
    // A fragment keyed by the cookie, which an on-path roster holder could make.
    let mut by_cookie = rfrags[0].clone();
    let covered = by_cookie.len() - 16;
    let fmac = P.mac(&the_cookie(), &[&by_cookie[..covered]]).expect("ok");
    by_cookie[covered..].copy_from_slice(&fmac);
    assert_eq!(
        m.on_resp_fragment(&P, &by_cookie, &InitiatorPsk::None, 20)
            .err(),
        Some(Dropped::Crypto)
    );
    // An INIT fragment, or another handshake's id.
    assert_eq!(
        m.on_resp_fragment(&P, &frags[0], &InitiatorPsk::None, 20)
            .err(),
        Some(Dropped::Rule)
    );
    // The real ones still complete.
    m.on_resp_fragment(&P, &rfrags[0], &InitiatorPsk::None, 30)
        .expect("ok");
    m.on_resp_fragment(&P, &rfrags[1], &InitiatorPsk::None, 31)
        .expect("ok");
    assert_eq!(m.state(), State::AwaitAck);

    // A handshake that sent its INIT whole takes no RESP fragments.
    let mut whole = machine();
    let init = whole
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let rfrags = resp_fragments(&init, &resp_to(&init), 2);
    assert_eq!(
        whole
            .on_resp_fragment(&P, &rfrags[0], &InitiatorPsk::None, 5)
            .err(),
        Some(Dropped::Rule)
    );
}

#[test]
fn a_half_received_resp_expires_after_one_second() {
    let mut m = machine();
    m.set_small_path(NO_TARGET, true, 0);
    let req = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let req = CookieRequest::parse(&req).expect("ok");
    let frags = m
        .on_cookie_reply(&P, &cookie_reply(req.sender_index(), &req.mac1()), 10)
        .expect("opens")
        .send;
    let (init, _, _) = join_init_fragments(&frags);
    let rfrags = resp_fragments(&init, &resp_to(&init), 2);
    m.on_resp_fragment(&P, &rfrags[0], &InitiatorPsk::None, 100)
        .expect("ok");
    // The other half arrives 1 s later: the first half is gone, so nothing completes.
    assert!(
        m.on_resp_fragment(&P, &rfrags[1], &InitiatorPsk::None, 1_100)
            .expect("ok")
            .send
            .is_empty()
    );
    assert_eq!(m.state(), State::AwaitResp);
    m.on_resp_fragment(&P, &rfrags[0], &InitiatorPsk::None, 1_150)
        .expect("ok");
    assert_eq!(m.state(), State::AwaitAck);
}

#[test]
fn conf_is_resent_at_250_ms_doubling_to_2_s_and_given_up_at_5_s() {
    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let conf = m
        .on_resp(&P, &resp_to(&init), &InitiatorPsk::None, 1_000)
        .expect("accepted")
        .send
        .remove(0);
    let mut resend_times = Vec::new();
    let mut now = 1_000;
    while m.state() == State::AwaitAck {
        let deadline = m.next_deadline().expect("a deadline");
        assert!(deadline > now);
        now = deadline;
        let step = m.on_timer(&P, now, 0).expect("ok");
        if let Some(sent) = step.send.first() {
            assert_eq!(sent, &conf, "a repeated CONF is byte-identical");
            resend_times.push(now - 1_000);
        }
        if matches!(step.event, Event::GaveUp) {
            assert_eq!(now, 6_000, "5 s after CONF was first sent");
        }
    }
    assert_eq!(resend_times, [250, 750, 1_750, 3_750]);
    assert_eq!(m.state(), State::Idle);
}

#[test]
fn a_peer_session_abandons_a_handshake_only_in_await_resp() {
    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    assert!(m.peer_session_created());
    assert_eq!(m.state(), State::Idle);
    assert_eq!(
        m.on_resp(&P, &resp_to(&init), &InitiatorPsk::None, 10)
            .err(),
        Some(Dropped::Rule),
        "a later RESP is ignored"
    );

    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    m.on_resp(&P, &resp_to(&init), &InitiatorPsk::None, 10)
        .expect("accepted");
    assert!(
        !m.peer_session_created(),
        "a handshake that has sent CONF is finished, not abandoned"
    );
    assert_eq!(m.state(), State::AwaitAck);

    m.admit_revoked();
    assert_eq!(m.state(), State::Idle);
}

#[test]
fn on_a_small_path_with_no_cookie_only_the_cookie_request_is_ever_sent() {
    // §9.1: the request is resent at 1 s and 3 s; no INIT, whole or in fragments, goes
    // until a cookie arrives; the give-up at 5 s is unchanged.
    let mut m = machine();
    m.set_small_path(NO_TARGET, true, 0);
    let mut sent: Vec<(u64, Vec<u8>)> = Vec::new();
    for d in m.start(&P, start_params(), 0).expect("starts").send {
        sent.push((0, d));
    }
    let mut gave_up_at = None;
    for now in (50..=5_000u64).step_by(50) {
        let step = m.on_timer(&P, now, 0).expect("ok");
        for d in step.send {
            sent.push((now, d));
        }
        if matches!(step.event, Event::GaveUp) {
            gave_up_at = Some(now);
            break;
        }
    }
    assert_eq!(gave_up_at, Some(5_000));
    let times: Vec<u64> = sent.iter().map(|(t, _)| *t).collect();
    assert_eq!(times, [0, 1_000, 3_000]);
    for (t, d) in &sent {
        assert_eq!(d.len(), 64, "at {t} ms only a cookie request may go");
        assert!(CookieRequest::parse(d).is_ok());
    }
    assert_eq!(sent[0].1, sent[1].1, "the request is resent unchanged");
}

#[test]
fn nothing_of_1400_bytes_is_sent_on_a_path_marked_small_at_any_point() {
    // Every route through the machine on a small path: no cookie, a cookie arriving
    // late, a cookie held from the start, and the mark set after the INIT went whole.
    let largest = |sends: &[Vec<u8>]| sends.iter().map(Vec::len).max().unwrap_or(0);

    // A cookie arrives after the first resend of the request.
    let mut m = machine();
    m.set_small_path(NO_TARGET, true, 0);
    let first = m.start(&P, start_params(), 0).expect("starts").send;
    assert!(largest(&first) <= 64);
    let at_1 = m.on_timer(&P, 1_000, 0).expect("ok").send;
    assert!(largest(&at_1) <= 64);
    let req = CookieRequest::parse(&at_1[0]).expect("ok");
    let frags = m
        .on_cookie_reply(&P, &cookie_reply(req.sender_index(), &req.mac1()), 1_100)
        .expect("opens")
        .send;
    assert_eq!(largest(&frags), 728);
    let at_3 = m.on_timer(&P, 3_000, 0).expect("ok").send;
    assert_eq!(largest(&at_3), 378, "total 4 at 3 s");

    // A cookie is held from the start: fragments at once, and at every resend.
    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    m.on_cookie_reply(&P, &cookie_reply(index(), &init[1368..1384]), 10)
        .expect("opens");
    m.on_resp(&P, &resp_to(&init), &InitiatorPsk::None, 20)
        .expect("accepted");
    assert!(m.established());
    m.set_small_path(NO_TARGET, true, 30);
    let start = m.start(&P, start_params(), 40).expect("starts").send;
    assert_eq!(largest(&start), 728);
    assert_eq!(largest(&m.on_timer(&P, 1_040, 0).expect("ok").send), 728);
    assert_eq!(largest(&m.on_timer(&P, 3_040, 0).expect("ok").send), 378);

    // The mark is set after the INIT went whole, with no cookie: the resends are
    // cookie requests only.
    let mut m = machine();
    let whole = m.start(&P, start_params(), 0).expect("starts").send;
    assert_eq!(largest(&whole), 1400, "the path was not marked yet");
    m.set_small_path(NO_TARGET, true, 500);
    assert_eq!(largest(&m.on_timer(&P, 1_000, 0).expect("ok").send), 64);
    assert_eq!(largest(&m.on_timer(&P, 3_000, 0).expect("ok").send), 64);
}

/// `k5p-paths-v1.md` §9 (draft 27): "which datagram is a resend is told by its cause". A
/// step is marked a resend only when the §9.1 timer of the handshake sends the INIT again
/// while it waits for the RESP (at 1 s and at 3 s; with no cookie held the cookie request
/// goes with it; on a small path with no cookie the cookie request goes in its place).
/// Not the first INIT, not the INIT that answers a cookie reply however late it comes,
/// not the CONF or its repeats, and not a step that sends nothing or gives up.
#[test]
fn resend_a_step_is_one_only_when_the_timer_sends_the_init_again() {
    let mut m = machine();
    let first = m.start(&P, start_params(), 0).expect("starts");
    assert!(!first.send.is_empty() && !first.resend, "the first INIT");
    let init = first.send[0].clone();
    let quiet = m.on_timer(&P, 999, 0).expect("ok");
    assert!(quiet.send.is_empty() && !quiet.resend, "nothing is due");
    let at_1 = m.on_timer(&P, 1_000, 0).expect("ok");
    assert_eq!(
        (at_1.send.len(), at_1.resend),
        (2, true),
        "the timer's resend at 1 s, with its cookie request"
    );
    // A cookie reply 900 ms after that resend: its answer is no resend.
    let reply = cookie_reply(index(), &init[1368..1384]);
    let answer = m.on_cookie_reply(&P, &reply, 1_900).expect("opens");
    assert_eq!(
        (answer.send.len(), answer.resend),
        (1, false),
        "the INIT that answers a cookie reply"
    );
    let at_3 = m.on_timer(&P, 3_000, 0).expect("ok");
    assert!(
        !at_3.send.is_empty() && at_3.resend,
        "the timer's resend at 3 s"
    );
    let gave_up = m.on_timer(&P, 5_000, 0).expect("ok");
    assert!(matches!(gave_up.event, Event::GaveUp) && !gave_up.resend);
    // The CONF and its repeats.
    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let conf = m
        .on_resp(&P, &resp_to(&init), &InitiatorPsk::None, 1_000)
        .expect("accepted");
    assert!(!conf.send.is_empty() && !conf.resend, "the CONF");
    let again = m.on_timer(&P, 1_250, 0).expect("ok");
    assert!(
        !again.send.is_empty() && !again.resend,
        "a repeated CONF belongs to its transmission"
    );
    // A small path with no cookie: the cookie request alone is what the timer resends.
    let mut m = machine();
    m.set_small_path(NO_TARGET, true, 0);
    let first = m.start(&P, start_params(), 0).expect("starts");
    assert!(!first.resend, "the first cookie request");
    let at_1 = m.on_timer(&P, 1_000, 0).expect("ok");
    assert_eq!(
        (at_1.send.len(), at_1.send[0].len(), at_1.resend),
        (1, 64, true),
        "the cookie request again at 1 s"
    );
}

/// A cookie reply that carries `value`, sealed as the responder seals one, for the
/// message whose `mac1` is given.
fn cookie_reply_of(mac1: &[u8], value: [u8; 16]) -> [u8; COOKIE_REPLY_LEN] {
    let key = cookie_seal_key(&P, &P.dh_public(&S_R));
    let nonce = [0x15; 24];
    let mut c = value;
    let tag = P.xaead_seal(&key, &nonce, mac1, &mut c);
    let mut sealed = [0u8; 32];
    sealed[..16].copy_from_slice(&c);
    sealed[16..].copy_from_slice(&tag);
    build_cookie_reply(index(), &nonce, &sealed)
}

/// `k5p-paths-v1.md` §9 has each resend of a handshake go on the next relayed path, and
/// each path has a cookie and a `small_path` mark of its own (§4.6, §4.8). A resend is
/// built for the address named before the timer fires: [`Initiator::resend_due`] says
/// when that is, and the caller names the address then.
///
/// Two addresses, A1 and A2, each with a cookie of its own (C1, C2), got from a cookie
/// reply to an earlier handshake there. Then, in three handshakes, the address is
/// changed to A2 at the instant a resend is due:
/// - it begins whole on A1 with `mac2` under C1; the resend is a whole INIT whose `mac2`
///   is valid under C2 and not under C1;
/// - it begins on A1, marked small, as fragments under C1; the resend stays fragments
///   (A2 is not marked small, but a handshake that has gone to fragments stays in them
///   where a cookie is held), each `fmac` keyed by C2 and not by C1; and a resend to an
///   address with no cookie that is not marked small goes whole;
/// - it begins whole on A1; A2 is marked small and has no cookie, so the first resend is
///   the cookie request alone, and after its reply the second is fragments under C2.
///
/// And `resend_due` itself: 1 s and then 3 s after the start, nothing after the second
/// resend, after a RESP or with no handshake in hand.
#[test]
fn resend_due_and_a_resend_is_built_for_the_address_named_before_the_timer() {
    let a1 = Source {
        addr: addr(),
        port: 51820,
    };
    let a2 = Source {
        addr: addr(),
        port: 51821,
    };
    let (c1, c2) = ([0xC1u8; 16], [0xC2u8; 16]);
    let mut m = machine();
    assert_eq!(m.resend_due(), None, "no handshake in hand");
    // A cookie for each address, from a cookie reply to a handshake there that is then
    // given up (a whole INIT: its cookie is kept).
    for (to, cookie, at) in [(a1, c1, 0u64), (a2, c2, 10_000)] {
        m.set_target(to);
        let init = m
            .start(&P, start_params(), at)
            .expect("starts")
            .send
            .remove(0);
        assert_eq!(m.resend_due(), Some(at + 1_000));
        let answer = m
            .on_cookie_reply(&P, &cookie_reply_of(&init[1368..1384], cookie), at + 100)
            .expect("opens");
        assert_eq!(answer.send.len(), 1, "the INIT again, with mac2");
        assert!(!m.on_timer(&P, at + 1_000, 0).expect("ok").send.is_empty());
        assert_eq!(m.resend_due(), Some(at + 3_000), "the second resend");
        assert!(!m.on_timer(&P, at + 3_000, 0).expect("ok").send.is_empty());
        assert_eq!(m.resend_due(), None, "both resends have gone");
        let gave_up = m.on_timer(&P, at + 5_000, 0).expect("ok");
        assert!(matches!(gave_up.event, Event::GaveUp));
        assert_eq!(m.resend_due(), None, "given up");
    }
    // Whole on A1 with mac2 under C1; the resend is whole on A2 with mac2 under C2.
    m.set_target(a1);
    let first = m.start(&P, start_params(), 20_000).expect("starts").send;
    assert_eq!(first.len(), 1, "it begins whole on A1");
    let init = Init::parse(&first[0]).expect("a whole INIT");
    assert!(mac2_is_valid(&P, &c1, &init), "under A1's cookie");
    assert_eq!(m.resend_due(), Some(21_000));
    m.set_target(a2);
    let resend = m.on_timer(&P, 21_000, 0).expect("ok");
    assert!(resend.resend, "the timer's resend");
    assert_eq!(
        resend.send.len(),
        1,
        "whole, and no cookie request: A2 has a cookie"
    );
    let init = Init::parse(&resend.send[0]).expect("a whole INIT");
    assert!(
        mac2_is_valid(&P, &c2, &init) && !mac2_is_valid(&P, &c1, &init),
        "the resend's mac2 is under A2's cookie, not A1's"
    );
    let _ = m.on_timer(&P, 23_000, 0).expect("ok");
    assert!(matches!(
        m.on_timer(&P, 25_000, 0).expect("ok").event,
        Event::GaveUp
    ));
    // Fragments under C1 on A1, marked small. The resend goes to A2, which is not marked
    // small and has a cookie: **a handshake that has gone to fragments stays in
    // fragments wherever a cookie is held for the address it goes to** (fragments are
    // taken on any path), and each fmac is keyed by A2's cookie, not A1's.
    m.set_small_path(a1, true, 30_000);
    m.set_target(a1);
    let first = m.start(&P, start_params(), 30_000).expect("starts").send;
    assert!(first.len() >= 2, "it begins as fragments on the small path");
    for f in &first {
        let frag = Fragment::parse(f).expect("a fragment");
        assert_eq!(
            P.mac(&c1, &[frag.fmac_input()]).expect("ok"),
            frag.fmac(),
            "the first transmission's fmac is keyed by A1's cookie"
        );
    }
    assert_eq!(m.resend_due(), Some(31_000));
    m.set_target(a2);
    let resend = m.on_timer(&P, 31_000, 0).expect("ok");
    assert!(resend.resend, "the timer's resend");
    assert!(resend.send.len() >= 2, "still fragments");
    for f in &resend.send {
        let frag = Fragment::parse(f).expect("a fragment");
        let fmac = frag.fmac();
        assert_eq!(
            P.mac(&c2, &[frag.fmac_input()]).expect("ok"),
            fmac,
            "the resend's fmac is keyed by A2's cookie"
        );
        assert_ne!(P.mac(&c1, &[frag.fmac_input()]).expect("ok"), fmac);
    }
    // The second resend goes to a third address, not marked small, for which no cookie
    // is held: fragments need a cookie, so it goes whole.
    let a3 = Source {
        addr: addr(),
        port: 51822,
    };
    assert_eq!(m.resend_due(), Some(33_000));
    m.set_target(a3);
    let resend = m.on_timer(&P, 33_000, 0).expect("ok");
    assert!(resend.resend, "the timer's resend");
    assert_eq!(
        resend.send.len(),
        1,
        "whole: no cookie for A3, and A3 is not small"
    );
    assert!(Init::parse(&resend.send[0]).is_ok());
    // Given up: its INIT went as fragments to A1 and to A2, so both cookies are
    // forgotten (§4.6).
    assert!(matches!(
        m.on_timer(&P, 35_000, 0).expect("ok").event,
        Event::GaveUp
    ));
    // Whole on A1 (no cookie, not small now). The first resend goes to A2, marked small,
    // with no cookie: the cookie request alone (§9.1). The reply brings A2's cookie; the
    // second resend is fragments, each fmac keyed by it.
    m.set_small_path(a1, false, 50_000);
    m.set_small_path(a2, true, 50_000);
    m.set_target(a1);
    let first = m.start(&P, start_params(), 50_000).expect("starts").send;
    assert_eq!(first.len(), 1, "it begins whole on A1");
    assert!(Init::parse(&first[0]).is_ok());
    assert_eq!(m.resend_due(), Some(51_000));
    m.set_target(a2);
    let resend = m.on_timer(&P, 51_000, 0).expect("ok");
    assert!(resend.resend, "the timer's resend");
    assert_eq!(
        (resend.send.len(), resend.send[0].len()),
        (1, 64),
        "small and no cookie: the cookie request alone"
    );
    let answer = m
        .on_cookie_reply(&P, &cookie_reply_of(&resend.send[0][48..], c2), 51_100)
        .expect("opens");
    assert!(
        !answer.resend && answer.send.len() >= 2,
        "the INIT follows as fragments"
    );
    assert_eq!(m.resend_due(), Some(53_000));
    let resend = m.on_timer(&P, 53_000, 0).expect("ok");
    assert!(resend.resend, "the timer's resend");
    assert!(resend.send.len() >= 2, "fragments: A2 is marked small");
    for f in &resend.send {
        let frag = Fragment::parse(f).expect("a fragment");
        assert_eq!(frag.of(), FragmentOf::Init);
        assert_eq!(
            P.mac(&c2, &[frag.fmac_input()]).expect("ok"),
            frag.fmac(),
            "the resend's fmac is keyed by A2's cookie"
        );
    }
    // After a RESP no resend is left.
    let mut m = machine();
    let init = m
        .start(&P, start_params(), 0)
        .expect("starts")
        .send
        .remove(0);
    let _ = m
        .on_resp(&P, &resp_to(&init), &InitiatorPsk::None, 500)
        .expect("accepted");
    assert_eq!(m.resend_due(), None, "the RESP has come");
}
