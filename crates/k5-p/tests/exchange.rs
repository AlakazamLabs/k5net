//! The pair-key exchange's two state machines (`spec/k5p-v1.md` §8.4 to §8.6), table row
//! by table row, with V8's inputs so that the key they agree on is the reference's.

mod common;

use common::{observed_negative, same, vector};
use k5p::exchange::*;
use k5p::pairkey::Frame;
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const HERE: [u8; 16] = [0xA1; 16];
const ELSEWHERE: [u8; 16] = [0xA2; 16];

/// The pair of V8: R is V1's responder (static KEM seed 07…), O its initiator (06…).
fn pair(for_r: bool) -> Pair {
    let ids = vector("v01-restricted");
    let kem_o = P.kem_keygen(&[0x06; 64]);
    let kem_r = P.kem_keygen(&[0x07; 64]);
    Pair {
        peer_id_r: ids
            .get("identities")
            .get("responder")
            .get("peer_id")
            .array(),
        peer_id_o: ids
            .get("identities")
            .get("initiator")
            .get("peer_id")
            .array(),
        ek_r: Box::new(kem_r.ek),
        ek_o: Box::new(kem_o.ek),
        dk_mine: if for_r { kem_r.dk } else { kem_o.dk },
    }
}

fn machines() -> (Refresher, Other) {
    (
        Refresher::new(pair(true), KeyStore::default()),
        Other::new(pair(false), KeyStore::default()),
    )
}

/// V1's session, suite 2, as each end names it.
fn v1_th() -> [u8; 32] {
    vector("v01-restricted")
        .get("suite 2")
        .get("session")
        .get("th")
        .array()
}

fn restricted(id: u32) -> SessionInfo {
    SessionInfo::new(id, SessionKind::Restricted, v1_th(), HERE)
}

fn normal(id: u32) -> SessionInfo {
    SessionInfo::new(id, SessionKind::Normal, [id as u8; 32], HERE)
}

/// Exchange `k`'s random values (§10): the first is `19…`, `0B…` (R) and `0C…` (O).
fn random_r(k: u8) -> ExchangeRandom {
    let (xid, m) = if k == 1 {
        (0x19, 0x0B)
    } else {
        (0xB0 + k, 0xC0 + k)
    };
    ExchangeRandom {
        xid: [xid; 8],
        kem_randomness: Zeroizing::new([m; 32]),
    }
}

fn random_o(k: u8) -> ExchangeRandom {
    let m = if k == 1 { 0x0C } else { 0xD0 + k };
    ExchangeRandom {
        xid: [0; 8],
        kem_randomness: Zeroizing::new([m; 32]),
    }
}

fn only(out: &Out) -> (u32, Frame) {
    assert_eq!(out.send.len(), 1, "{out:?}");
    out.send[0].clone()
}

fn v8_key_id() -> [u8; 8] {
    vector("v08-pair-key")
        .get("suite 2")
        .get("pair_key_id")
        .array()
}

/// Runs exchange `k` on one session up to and including `PK2`, and returns R's `PK3`.
fn until_pk3(
    r: &mut Refresher,
    o: &mut Other,
    s: &SessionInfo,
    pk1: &Frame,
    k: u8,
    now: u64,
) -> Frame {
    let pk2 = only(&o.on_frame(&P, s, pk1, Some(s), || random_o(k), now)).1;
    assert_eq!(o.state(), OtherState::AwaitPk3);
    let out = r.on_frame(&P, s, &pk2, Some(s), || random_r(9), now);
    assert_eq!(r.state(), RefresherState::Done);
    assert!(out.stored_changed);
    assert_eq!(out.committed_on, Some(s.id));
    only(&out).1
}

/// First contact, complete: both sides hold V8's key and are Idle.
fn first_contact() -> (Refresher, Other) {
    let (mut r, mut o) = machines();
    let s = restricted(1);
    let pk1 = only(&r.on_established(&P, &s, None, Some(&s), || random_r(1), 0)).1;
    let pk3 = until_pk3(&mut r, &mut o, &s, &pk1, 1, 0);
    let ack = only(&o.on_frame(&P, &s, &pk3, Some(&s), || random_o(9), 0)).1;
    r.on_frame(&P, &s, &ack, Some(&s), || random_r(9), 0);
    (r, o)
}

#[test]
fn first_contact_runs_the_exchange_and_both_hold_the_references_key() {
    let (mut r, mut o) = machines();
    assert!(r.key_to_name().is_none() && o.key_to_name().is_none());
    let s = restricted(1);
    // A restricted session is Established and there is no better one: R sends PK1.
    let out = r.on_established(&P, &s, None, Some(&s), || random_r(1), 0);
    let (on, pk1) = only(&out);
    assert_eq!(on, 1);
    assert!(matches!(&pk1, Frame::Pk1 { xid, .. } if xid == &[0x19; 8]));
    assert_eq!(r.state(), RefresherState::AwaitPk2);
    // O answers in the session it arrived in and holds the key as pending.
    let out = o.on_frame(&P, &s, &pk1, Some(&s), || random_o(1), 0);
    let (on, pk2) = only(&out);
    assert_eq!(on, 1);
    assert_eq!(o.state(), OtherState::AwaitPk3);
    assert_eq!(o.pending_id(), Some(v8_key_id()));
    assert!(o.store().current().is_none(), "pending is not stored");
    assert!(!out.stored_changed);
    // R checks tag_O, stores the key as current, sends PK3 and stays in Done.
    let out = r.on_frame(&P, &s, &pk2, Some(&s), || random_r(9), 0);
    let (_, pk3) = only(&out);
    assert_eq!(r.store().current().expect("stored").id, v8_key_id());
    assert_eq!(r.state(), RefresherState::Done);
    // O checks tag_R, commits, and says so.
    let out = o.on_frame(&P, &s, &pk3, Some(&s), || random_o(9), 0);
    let (_, ack) = only(&out);
    assert_eq!(ack, Frame::PkAck { xid: [0x19; 8] });
    assert!(out.stored_changed);
    assert_eq!(out.committed_on, Some(1));
    assert_eq!(o.state(), OtherState::Idle);
    assert_eq!(o.store().current().expect("stored").id, v8_key_id());
    assert_eq!(
        o.store().current().expect("stored").key[..],
        r.store().current().expect("stored").key[..]
    );
    // PK_ACK lets R leave Done.
    let out = r.on_frame(&P, &s, &ack, Some(&s), || random_r(9), 0);
    assert!(out.send.is_empty());
    assert_eq!(r.state(), RefresherState::Idle);
    assert_eq!(r.key_to_name().expect("a key").id, v8_key_id());
}

#[test]
fn n29_a_duplicate_pk1_gets_the_same_pk2_and_a_duplicate_pk2_the_same_pk3() {
    let (mut r, mut o) = machines();
    let s = restricted(1);
    let pk1 = only(&r.on_established(&P, &s, None, Some(&s), || random_r(1), 0)).1;
    let pk2 = only(&o.on_frame(&P, &s, &pk1, Some(&s), || random_o(1), 0)).1;
    // Other randomness is offered the second time; the same PK2 comes back.
    let again = only(&o.on_frame(&P, &s, &pk1, Some(&s), || random_o(5), 10)).1;
    assert_eq!(again, pk2);
    // The case "N28-N30" is words only; for these two it observed exactly this.
    let o_said = observed_negative("N28-N30");
    assert_eq!(
        o_said.get("N29 duplicate PK1").text(),
        "the same PK2 again: True"
    );
    let pk3 = only(&r.on_frame(&P, &s, &pk2, Some(&s), || random_r(9), 20)).1;
    let again = only(&r.on_frame(&P, &s, &pk2, Some(&s), || random_r(9), 30)).1;
    assert_eq!(again, pk3);
    assert_eq!(
        o_said.get("N29 duplicate PK2").text(),
        "the same PK3 again: True"
    );
    assert_eq!(r.store().current().expect("stored").id, v8_key_id());
    assert!(
        r.store().previous().is_none(),
        "the duplicate did not commit a second time"
    );
}

#[test]
fn n30_frames_only_the_other_side_sends_are_dropped() {
    let (mut r, mut o) = first_contact();
    let s = normal(2);
    let pk1 = Frame::Pk1 {
        xid: [7; 8],
        ct_r: Box::new([0; 1088]),
    };
    let pk3 = Frame::Pk3 {
        xid: [7; 8],
        tag_r: [0; 32],
    };
    for frame in [&pk1, &pk3] {
        let out = r.on_frame(&P, &s, frame, Some(&s), || random_r(9), 0);
        assert_eq!(out, Out::default());
    }
    // The case (words only): a PK1 arriving at R is "dropped".
    assert_eq!(
        observed_negative("N28-N30").get("N30 PK1 sent by O").text(),
        "dropped"
    );
    let pk2 = Frame::Pk2 {
        xid: [7; 8],
        ct_o: Box::new([0; 1088]),
        tag_o: [0; 32],
    };
    for frame in [&pk2, &Frame::PkReq, &Frame::PkAck { xid: [7; 8] }] {
        let out = o.on_frame(&P, &s, frame, Some(&s), || random_o(9), 0);
        assert_eq!(out, Out::default());
    }
    assert_eq!(r.state(), RefresherState::Idle);
    assert_eq!(o.state(), OtherState::Idle);
}

/// §8.5 (draft 51): nothing is done with a `PK_PING`, at R or at O, on any session.
/// Not even "ignored", which is counted: a restricted session beside a better one
/// gives the same empty answer.
#[test]
fn a_pk_ping_changes_nothing_at_either_machine_on_any_session() {
    let (mut r, mut o) = first_contact();
    let better = normal(2);
    for s in [normal(2), restricted(5)] {
        let out = r.on_frame(&P, &s, &Frame::PkPing, Some(&better), || random_r(9), 0);
        assert_eq!(out, Out::default());
        let out = o.on_frame(&P, &s, &Frame::PkPing, Some(&better), || random_o(9), 0);
        assert_eq!(out, Out::default());
    }
    assert_eq!(r.state(), RefresherState::Idle);
    assert_eq!(o.state(), OtherState::Idle);
}

#[test]
fn n28_a_wrong_tag_erases_the_exchange_and_the_session_and_no_stored_key() {
    // A PK2 with one tag bit flipped, on a refresh.
    let (mut r, mut o) = first_contact();
    let s = normal(2);
    r.kem_keys_changed(pair(true));
    let pk1 = only(&r.on_timer(&P, Some(&s), || random_r(2), 1_000)).1;
    let Frame::Pk2 {
        xid,
        ct_o,
        mut tag_o,
    } = only(&o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), 1_000)).1
    else {
        panic!("a PK2");
    };
    tag_o[0] ^= 1;
    let out = r.on_frame(
        &P,
        &s,
        &Frame::Pk2 { xid, ct_o, tag_o },
        Some(&s),
        || random_r(9),
        1_000,
    );
    assert!(out.alarm);
    assert_eq!(out.erase_sessions, vec![2]);
    assert!(out.send.is_empty() && !out.stored_changed);
    // The case (words only) names the verdict for each: "wrong-tag", which here is the
    // alarm and the erased session of §8.6.
    let o_said = observed_negative("N28-N30");
    assert_eq!(o_said.get("N28 PK2 with a wrong tag").text(), "wrong-tag");
    assert_eq!(r.state(), RefresherState::Idle);
    assert_eq!(r.store().current().expect("kept").id, v8_key_id());
    // A PK3 with one tag bit flipped.
    let (mut r, mut o) = first_contact();
    r.kem_keys_changed(pair(true));
    let pk1 = only(&r.on_timer(&P, Some(&s), || random_r(2), 1_000)).1;
    let Frame::Pk3 { xid, mut tag_r } = until_pk3(&mut r, &mut o, &s, &pk1, 2, 1_000) else {
        panic!("a PK3");
    };
    tag_r[31] ^= 0x80;
    let out = o.on_frame(
        &P,
        &s,
        &Frame::Pk3 { xid, tag_r },
        Some(&s),
        || random_o(9),
        1_000,
    );
    assert!(out.alarm);
    assert_eq!(out.erase_sessions, vec![2]);
    assert_eq!(o_said.get("N28 PK3 with a wrong tag").text(), "wrong-tag");
    assert_eq!(o.state(), OtherState::Idle);
    assert!(o.pending_id().is_none());
    assert_eq!(o.store().current().expect("kept").id, v8_key_id());
    assert!(o.store().previous().is_none());
}

#[test]
fn the_retransmit_timer_doubles_to_eight_seconds_and_r_gives_up_at_thirty() {
    let (mut r, mut o) = machines();
    let s = restricted(1);
    let pk1 = only(&r.on_established(&P, &s, None, Some(&s), || random_r(1), 0)).1;
    let mut resends = Vec::new();
    let mut gave_up = None;
    while let Some(at) = r.next_deadline() {
        let out = r.on_timer(&P, Some(&s), || random_r(9), at);
        if r.state() != RefresherState::AwaitPk2 {
            gave_up = Some((at, out));
            break;
        }
        assert_eq!(only(&out).1, pk1, "the same PK1, in the same session");
        resends.push(at);
    }
    assert_eq!(resends, vec![500, 1_500, 3_500, 7_500, 15_500, 23_500]);
    let (at, out) = gave_up.expect("it gives up");
    assert_eq!(at, 30_000);
    assert_eq!(
        out.erase_sessions,
        vec![1],
        "a restricted session goes with its exchange"
    );
    assert!(out.send.is_empty());
    // O: the same rhythm for PK2; at 30 s it stops resending and keeps the pending key.
    let pk2 = only(&o.on_frame(&P, &s, &pk1, Some(&s), || random_o(1), 0)).1;
    let mut resends = Vec::new();
    while let Some(at) = o.next_deadline() {
        if at >= 30_000 {
            break;
        }
        assert_eq!(only(&o.on_timer(Some(&s), at)).1, pk2);
        resends.push(at);
    }
    assert_eq!(resends, vec![500, 1_500, 3_500, 7_500, 15_500, 23_500]);
    assert!(o.on_timer(Some(&s), 30_000).send.is_empty());
    assert!(o.on_timer(Some(&s), 40_000).send.is_empty());
    assert_eq!(o.state(), OtherState::AwaitPk3);
    assert!(o.on_timer(Some(&s), 629_999).send.is_empty());
    assert_eq!(o.pending_id(), Some(v8_key_id()));
    o.on_timer(Some(&s), 630_000);
    assert_eq!(o.state(), OtherState::Idle);
    assert!(o.pending_id().is_none());
}

#[test]
fn an_exchange_whose_session_is_erased_starts_again_on_the_next() {
    let (mut r, _) = machines();
    let s = restricted(1);
    r.on_established(&P, &s, None, Some(&s), || random_r(1), 0);
    r.on_session_erased(1);
    assert_eq!(r.state(), RefresherState::Idle);
    let s2 = restricted(2);
    let out = r.on_established(&P, &s2, None, Some(&s2), || random_r(2), 5_000);
    let (on, pk1) = only(&out);
    assert_eq!(on, 2);
    assert!(
        matches!(pk1, Frame::Pk1 { xid, .. } if xid == [0xB2; 8]),
        "a new xid"
    );
}

#[test]
fn v9_pk3_lost_and_the_next_handshake_names_the_pending_key() {
    let (mut r, mut o) = machines();
    let s = restricted(1);
    let pk1 = only(&r.on_established(&P, &s, None, Some(&s), || random_r(1), 0)).1;
    let _lost = until_pk3(&mut r, &mut o, &s, &pk1, 1, 200);
    // After the loss: O holds the key as pending and nothing as current; R holds it as
    // current and is in Done. (The clocked V9 in tests/clocked.rs compares the whole
    // run with the reference; this test is the two machines alone.)
    assert_eq!(o.state(), OtherState::AwaitPk3);
    assert_eq!(o.pending_id(), Some(v8_key_id()));
    assert!(o.store().current().is_none());
    assert_eq!(r.state(), RefresherState::Done);
    assert_eq!(r.store().current().expect("stored").id, v8_key_id());
    // R initiates. In Done it would name its previous key; it has none (a first
    // contact), so it names the new one, which O holds as pending and accepts.
    let named = r.key_to_name().expect("a key").id;
    assert_eq!(named, v8_key_id());
    assert!(
        o.key_named(&named).is_some(),
        "the pending key is usable by the responder"
    );
    // The CONF creates a session whose biscuit names the pending key: that commits it.
    let s2 = normal(2);
    let out = o.on_established(&s2, Some(&named), 1_000);
    assert_eq!(only(&out), (2, Frame::PkAck { xid: [0x19; 8] }));
    assert!(out.stored_changed);
    assert_eq!(o.state(), OtherState::Idle);
    assert_eq!(o.store().current().expect("stored").id, v8_key_id());
    // At R the handshake completed with the new key: it leaves Done without the ACK.
    let out = r.on_established(&P, &s2, Some(&named), Some(&s2), || random_r(9), 1_000);
    assert!(
        out.send.is_empty(),
        "no PK3 resend and no new exchange: {out:?}"
    );
    assert_eq!(r.state(), RefresherState::Idle);
}

#[test]
fn v16_a_stale_pk3_is_answered_with_pk_req_and_a_new_exchange_commits() {
    // The two machines alone; tests/clocked.rs replays the reference's whole V16.
    let (mut r, mut o) = first_contact();
    assert_eq!(r.store().current().expect("stored").id, v8_key_id());
    // Exchange 2, in V1's session, at R's age trigger; PK3 lost.
    let s = restricted(1);
    let day = REFRESH_AFTER_MS;
    assert!(
        r.on_timer(&P, Some(&s), || random_r(2), day - 1)
            .send
            .is_empty()
    );
    let pk1 = only(&r.on_timer(&P, Some(&s), || random_r(2), day)).1;
    let lost_pk3 = until_pk3(&mut r, &mut o, &s, &pk1, 2, day);
    // After the loss: O holds exchange 2's key as pending beside V8's; R holds it as
    // current, with V8's as previous.
    let second = r.store().current().expect("current").id;
    assert_ne!(second, v8_key_id());
    assert_eq!(o.pending_id(), Some(second));
    assert_eq!(o.store().current().expect("current").id, v8_key_id());
    assert_eq!(r.store().previous().expect("previous").id, v8_key_id());
    // Eleven minutes of silence: O gives its pending key up.
    let later = day + 660_000;
    o.on_timer(Some(&s), later);
    assert_eq!(o.state(), OtherState::Idle);
    // R, in Done, initiates and names its PREVIOUS key: the session is normal.
    let named = r.key_to_name().expect("a key").id;
    assert_eq!(named, v8_key_id());
    assert!(o.key_named(&named).is_some());
    let s3 = normal(3);
    assert!(o.on_established(&s3, Some(&named), later).send.is_empty());
    // The handshake used the previous key: R resends the kept PK3 on the new session.
    let out = r.on_established(&P, &s3, Some(&named), Some(&s3), || random_r(9), later);
    assert_eq!(only(&out), (3, lost_pk3.clone()));
    assert_eq!(r.state(), RefresherState::Done);
    // O no longer knows that xid: PK_REQ, once per session.
    let out = o.on_frame(&P, &s3, &lost_pk3, Some(&s3), || random_o(9), later);
    assert_eq!(only(&out), (3, Frame::PkReq));
    assert!(
        o.on_frame(&P, &s3, &lost_pk3, Some(&s3), || random_o(9), later)
            .send
            .is_empty()
    );
    // R takes it as a trigger and starts exchange 3, which commits.
    let out = r.on_frame(&P, &s3, &Frame::PkReq, Some(&s3), || random_r(3), later);
    let pk1 = only(&out).1;
    assert_eq!(r.state(), RefresherState::AwaitPk2);
    let pk3 = until_pk3(&mut r, &mut o, &s3, &pk1, 3, later);
    let ack = only(&o.on_frame(&P, &s3, &pk3, Some(&s3), || random_o(9), later)).1;
    r.on_frame(&P, &s3, &ack, Some(&s3), || random_r(9), later);
    assert_eq!(r.state(), RefresherState::Idle);
    assert_eq!(
        o.store().current().expect("current").id,
        r.store().current().expect("current").id
    );
    // The stored keys: the lost exchange's key (2) was replaced at R by 3; O went from
    // 1 to the new one.
    assert_eq!(o.store().previous().expect("previous").id, v8_key_id());
    assert_eq!(r.store().previous().expect("previous").id, second);
}

#[test]
fn v17_after_pk_ack_r_names_the_new_key_and_nothing_more_runs() {
    // The two machines alone, after a first contact; tests/clocked.rs replays V17.
    let every = v8_key_id();
    let (mut r, mut o) = first_contact();
    // Ten sessions initiated by R only, every 10 s.
    for k in 0..10u32 {
        let now = 1_000 + 10_000 * u64::from(k);
        let named = r.key_to_name().expect("a key").id;
        assert_eq!(named, every);
        let s = normal(10 + k);
        assert!(o.key_named(&named).is_some());
        assert_eq!(o.on_established(&s, Some(&named), now), Out::default());
        assert_eq!(
            r.on_established(&P, &s, Some(&named), Some(&s), || random_r(9), now),
            Out::default()
        );
        assert_eq!(
            r.on_timer(&P, Some(&s), || random_r(9), now + 6_000),
            Out::default()
        );
        assert_eq!(
            o.on_timer(Some(&s), now + 6_000),
            Out::default(),
            "the key is fresh: O doesn't ask"
        );
    }
    assert_eq!(r.state(), RefresherState::Idle);
    assert_eq!(o.state(), OtherState::Idle);
}

#[test]
fn n34_o_takes_pair_key_frames_from_one_session_only() {
    let (mut r, mut o) = first_contact();
    // A real refresh on the normal session is between PK2 and PK3.
    let good = normal(2);
    r.kem_keys_changed(pair(true));
    let pk1 = only(&r.on_timer(&P, Some(&good), || random_r(2), 1_000)).1;
    let pk3 = until_pk3(&mut r, &mut o, &good, &pk1, 2, 1_000);
    let pending = o.pending_id().expect("pending");
    // An impostor holding only R's X25519 key opens a restricted session and sends a
    // PK1 with a new xid, and a PK3.
    let bad = SessionInfo::new(66, SessionKind::Restricted, [0x66; 32], ELSEWHERE);
    let impostor_pk1 = Frame::Pk1 {
        xid: [0x66; 8],
        ct_r: Box::new([0x66; 1088]),
    };
    let out = o.on_frame(&P, &bad, &impostor_pk1, Some(&good), || random_o(9), 1_100);
    assert!(out.ignored && out.send.is_empty() && out.erase_sessions.is_empty());
    assert_eq!(o.pending_id(), Some(pending), "O keeps its pending key");
    let out = o.on_frame(
        &P,
        &bad,
        &Frame::Pk3 {
            xid: [0x66; 8],
            tag_r: [0; 32],
        },
        Some(&good),
        || random_o(9),
        1_100,
    );
    assert!(out.ignored && out.send.is_empty() && !out.alarm);
    // The real PK3 commits it.
    let out = o.on_frame(&P, &good, &pk3, Some(&good), || random_o(9), 1_200);
    assert!(matches!(only(&out).1, Frame::PkAck { .. }));
    assert_eq!(o.store().current().expect("current").id, pending);
    // The same with only a control-only session as the better one.
    let control = SessionInfo::new(3, SessionKind::ControlOnly, [3; 32], HERE);
    let out = o.on_frame(
        &P,
        &bad,
        &impostor_pk1,
        Some(&control),
        || random_o(9),
        2_000,
    );
    assert!(out.ignored);
    assert_eq!(o.state(), OtherState::Idle);
    // R's side of the same test: a PK_REQ from a restricted session is ignored while a
    // better one exists, and a restricted session is then no trigger.
    r.on_frame(
        &P,
        &good,
        &Frame::PkAck { xid: [0xB2; 8] },
        Some(&good),
        || random_r(9),
        2_000,
    );
    assert_eq!(r.state(), RefresherState::Idle);
    let out = r.on_frame(
        &P,
        &bad,
        &Frame::PkReq,
        Some(&good),
        || random_r(3),
        100_000,
    );
    assert!(out.ignored && out.send.is_empty());
    let out = r.on_established(&P, &bad, None, Some(&good), || random_r(3), 100_000);
    assert!(
        out.send.is_empty(),
        "no exchange runs in a restricted session beside a normal one"
    );
}

#[test]
fn n34b_a_machine_that_lost_its_keys_waits_for_the_stale_session_to_end() {
    let (_, mut o) = first_contact();
    // R was reimaged: no keys. O still holds a normal session with the old process.
    let mut r = Refresher::new(pair(true), KeyStore::default());
    let stale = normal(2);
    let s = restricted(5);
    let pk1 = only(&r.on_established(&P, &s, None, Some(&s), || random_r(2), 0)).1;
    let out = o.on_frame(&P, &s, &pk1, Some(&stale), || random_o(2), 0);
    assert!(out.ignored && out.send.is_empty());
    assert_eq!(o.state(), OtherState::Idle);
    // The stale session is gone (at most 180 s after it was made): the best session is
    // now the restricted one, and the next PK1 is answered.
    let out = o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), 180_000);
    assert!(matches!(only(&out).1, Frame::Pk2 { .. }));
    // O's stored key was not disturbed meanwhile.
    assert_eq!(o.store().current().expect("current").id, v8_key_id());
}

#[test]
fn without_a_better_session_a_new_xid_replaces_the_pending_key() {
    let (mut r, mut o) = machines();
    let s = restricted(1);
    let pk1 = only(&r.on_established(&P, &s, None, Some(&s), || random_r(1), 0)).1;
    o.on_frame(&P, &s, &pk1, Some(&s), || random_o(1), 0);
    let first = o.pending_id().expect("pending");
    // R abandoned and started again on its next session.
    r.on_session_erased(1);
    let s2 = restricted(2);
    let pk1 = only(&r.on_established(&P, &s2, None, Some(&s2), || random_r(2), 31_000)).1;
    let out = o.on_frame(&P, &s2, &pk1, Some(&s2), || random_o(2), 31_000);
    assert!(matches!(only(&out), (2, Frame::Pk2 { .. })));
    assert_ne!(o.pending_id().expect("pending"), first);
}

#[test]
fn pk_req_is_a_trigger_only_sixty_seconds_after_the_last_exchange_began() {
    let (mut r, _) = first_contact();
    let s = normal(2);
    assert!(
        r.on_frame(&P, &s, &Frame::PkReq, Some(&s), || random_r(2), 59_999)
            .send
            .is_empty()
    );
    let out = r.on_frame(&P, &s, &Frame::PkReq, Some(&s), || random_r(2), 60_000);
    assert!(matches!(only(&out).1, Frame::Pk1 { .. }));
    // While that exchange runs, another PK_REQ is dropped.
    assert!(
        r.on_frame(&P, &s, &Frame::PkReq, Some(&s), || random_r(3), 200_000)
            .send
            .is_empty()
    );
}

#[test]
fn keys_read_from_disk_are_refreshed_at_the_first_session() {
    let (old_r, old_o) = first_contact();
    let key = |store: &KeyStore| {
        StoredKey::loaded(&P, Zeroizing::new(*store.current().expect("stored").key))
    };
    // R restarted: the first session with O, a normal one, refreshes.
    let mut r = Refresher::new(pair(true), KeyStore::new(Some(key(old_r.store())), None));
    let s = normal(2);
    let named = r.key_to_name().expect("a key").id;
    assert_eq!(named, v8_key_id());
    let out = r.on_established(&P, &s, Some(&named), Some(&s), || random_r(2), 0);
    assert!(matches!(only(&out), (2, Frame::Pk1 { .. })));
    // O restarted and R did not: O asks, once per session, 5 s after Established if no
    // PK1 came.
    let mut o = Other::new(pair(false), KeyStore::new(Some(key(old_o.store())), None));
    assert!(o.on_established(&s, Some(&named), 0).send.is_empty());
    assert!(o.on_timer(Some(&s), 4_999).send.is_empty());
    assert_eq!(only(&o.on_timer(Some(&s), 5_000)), (2, Frame::PkReq));
    assert!(
        o.on_timer(Some(&s), 9_000).send.is_empty(),
        "once per session"
    );
    // If a PK1 came within the 5 s, it does not ask.
    let mut o = Other::new(pair(false), KeyStore::new(Some(key(old_o.store())), None));
    o.on_established(&s, Some(&named), 0);
    let pk1 = only(&out).1;
    o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), 1_000);
    o.on_timer(Some(&s), 31_000);
    assert!(o.on_timer(Some(&s), 700_000).send.is_empty());
}

#[test]
fn the_previous_key_is_erased_after_the_first_handshake_with_the_new_one() {
    let (mut r, mut o) = first_contact();
    let s = normal(2);
    r.kem_keys_changed(pair(true));
    let pk1 = only(&r.on_timer(&P, Some(&s), || random_r(2), 1_000)).1;
    let pk3 = until_pk3(&mut r, &mut o, &s, &pk1, 2, 1_000);
    let ack = only(&o.on_frame(&P, &s, &pk3, Some(&s), || random_o(9), 1_000)).1;
    r.on_frame(&P, &s, &ack, Some(&s), || random_r(9), 1_000);
    assert_eq!(r.store().previous().expect("kept").id, v8_key_id());
    assert_eq!(o.store().previous().expect("kept").id, v8_key_id());
    // Both still accept a handshake that names the previous key.
    assert!(r.key_named(&v8_key_id()).is_some() && o.key_named(&v8_key_id()).is_some());
    // A handshake completes with the new key: the previous one goes, at both.
    let new = r.key_to_name().expect("a key").id;
    assert_ne!(new, v8_key_id());
    let s3 = normal(3);
    assert!(
        r.on_established(&P, &s3, Some(&new), Some(&s3), || random_r(9), 2_000)
            .stored_changed
    );
    assert!(o.on_established(&s3, Some(&new), 2_000).stored_changed);
    assert!(r.store().previous().is_none() && o.store().previous().is_none());
    assert!(r.key_named(&v8_key_id()).is_none());
}

#[test]
fn more_than_three_wrong_tags_a_minute_mute_that_address_and_no_other() {
    let (mut r, mut o) = first_contact();
    r.kem_keys_changed(pair(true));
    // Four exchanges whose PK3 arrives with a wrong tag from one address.
    for k in 0..4u32 {
        let now = 1_000 * u64::from(k);
        let s = SessionInfo::new(20 + k, SessionKind::Normal, [k as u8; 32], ELSEWHERE);
        let pk1 = Frame::Pk1 {
            xid: [k as u8 + 1; 8],
            ct_r: Box::new([9; 1088]),
        };
        let out = o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), now);
        assert!(matches!(only(&out).1, Frame::Pk2 { .. }));
        let out = o.on_frame(
            &P,
            &s,
            &Frame::Pk3 {
                xid: [k as u8 + 1; 8],
                tag_r: [0; 32],
            },
            Some(&s),
            || random_o(9),
            now,
        );
        assert!(out.alarm, "wrong tag {k}");
    }
    // Pair-key frames from sessions at that address are now ignored for 60 s.
    let there = SessionInfo::new(30, SessionKind::Normal, [30; 32], ELSEWHERE);
    let pk1 = Frame::Pk1 {
        xid: [0x77; 8],
        ct_r: Box::new([9; 1088]),
    };
    assert!(
        o.on_frame(&P, &there, &pk1, Some(&there), || random_o(2), 10_000)
            .ignored
    );
    // The real pair, at another address, refreshes meanwhile.
    let s = normal(2);
    let pk1 = only(&r.on_timer(&P, Some(&s), || random_r(2), 10_000)).1;
    let pk3 = until_pk3(&mut r, &mut o, &s, &pk1, 2, 10_000);
    assert!(matches!(
        only(&o.on_frame(&P, &s, &pk3, Some(&s), || random_o(9), 10_000)).1,
        Frame::PkAck { .. }
    ));
    // After the 60 s the address is heard again.
    let pk1 = Frame::Pk1 {
        xid: [0x78; 8],
        ct_r: Box::new([9; 1088]),
    };
    assert!(
        !o.on_frame(&P, &there, &pk1, Some(&there), || random_o(3), 63_001)
            .ignored
    );
    // The stored keys were never touched by the wrong tags.
    assert_eq!(o.store().previous().expect("kept").id, v8_key_id());
}

/// One wrong `PK3` at O on a session whose handshake came from `origin`, exchange `k`.
fn wrong_tag_from(o: &mut Other, k: u32, origin: [u8; 16], now: u64) -> Out {
    let s = SessionInfo::new(40 + k, SessionKind::Normal, [0x40 + k as u8; 32], origin);
    let xid = [0x40 + k as u8; 8];
    let pk1 = Frame::Pk1 {
        xid,
        ct_r: Box::new([9; 1088]),
    };
    let out = o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), now);
    assert!(matches!(only(&out).1, Frame::Pk2 { .. }), "exchange {k}");
    let wrong = Frame::Pk3 {
        xid,
        tag_r: [0; 32],
    };
    let out = o.on_frame(&P, &s, &wrong, Some(&s), || random_o(9), now);
    assert!(out.alarm, "wrong tag {k}");
    out
}

/// Whether O ignores a `PK1` on a session whose handshake came from `origin`.
fn ignored_from(o: &mut Other, id: u32, origin: [u8; 16], now: u64) -> bool {
    let s = SessionInfo::new(id, SessionKind::Normal, [id as u8; 32], origin);
    let pk1 = Frame::Pk1 {
        xid: [id as u8; 8],
        ct_r: Box::new([9; 1088]),
    };
    o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), now)
        .ignored
}

/// 2001:2:0:`net`::`host`, an address of the benchmarking prefix.
fn v6(net: u8, host: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[..4].copy_from_slice(&[0x20, 0x01, 0x00, 0x02]);
    a[7] = net;
    a[15] = host;
    a
}

/// 198.18.0.`host`, IPv4-mapped.
fn v4(host: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[10] = 0xff;
    a[11] = 0xff;
    a[12..].copy_from_slice(&[198, 18, 0, host]);
    a
}

#[test]
fn a_wrong_tag_names_its_counted_address_and_the_end_of_its_mute() {
    // §8.6 (draft 104): the alarm names the address the wrong tag was counted against,
    // and whether pair-key frames from that address are being ignored.
    let (_, mut o) = first_contact();
    // An IPv4 source is named as itself, and one wrong tag mutes nothing.
    let out = wrong_tag_from(&mut o, 0, v4(7), 1_000);
    assert_eq!(
        out.wrong_tag,
        Some(WrongTag {
            address: v4(7),
            muted_until_ms: None
        })
    );
    // An IPv6 source is named as its /64: the host is no part of it.
    let out = wrong_tag_from(&mut o, 1, v6(3, 9), 2_000);
    assert_eq!(
        out.wrong_tag,
        Some(WrongTag {
            address: v6(3, 0),
            muted_until_ms: None
        })
    );
    // The fourth within 60 s from one address mutes it, and says until when.
    for k in 2..4u32 {
        let out = wrong_tag_from(&mut o, k, v4(7), 1_000 + 1_000 * u64::from(k));
        assert_eq!(
            out.wrong_tag.expect("named").muted_until_ms,
            None,
            "wrong tag {k}"
        );
    }
    let out = wrong_tag_from(&mut o, 4, v4(7), 6_000);
    assert_eq!(
        out.wrong_tag,
        Some(WrongTag {
            address: v4(7),
            muted_until_ms: Some(66_000)
        })
    );
    // A step with no wrong tag names none.
    let s = normal(60);
    let pk1 = Frame::Pk1 {
        xid: [0x60; 8],
        ct_r: Box::new([9; 1088]),
    };
    let out = o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), 7_000);
    assert!(!out.alarm && out.wrong_tag.is_none());
}

#[test]
fn wrong_tags_from_addresses_of_one_ipv6_64_are_counted_together() {
    // §8.6 (draft 47): "one address" is an IPv4 address or the /64 of an IPv6 one.
    let (_, mut o) = first_contact();
    // Four wrong tags, each from another address of one /64: no address had two.
    for k in 0..4u32 {
        assert!(!ignored_from(
            &mut o,
            80 + k,
            v6(1, 9),
            1_000 * u64::from(k)
        ));
        wrong_tag_from(&mut o, k, v6(1, 1 + k as u8), 1_000 * u64::from(k));
    }
    // The whole /64 is ignored for 60 s from the fourth: an address that sent none too.
    assert!(ignored_from(&mut o, 90, v6(1, 9), 10_000));
    assert!(ignored_from(&mut o, 91, v6(1, 1), 62_999));
    assert!(!ignored_from(&mut o, 92, v6(1, 9), 63_000));
    // The /64 beside it was never counted.
    assert!(!ignored_from(&mut o, 93, v6(2, 1), 10_000));
}

#[test]
fn wrong_tags_from_ipv4_neighbours_are_counted_apart() {
    let (_, mut o) = first_contact();
    // Three from each of two IPv4 addresses that differ in their last byte: six in
    // all, and neither address has more than three.
    for k in 0..6u32 {
        wrong_tag_from(&mut o, k, v4(1 + (k % 2) as u8), 1_000 * u64::from(k));
    }
    assert!(!ignored_from(&mut o, 90, v4(1), 10_000));
    assert!(!ignored_from(&mut o, 91, v4(2), 10_000));
    // The fourth from one of them mutes that one alone.
    wrong_tag_from(&mut o, 6, v4(1), 11_000);
    assert!(ignored_from(&mut o, 92, v4(1), 12_000));
    assert!(!ignored_from(&mut o, 93, v4(2), 12_000));
}

#[test]
fn wrong_tags_from_two_relayed_names_of_one_pair_are_counted_together() {
    // Relay §5: a name is `FF`, seven bytes of the pair (hub, the peer named), eight of
    // the path. Two paths of one peer through one hub share the count; another peer's
    // name does not.
    let name = |pair: u8, path: u8| {
        let mut a = [0u8; 16];
        a[0] = 0xFF;
        a[1..8].copy_from_slice(&[pair; 7]);
        a[8..].copy_from_slice(&[path; 8]);
        a
    };
    let (_, mut o) = first_contact();
    for k in 0..4u32 {
        wrong_tag_from(
            &mut o,
            k,
            name(0xC1, 0x10 + (k % 2) as u8),
            1_000 * u64::from(k),
        );
    }
    // Lanes of that pair that sent nothing are ignored with the rest.
    assert!(ignored_from(&mut o, 90, name(0xC1, 0x33), 10_000));
    // Another member's name through the same hub is heard (EN22).
    assert!(!ignored_from(&mut o, 91, name(0xA1, 0x10), 10_000));
}

/// V16b: the reference's machine-level vector. O in Idle, whose last committed xid is
/// V8's, is given exchange 2's `PK3` on a normal session and answers `PK_REQ`, once; R
/// in Done, more than 60 s after its exchange began, takes that as a trigger and sends
/// a `PK1` with a new xid.
#[test]
fn v16b_the_stale_pk3_for_the_two_machines_alone() {
    let file = vector("v16b-stale-pk3-machines");
    let (mut r, mut o) = first_contact();
    let s = normal(3);
    // O: the reference's PK3, with an xid O never saw.
    let body = file.get("PK3 given to O (body: xid ‖ tag_R)").bytes();
    let pk3 = Frame::decode(0x03, &body).expect("a PK3");
    assert!(matches!(&pk3, Frame::Pk3 { xid, .. } if xid == &[0xB2; 8]));
    assert_eq!(file.get("O's answer").text(), "PK_REQ (empty body)");
    let out = o.on_frame(&P, &s, &pk3, Some(&s), || random_o(9), 1_000);
    assert_eq!(only(&out), (3, Frame::PkReq));
    assert!(Frame::PkReq.body().is_empty());
    assert_eq!(file.get("O's answer to the second PK3").text(), "nothing");
    assert_eq!(
        o.on_frame(&P, &s, &pk3, Some(&s), || random_o(9), 1_000),
        Out::default()
    );
    // R: in Done after exchange 2, whose PK3 never arrived.
    r.kem_keys_changed(pair(true));
    let pk1 = only(&r.on_timer(&P, Some(&s), || random_r(2), 1_000)).1;
    let mut other = Other::new(pair(false), KeyStore::default());
    let pk2 = only(&other.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), 1_000)).1;
    r.on_frame(&P, &s, &pk2, Some(&s), || random_r(9), 1_000);
    assert_eq!(r.state(), RefresherState::Done);
    // Sixty seconds after that exchange began, the PK_REQ is a trigger: exchange 3.
    let out = r.on_frame(&P, &s, &Frame::PkReq, Some(&s), || random_r(3), 61_000);
    let (_, pk1) = only(&out);
    same(
        "R's PK1",
        &pk1.body(),
        file.get("R's answer to PK_REQ: PK1 (body: xid ‖ ct_R)"),
    );
    assert!(matches!(&pk1, Frame::Pk1 { xid, .. } if xid[..] == file.get("new xid").bytes()[..]));
}

/// O restarts in the middle of a first contact. Its new restricted session is
/// Established at R just before the old one, which the exchange runs in, is erased.
/// The exchange starts again at once on the session already there, from one timer call.
#[test]
fn an_exchange_abandoned_for_an_erased_session_starts_again_on_the_session_already_there() {
    let (mut r, _) = machines();
    let s1 = restricted(1);
    let first = only(&r.on_established(&P, &s1, None, Some(&s1), || random_r(1), 0)).1;
    assert_eq!(r.state(), RefresherState::AwaitPk2);
    // The new session comes first: an exchange is under way, so it starts nothing.
    let s2 = restricted(2);
    let out = r.on_established(&P, &s2, None, Some(&s2), || random_r(2), 1_000);
    assert!(out.send.is_empty());
    assert_eq!(r.state(), RefresherState::AwaitPk2);
    // Then the old one is erased: abandoned, and the timer is due at once.
    r.on_session_erased(1);
    assert_eq!(r.state(), RefresherState::Idle);
    assert_eq!(r.next_deadline(), Some(0));
    let out = r.on_timer(&P, Some(&s2), || random_r(2), 1_000);
    let (on, pk1) = only(&out);
    assert_eq!(on, 2, "on the session already there");
    assert!(matches!(&pk1, Frame::Pk1 { .. }));
    assert_ne!(pk1, first, "a new exchange");
    assert_eq!(r.state(), RefresherState::AwaitPk2);
    assert_ne!(r.next_deadline(), Some(0), "once");
}

/// The same with no session left: the one timer call starts nothing and does not come
/// again; the next Established session starts the exchange, as before.
#[test]
fn an_abandoned_exchange_with_no_session_left_waits_for_the_next() {
    let (mut r, _) = machines();
    let s1 = restricted(1);
    r.on_established(&P, &s1, None, Some(&s1), || random_r(1), 0);
    r.on_session_erased(1);
    assert_eq!(r.next_deadline(), Some(0));
    let out = r.on_timer(&P, None, || random_r(2), 1_000);
    assert!(out.send.is_empty());
    assert_eq!(r.next_deadline(), None, "no spinning: the trigger waits");
    let s2 = restricted(2);
    let out = r.on_established(&P, &s2, None, Some(&s2), || random_r(2), 5_000);
    assert_eq!(only(&out).0, 2);
}

/// K5P draft 35, N46: R has committed on the first restricted session (Done)
/// when the second of a simultaneous first contact becomes Established. An exchange is
/// still under way, so nothing starts. Once the session it committed on is gone, a
/// restricted session that becomes Established is a trigger again.
#[test]
fn n46_done_on_a_restricted_session_that_still_exists_is_an_exchange_under_way() {
    let (mut r, mut o) = machines();
    let s1 = restricted(1);
    let pk1 = only(&r.on_established(&P, &s1, None, Some(&s1), || random_r(1), 0)).1;
    until_pk3(&mut r, &mut o, &s1, &pk1, 1, 0);
    assert_eq!(r.state(), RefresherState::Done);
    let s2 = restricted(2);
    let out = r.on_established(&P, &s2, None, Some(&s1), || random_r(2), 100);
    assert!(out.send.is_empty(), "no second exchange");
    assert_eq!(r.state(), RefresherState::Done);
    // Nothing was left pending either: a timer call starts nothing.
    let out = r.on_timer(&P, Some(&s1), || random_r(2), 200);
    assert!(out.send.is_empty());
    assert_eq!(r.state(), RefresherState::Done);
    // The session it committed on is erased (O restarted): the next one is a trigger.
    r.on_session_erased(1);
    assert_eq!(r.state(), RefresherState::Done);
    let s3 = restricted(3);
    let out = r.on_established(&P, &s3, None, Some(&s3), || random_r(3), 300);
    let (on, frame) = only(&out);
    assert_eq!(on, 3);
    assert!(matches!(frame, Frame::Pk1 { .. }));
    assert_eq!(r.state(), RefresherState::AwaitPk2);
}

/// §8.4 (L539, draft 57): R ignores a `PK_REQ` on a restricted session while a normal
/// or control-only session with O counts, also one in which no exchange may run (a
/// previous session, one made with a previous static key): the endpoint gives that one
/// as `best`, marked [`SessionInfo::no_exchange`]. Counted as ignored; nothing is sent.
/// Mutation caught: "R's PK_REQ test leaves out a session no exchange runs in".
#[test]
fn r_ignores_pk_req_on_a_restricted_session_beside_a_session_that_counts_with_no_exchange() {
    let (mut r, _) = first_contact();
    let s = restricted(5);
    let counts = normal(4).no_exchange();
    let out = r.on_frame(&P, &s, &Frame::PkReq, Some(&counts), || random_r(2), 61_000);
    assert!(out.ignored, "the PK_REQ is ignored and counted");
    assert!(out.send.is_empty(), "no exchange starts: {:?}", out.send);
    assert_eq!(r.state(), RefresherState::Idle);
}

/// §8.4 (L539, draft 57): "an exchange that is owed waits for a session made with
/// current keys." With only a session that counts and carries no exchange, R starts
/// nothing, in it or in the restricted session; when a normal session in which one may
/// run is the best, the owed exchange starts there.
/// Mutation caught: "an exchange runs in a session marked no_exchange".
#[test]
fn an_owed_exchange_waits_while_only_a_session_with_no_exchange_counts() {
    let (mut r, _) = first_contact();
    let counts = normal(4).no_exchange();
    r.request();
    let out = r.on_timer(&P, Some(&counts), || random_r(2), 61_000);
    assert!(out.send.is_empty(), "nothing starts: {:?}", out.send);
    assert_eq!(r.state(), RefresherState::Idle);
    let s = normal(6);
    let (on, pk1) = only(&r.on_timer(&P, Some(&s), || random_r(2), 62_000));
    assert_eq!(on, 6, "the owed exchange starts in the normal session");
    assert!(matches!(pk1, Frame::Pk1 { .. }));
}

/// N71 (K5P §8.4, draft 70): O's check of an old key is read at one instant, the
/// session's 5 s mark, and is a deadline only when it can fire there. O's key was made
/// at 0 (the first contact); the session becomes Established when the key has the
/// row's age, and the row's seconds count from there.
#[test]
fn n71_os_check_of_an_old_key_is_read_at_the_sessions_five_second_mark() {
    const HOUR: u64 = 3_600_000;
    let begin = |age_ms: u64| {
        let (_, mut o) = first_contact();
        let s = normal(2);
        let named = o.key_to_name().expect("a key").id;
        assert!(o.on_established(&s, Some(&named), age_ms).send.is_empty());
        (o, s, named)
    };
    // (a) The key was made 1 hour before: nothing at 5 s, and no deadline at 5 s (or at
    // any instant: nothing of this session's is due).
    let (mut o, s, _) = begin(HOUR);
    assert_eq!(o.next_deadline(), None, "(a)");
    assert!(o.on_timer(Some(&s), HOUR + 5_000).send.is_empty(), "(a)");
    assert!(o.on_timer(Some(&s), HOUR + 60_000).send.is_empty(), "(a)");
    // (b) 26 hours before: PK_REQ at 5 s, once.
    let (mut o, s, _) = begin(26 * HOUR);
    assert_eq!(o.next_deadline(), Some(26 * HOUR + 5_000), "(b)");
    assert!(
        o.on_timer(Some(&s), 26 * HOUR + 4_999).send.is_empty(),
        "(b)"
    );
    assert_eq!(
        only(&o.on_timer(Some(&s), 26 * HOUR + 5_000)),
        (2, Frame::PkReq),
        "(b)"
    );
    assert_eq!(o.next_deadline(), None, "(b): once");
    assert!(
        o.on_timer(Some(&s), 26 * HOUR + 9_000).send.is_empty(),
        "(b): once"
    );
    // (c) 25 h 59 min before: the key turns 26 hours old 60 s into the session.
    // Nothing at 5 s, nothing at 60 s, no deadline at either; a second session becomes
    // Established at 130 s and its mark, at 135 s, reads the key: PK_REQ on it.
    let t0 = 26 * HOUR - 60_000;
    let (mut o, s, named) = begin(t0);
    assert_eq!(o.next_deadline(), None, "(c): not old at the mark");
    assert!(o.on_timer(Some(&s), t0 + 5_000).send.is_empty(), "(c)");
    assert!(
        o.on_timer(Some(&s), t0 + 60_000).send.is_empty(),
        "(c): 26 hours old now"
    );
    assert!(o.on_timer(Some(&s), t0 + 129_000).send.is_empty(), "(c)");
    assert_eq!(
        o.next_deadline(),
        None,
        "(c): the age is no clock of its own"
    );
    let second = normal(3);
    assert!(
        o.on_established(&second, Some(&named), t0 + 130_000)
            .send
            .is_empty()
    );
    assert_eq!(o.next_deadline(), Some(t0 + 135_000), "(c)");
    assert!(
        o.on_timer(Some(&second), t0 + 134_999).send.is_empty(),
        "(c)"
    );
    assert_eq!(
        only(&o.on_timer(Some(&second), t0 + 135_000)),
        (3, Frame::PkReq),
        "(c)"
    );
    // The same key, and a machine first run long after the mark: the mark is read with
    // the key's age AT the mark, so nothing is sent.
    let (mut o, s, _) = begin(t0);
    assert!(
        o.on_timer(Some(&s), t0 + 70_000).send.is_empty(),
        "read late, as at 5 s"
    );
    assert!(o.on_timer(Some(&s), t0 + 80_000).send.is_empty());
    // (d) As (b), and a PK1 arrives at 2 s: no PK_REQ, and no deadline for one; the
    // exchange runs.
    let (mut r, mut o) = first_contact();
    let s = normal(2);
    let named = o.key_to_name().expect("a key").id;
    let t0 = 26 * HOUR;
    o.on_established(&s, Some(&named), t0);
    let out = r.on_established(&P, &s, Some(&named), Some(&s), || random_r(2), t0);
    let pk1 = only(&out).1;
    assert!(
        matches!(pk1, Frame::Pk1 { .. }),
        "R refreshes a key 24 hours old"
    );
    let out = o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), t0 + 2_000);
    assert!(
        matches!(only(&out).1, Frame::Pk2 { .. }),
        "(d): the exchange runs"
    );
    for at in [t0 + 5_000, t0 + 40_000, t0 + 700_000] {
        let out = o.on_timer(Some(&s), at);
        assert!(
            !out.send.iter().any(|(_, f)| *f == Frame::PkReq),
            "(d): no PK_REQ at {at}"
        );
    }
    // The mark is one instant, and the row is O's in Idle (§8.4): a session whose mark
    // finds O in an exchange has had its reading. The exchange of (d) never ends (no
    // `PK3` comes); a second session becomes Established at 10 s, with no `PK1` on it;
    // its mark, at 15 s, finds O not Idle. O gives the exchange up later and is Idle
    // again with the old key: nothing is sent on that session then, or after.
    let (mut r, mut o) = first_contact();
    o.on_established(&s, Some(&named), t0);
    let out = r.on_established(&P, &s, Some(&named), Some(&s), || random_r(2), t0);
    let out = o.on_frame(&P, &s, &only(&out).1, Some(&s), || random_o(2), t0 + 2_000);
    assert!(
        matches!(only(&out).1, Frame::Pk2 { .. }),
        "O is in an exchange"
    );
    let second = normal(3);
    o.on_established(&second, Some(&named), t0 + 10_000);
    for at in [
        t0 + 15_000,
        t0 + 40_000,
        t0 + 632_000,
        t0 + 633_000,
        t0 + 700_000,
        t0 + 1_400_000,
    ] {
        let out = o.on_timer(Some(&second), at);
        assert!(
            !out.send.iter().any(|(_, f)| *f == Frame::PkReq),
            "a mark that found O in an exchange is not read again: PK_REQ at {at}"
        );
    }
    assert_eq!(
        o.next_deadline(),
        None,
        "O is Idle again, and nothing of that session's is due"
    );
    // (e) As (a), and O's process restarted since the key was made: PK_REQ at 5 s.
    let (_, old) = first_contact();
    let key = StoredKey::loaded(
        &P,
        Zeroizing::new(*old.store().current().expect("stored").key),
    );
    let named = key.id;
    let mut o = Other::new(pair(false), KeyStore::new(Some(key), None));
    o.on_established(&s, Some(&named), HOUR);
    assert_eq!(o.next_deadline(), Some(HOUR + 5_000), "(e)");
    assert_eq!(
        only(&o.on_timer(Some(&s), HOUR + 5_000)),
        (2, Frame::PkReq),
        "(e)"
    );
}

// ---- Draft 78: pair-key frames go on the session §5's rule picks ----

/// R and O after a first contact, both restarted with V8's key on disk, and the `PK1`
/// of exchange 2 that R sends on the normal session 2 (its first session refreshes).
fn refresh_on_session_2() -> (Refresher, Other, SessionInfo, Frame, [u8; 8]) {
    let (old_r, old_o) = first_contact();
    let key = |store: &KeyStore| {
        StoredKey::loaded(&P, Zeroizing::new(*store.current().expect("stored").key))
    };
    let mut r = Refresher::new(pair(true), KeyStore::new(Some(key(old_r.store())), None));
    let o = Other::new(pair(false), KeyStore::new(Some(key(old_o.store())), None));
    let s = normal(2);
    let named = r.key_to_name().expect("a key").id;
    let out = r.on_established(&P, &s, Some(&named), Some(&s), || random_r(2), 0);
    let (on, pk1) = only(&out);
    assert_eq!(on, 2);
    assert!(matches!(&pk1, Frame::Pk1 { xid, .. } if xid == &[0xB2; 8]));
    (r, o, s, pk1, named)
}

/// §8.4's row (draft 78): R in AwaitPK2 in a normal session; a newer normal session
/// becomes Established. R abandons that exchange and starts a new one, with a new
/// `xid`, on the session the rule picks now. No `PK1` goes on the older session again,
/// and a `PK2` of the abandoned exchange is dropped.
#[test]
fn n83_r_in_await_pk2_abandons_for_a_newer_session_and_starts_again_there() {
    let (mut r, mut o, s, pk1, named) = refresh_on_session_2();
    let pk2_old = only(&o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), 0)).1;
    // A resend before the newer session: on the session the exchange runs in.
    assert_eq!(
        only(&r.on_timer(&P, Some(&s), || random_r(9), 500)),
        (2, pk1.clone())
    );
    // 130 s: session 3 becomes Established. It is the one the rule picks.
    let s3 = normal(3);
    let out = r.on_established(&P, &s3, Some(&named), Some(&s3), || random_r(3), 130_000);
    let (on, pk1_new) = only(&out);
    assert_eq!(on, 3, "the new exchange is on the session the rule picks");
    assert!(
        matches!(&pk1_new, Frame::Pk1 { xid, .. } if xid == &[0xB3; 8]),
        "a new xid"
    );
    assert_eq!(r.state(), RefresherState::AwaitPk2);
    // The PK2 of the abandoned exchange, on the older session: dropped.
    let out = r.on_frame(&P, &s, &pk2_old, Some(&s3), || random_r(9), 130_001);
    assert_eq!(out, Out::default(), "the abandoned exchange's PK2");
    assert_eq!(r.state(), RefresherState::AwaitPk2);
    // Every resend from now is the new PK1 on session 3.
    for _ in 0..4 {
        let at = r.next_deadline().expect("a resend is due");
        assert_eq!(
            only(&r.on_timer(&P, Some(&s3), || random_r(9), at)),
            (3, pk1_new.clone()),
            "at {at}"
        );
    }
    // The exchange finishes there: O takes the new PK1 in place of its pending key.
    let at = 140_000;
    let before = o.pending_id();
    let pk2 = only(&o.on_frame(&P, &s3, &pk1_new, Some(&s3), || random_o(3), at)).1;
    assert_ne!(
        o.pending_id(),
        before,
        "the new PK1 replaces the pending key"
    );
    let out = r.on_frame(&P, &s3, &pk2, Some(&s3), || random_r(9), at);
    assert!(matches!(only(&out), (3, Frame::Pk3 { .. })));
    assert_eq!(out.committed_on, Some(3));
    let ack = o.on_frame(&P, &s3, &only(&out).1, Some(&s3), || random_o(9), at);
    assert_eq!(only(&ack), (3, Frame::PkAck { xid: [0xB3; 8] }));
    assert_eq!(
        r.store().current().map(|k| k.id),
        o.store().current().map(|k| k.id),
        "one key at both"
    );
}

/// The same row where no exchange may run in the newer session (it was made with a
/// previous static key): the exchange is abandoned all the same, nothing is sent, and
/// the trigger stays for the next session.
#[test]
fn r_abandons_for_a_newer_session_in_which_no_exchange_runs_and_waits() {
    let (mut r, _, _, pk1, named) = refresh_on_session_2();
    let s3 = normal(3).no_exchange();
    let out = r.on_established(&P, &s3, Some(&named), Some(&s3), || random_r(3), 130_000);
    assert!(out.send.is_empty(), "nothing on either session: {out:?}");
    assert_eq!(r.state(), RefresherState::Idle, "abandoned");
    assert!(
        r.on_timer(&P, Some(&s3), || random_r(3), 130_500)
            .send
            .is_empty(),
        "no PK1 again on the older session, none on this one"
    );
    let s4 = normal(4);
    let out = r.on_established(&P, &s4, Some(&named), Some(&s4), || random_r(3), 140_000);
    let (on, again) = only(&out);
    assert_eq!(on, 4, "the trigger stayed");
    assert_ne!(again, pk1, "a new exchange");
}

/// What does NOT abandon it: the session the exchange runs in named again as the rule's
/// pick, and a restricted session that becomes Established beside it.
#[test]
fn r_keeps_its_exchange_while_its_session_is_the_one_the_rule_picks() {
    let (mut r, _, s, pk1, _) = refresh_on_session_2();
    let attacker = restricted(7);
    let out = r.on_established(&P, &attacker, None, Some(&s), || random_r(3), 1_000);
    assert_eq!(out, Out::default(), "a restricted session starts nothing");
    assert_eq!(r.state(), RefresherState::AwaitPk2);
    assert_eq!(
        only(&r.on_timer(&P, Some(&s), || random_r(9), 1_500)),
        (2, pk1),
        "the same PK1, in the same session"
    );
    // The row's event is a NORMAL or CONTROL-ONLY session becoming Established. A
    // restricted one is not, whatever session counts at that moment (here a previous
    // one, in which no exchange runs).
    let counts = normal(9).no_exchange();
    let out = r.on_established(
        &P,
        &restricted(8),
        None,
        Some(&counts),
        || random_r(3),
        2_000,
    );
    assert_eq!(out, Out::default());
    assert_eq!(r.state(), RefresherState::AwaitPk2, "not abandoned");
    // And its subject is an exchange in a normal or control-only session. One that
    // runs in a restricted session is left to that session's erasure, which the normal
    // session brings (§8.5): then it starts again, from the timer.
    let (mut r, _) = machines();
    let s1 = restricted(1);
    let first = only(&r.on_established(&P, &s1, None, Some(&s1), || random_r(1), 0));
    assert!(matches!(first, (1, Frame::Pk1 { .. })));
    let s2 = normal(2);
    let out = r.on_established(&P, &s2, None, Some(&s2), || random_r(2), 100);
    assert!(out.send.is_empty(), "nothing by this row: {out:?}");
    assert_eq!(r.state(), RefresherState::AwaitPk2);
    r.on_session_erased(1);
    let out = r.on_timer(&P, Some(&s2), || random_r(2), 100);
    assert!(
        matches!(only(&out), (2, Frame::Pk1 { .. })),
        "from the erasure"
    );
}

/// O's rows (drafts 78 and 79): `PK2` is sent again, in the session its `PK1` came in,
/// until a newer normal or control-only session has become Established; from then on
/// nothing is sent, and O keeps its pending key.
#[test]
fn n83_o_sends_pk2_again_until_a_newer_session_is_established() {
    let (_, mut o, s, pk1, _) = refresh_on_session_2();
    let pk2 = only(&o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), 0)).1;
    let pending = o.pending_id();
    assert!(pending.is_some());
    assert_eq!(only(&o.on_timer(Some(&s), 500)), (2, pk2.clone()));
    // A newer normal session becomes Established.
    let s3 = normal(3);
    assert!(o.on_established(&s3, None, 600).send.is_empty());
    for at in [1_500, 3_500, 7_500, 15_500, 23_500] {
        for best in [Some(&s3), Some(&s), None] {
            assert!(
                o.on_timer(best, at).send.is_empty(),
                "no PK2 on the older session at {at}"
            );
        }
    }
    assert_eq!(o.pending_id(), pending, "the pending key is kept");
    assert_eq!(o.state(), OtherState::AwaitPk3);
    // The same PK1 again in its own session is still answered there (§8.2): that is
    // the row above it, and a previous session never reaches this machine (the
    // endpoint drops a PK1 on one).
    assert_eq!(
        only(&o.on_frame(&P, &s, &pk1, Some(&s3), || random_o(9), 24_000)),
        (2, pk2)
    );
}

/// Draft 79, O's row for `T`: nothing but a newer normal or control-only session stops
/// the `PK2`. A session `DEAD_AFTER` has judged dead is not a previous session: with no
/// newer one it still carries the `PK2` (V16, N43), whatever the rule picks then: no
/// session, a session in which no exchange runs, or a restricted one.
#[test]
fn d79_o_sends_pk2_again_on_a_session_judged_dead_with_no_newer_one() {
    let (_, mut o, s, pk1, _) = refresh_on_session_2();
    let pk2 = only(&o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), 0)).1;
    // The session is judged dead: the rule picks nothing.
    assert_eq!(only(&o.on_timer(None, 500)), (2, pk2.clone()));
    assert_eq!(
        only(&o.on_timer(Some(&s.no_exchange()), 1_500)),
        (2, pk2.clone())
    );
    // A restricted session becomes Established beside it: not a newer normal or
    // control-only one.
    let s5 = restricted(5);
    assert!(o.on_established(&s5, None, 2_000).send.is_empty());
    assert_eq!(only(&o.on_timer(Some(&s5), 3_500)), (2, pk2.clone()));
    // Its own session again (a second sight of the same Established session, as after
    // a promotion): not a newer one.
    assert!(o.on_established(&s, None, 4_000).send.is_empty());
    assert_eq!(only(&o.on_timer(Some(&s), 7_500)), (2, pk2));
    assert_eq!(o.state(), OtherState::AwaitPk3);
}

/// Draft 79, §8.4: when the rule picks no normal or control-only session, a frame that
/// an arriving frame caused goes on the restricted session that frame came in. In a
/// simultaneous first contact O holds the two restricted sessions in the other order
/// than R (N45): R runs the exchange in session 1, the one Established first at R,
/// and at O the one Established first is session 2. O's `PK_ACK` at the commit, its
/// `PK_ACK` for a `PK3` seen again, and its `PK_REQ` for a `PK3` it does not know all
/// go on session 1.
#[test]
fn d79_with_only_restricted_sessions_os_answers_go_on_the_session_the_pk3_came_in() {
    let (mut r, mut o) = machines();
    let s1 = restricted(1);
    let s2 = restricted(2);
    let pk1 = only(&r.on_established(&P, &s1, None, Some(&s1), || random_r(1), 0)).1;
    // At O the rule's restricted session is 2 throughout.
    let pk2 = only(&o.on_frame(&P, &s1, &pk1, Some(&s2), || random_o(1), 0)).1;
    let pk3 = only(&r.on_frame(&P, &s1, &pk2, Some(&s1), || random_r(9), 0)).1;
    let out = o.on_frame(&P, &s1, &pk3, Some(&s2), || random_o(9), 0);
    assert_eq!(only(&out), (1, Frame::PkAck { xid: [0x19; 8] }));
    assert_eq!(out.committed_on, Some(1));
    // The same PK3 again.
    let out = o.on_frame(&P, &s1, &pk3, Some(&s2), || random_o(9), 100);
    assert_eq!(only(&out), (1, Frame::PkAck { xid: [0x19; 8] }));
    // A PK3 O does not know.
    let stale = Frame::Pk3 {
        xid: [0x77; 8],
        tag_r: [0x78; 32],
    };
    let out = o.on_frame(&P, &s1, &stale, Some(&s2), || random_o(9), 200);
    assert_eq!(only(&out), (1, Frame::PkReq));
}

/// The same for R: its kept `PK3`, sent again for a `PK2` with the finished `xid`, goes
/// on the restricted session that `PK2` came in when the rule picks a restricted one.
#[test]
fn d79_with_only_restricted_sessions_rs_kept_pk3_goes_on_the_session_the_pk2_came_in() {
    let (mut r, mut o) = machines();
    let s1 = restricted(1);
    let s2 = restricted(2);
    let pk1 = only(&r.on_established(&P, &s1, None, Some(&s1), || random_r(1), 0)).1;
    let pk2 = only(&o.on_frame(&P, &s1, &pk1, Some(&s1), || random_o(1), 0)).1;
    let pk3 = only(&r.on_frame(&P, &s1, &pk2, Some(&s1), || random_r(9), 0)).1;
    assert_eq!(r.state(), RefresherState::Done);
    // O's PK2 again, on session 1, while the rule's restricted session at R is 2.
    let out = r.on_frame(&P, &s1, &pk2, Some(&s2), || random_r(9), 500);
    assert_eq!(only(&out), (1, pk3));
}

/// The corner draft 79 leaves to the rule: the causing frame came in on a session that
/// is NOT restricted (a previous normal one), and the rule picks a restricted session.
/// The frame goes where the rule picks, never back on the session it came in; and
/// nowhere when the rule picks nothing.
#[test]
fn d79_a_frame_caused_on_a_normal_session_goes_where_the_rule_picks() {
    let (mut r, mut o, s, pk1, _) = refresh_on_session_2();
    let pk3 = until_pk3(&mut r, &mut o, &s, &pk1, 2, 0);
    let s5 = restricted(5);
    let out = o.on_frame(&P, &s, &pk3, Some(&s5), || random_o(9), 1_000);
    assert_eq!(only(&out), (5, Frame::PkAck { xid: [0xB2; 8] }));
    assert_eq!(out.committed_on, Some(2));
    assert!(
        o.on_frame(&P, &s, &pk3, None, || random_o(9), 2_000)
            .send
            .is_empty(),
        "the rule picks nothing: nothing is sent"
    );
}

/// A frame tied to no session goes on the session the rule picks at the moment it is
/// sent, whichever session the frame that caused it arrived on (draft 78): O's `PK_ACK`
/// at the commit and for a `PK3` seen again, and its `PK_REQ` for a `PK3` it does not
/// know, once for each session it is SENT on.
#[test]
fn n83_os_pk_ack_and_pk_req_go_on_the_session_the_rule_picks() {
    let (mut r, mut o, s, pk1, _) = refresh_on_session_2();
    let pk3 = until_pk3(&mut r, &mut o, &s, &pk1, 2, 0);
    // The PK3 arrives on session 2, which a newer session has replaced meanwhile.
    let s3 = normal(3);
    let out = o.on_frame(&P, &s, &pk3, Some(&s3), || random_o(9), 1_000);
    assert_eq!(only(&out), (3, Frame::PkAck { xid: [0xB2; 8] }));
    assert_eq!(out.committed_on, Some(2), "the commit came on session 2");
    assert!(out.stored_changed);
    // The same PK3 again, on the older session: the PK_ACK again, on the pick.
    let s4 = normal(4);
    let out = o.on_frame(&P, &s, &pk3, Some(&s4), || random_o(9), 2_000);
    assert_eq!(only(&out), (4, Frame::PkAck { xid: [0xB2; 8] }));
    // With no session the rule picks, nothing is sent.
    assert_eq!(
        o.on_frame(&P, &s, &pk3, Some(&s.no_exchange()), || random_o(9), 2_500),
        Out::default()
    );
    // A PK3 O does not know, on the older session: PK_REQ on the pick, once for that
    // session; a newer pick is another session.
    let stale = Frame::Pk3 {
        xid: [0x77; 8],
        tag_r: [0x78; 32],
    };
    let out = o.on_frame(&P, &s, &stale, Some(&s4), || random_o(9), 3_000);
    assert_eq!(only(&out), (4, Frame::PkReq));
    assert_eq!(
        o.on_frame(&P, &s, &stale, Some(&s4), || random_o(9), 3_500),
        Out::default(),
        "once on session 4, whichever session the PK3 came on"
    );
    assert_eq!(
        o.on_frame(&P, &s4, &stale, Some(&s4), || random_o(9), 3_600),
        Out::default(),
        "once on session 4"
    );
    let s5 = normal(5);
    let out = o.on_frame(&P, &s4, &stale, Some(&s5), || random_o(9), 4_000);
    assert_eq!(only(&out), (5, Frame::PkReq));
    // A commit with no session the rule picks: the key is committed, no PK_ACK.
    let (mut r, mut o, s, pk1, _) = refresh_on_session_2();
    let pk3 = until_pk3(&mut r, &mut o, &s, &pk1, 2, 0);
    let out = o.on_frame(&P, &s, &pk3, Some(&s.no_exchange()), || random_o(9), 1_000);
    assert!(out.send.is_empty(), "{out:?}");
    assert!(out.stored_changed);
    assert_eq!(o.state(), OtherState::Idle);
}

/// O's check of an old key (§8.4): the `PK_REQ` goes on the session the rule picks,
/// whichever session the 5 s mark was measured on.
#[test]
fn n83_os_pk_req_at_the_mark_goes_on_the_session_the_rule_picks() {
    let (_, old) = first_contact();
    let key = |old: &Other| {
        StoredKey::loaded(
            &P,
            Zeroizing::new(*old.store().current().expect("stored").key),
        )
    };
    let named = key(&old).id;
    // The mark is session 2's; session 3 is the rule's pick when it is read.
    let mut o = Other::new(pair(false), KeyStore::new(Some(key(&old)), None));
    let (s, s3) = (normal(2), normal(3));
    o.on_established(&s, Some(&named), 0);
    assert_eq!(only(&o.on_timer(Some(&s3), 5_000)), (3, Frame::PkReq));
    // With no session the rule picks the mark is read, and nothing is sent then or after.
    let mut o = Other::new(pair(false), KeyStore::new(Some(key(&old)), None));
    o.on_established(&s, Some(&named), 0);
    assert!(o.on_timer(Some(&s.no_exchange()), 5_000).send.is_empty());
    assert!(
        o.on_timer(Some(&s), 6_000).send.is_empty(),
        "the mark is one instant"
    );
}

/// R in Done (draft 78): the kept `PK3` is sent again on the session the rule picks,
/// for a `PK2` with the finished `xid` on any session, and when a session becomes
/// Established by a handshake that used the previous key.
#[test]
fn n83_rs_kept_pk3_goes_on_the_session_the_rule_picks() {
    let (mut r, mut o, s, pk1, _) = refresh_on_session_2();
    let pk2 = only(&o.on_frame(&P, &s, &pk1, Some(&s), || random_o(2), 0)).1;
    let pk3 = only(&r.on_frame(&P, &s, &pk2, Some(&s), || random_r(9), 0)).1;
    assert_eq!(r.state(), RefresherState::Done);
    // The PK2 again, on session 2, after a newer session replaced it.
    let s3 = normal(3);
    let out = r.on_frame(&P, &s, &pk2, Some(&s3), || random_r(9), 1_000);
    assert_eq!(only(&out), (3, pk3.clone()));
    // No session the rule picks: nothing.
    assert_eq!(
        r.on_frame(&P, &s, &pk2, Some(&s.no_exchange()), || random_r(9), 1_500),
        Out::default()
    );
    // A handshake that used the previous key: the kept PK3 on the pick.
    let previous = r.key_to_name().expect("a key").id;
    assert_eq!(previous, v8_key_id(), "in Done R names the previous key");
    let s4 = normal(4);
    let out = r.on_established(&P, &s4, Some(&previous), Some(&s4), || random_r(9), 2_000);
    assert_eq!(only(&out), (4, pk3));
    let s5 = normal(5).no_exchange();
    let out = r.on_established(&P, &s5, Some(&previous), Some(&s5), || random_r(9), 3_000);
    assert!(out.send.is_empty(), "no pick, no PK3: {out:?}");
    assert_eq!(r.state(), RefresherState::Done);
}
