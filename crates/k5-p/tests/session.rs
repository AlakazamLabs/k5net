//! One session and a peer's set of sessions (`spec/k5p-v1.md` §5, §6, §9.3).

mod common;

use common::observed_negative;
use k5p::keys::session_secrets;
use k5p::lane::RecvDrop;
use k5p::session::*;
use k5p::wire::{CONTROL_MARKER, Class, Suite, Transport};
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;
const INDEX_I: u32 = 0x1111;
const INDEX_R: u32 = 0x2222;

/// The two ends of one session. `n` makes the secrets, and the indexes, differ.
fn ends(n: u8, kind_i: Kind, kind_r: Kind, now_ms: u64) -> (Session, Session) {
    let make = |role, kind| {
        let secrets = session_secrets(&P, &[n; 32], &[n ^ 0xff; 32]).expect("ok");
        let (local, remote) = match role {
            Role::Initiator => (INDEX_I + u32::from(n), INDEX_R + u32::from(n)),
            Role::Responder => (INDEX_R + u32::from(n), INDEX_I + u32::from(n)),
        };
        let params = SessionParams::new(
            Suite::ChaChaPoly,
            role,
            kind,
            local,
            remote,
            secrets,
            now_ms,
        )
        .with_lanes(2);
        Session::new(&P, params).expect("a session")
    };
    (make(Role::Initiator, kind_i), make(Role::Responder, kind_r))
}

fn normal(n: u8, now_ms: u64) -> (Session, Session) {
    ends(n, Kind::Normal, Kind::Normal, now_ms)
}

fn ip() -> Vec<u8> {
    let mut packet = vec![0u8; 32];
    packet[0] = 0x45;
    packet
}

fn control() -> Vec<u8> {
    let mut frame = vec![0u8; 32];
    frame[..4].copy_from_slice(&CONTROL_MARKER);
    frame
}

fn counter_of(packet: &[u8]) -> u64 {
    Transport::parse(packet).expect("parses").header.counter
}

#[test]
fn both_directions_carry_data_and_the_first_counters_are_the_specs() {
    let (mut i, mut r) = normal(1, 0);
    // The responder's first packet is the ACK, counter 0; the initiator's lane 0 starts
    // at 1 because CONF was counter 0. Lane 1 starts at 0 in both directions.
    let ack = r.seal(&P, Class::Ip, false, 0, &[], 0).expect("seals");
    assert_eq!(counter_of(&ack), 0);
    assert_eq!(i.open(&P, &ack, 0).expect("opens").what, What::Empty);
    let first = i.seal(&P, Class::Ip, false, 0, &ip(), 0).expect("seals");
    assert_eq!(counter_of(&first), 1);
    let got = r.open(&P, &first, 0).expect("opens");
    assert_eq!((got.what, got.lane, got.class), (What::Ip, 0, Class::Ip));
    assert_eq!(&got.plaintext[..], &ip()[..]);
    let on_lane_1 = i
        .seal(&P, Class::LatencyCritical, false, 1, &ip(), 0)
        .expect("seals");
    assert_eq!(counter_of(&on_lane_1), 0);
    assert_eq!(
        r.open(&P, &on_lane_1, 0).expect("opens").class,
        Class::LatencyCritical
    );
    // The same packet again is a replay.
    assert_eq!(
        r.open(&P, &first, 0).err(),
        Some(Dropped::InLane(RecvDrop::Replay))
    );
}

#[test]
fn the_responder_counts_conf_as_counter_zero_of_lane_zero() {
    // Counter 0 of the initiator's lane 0 is CONF's place: the responder treats it as
    // already received. Lane 1's counter 0 is an ordinary packet.
    let (mut i, mut r) = normal(1, 0);
    let lane1 = i.seal(&P, Class::Ip, false, 1, &ip(), 0).expect("seals");
    assert_eq!(counter_of(&lane1), 0);
    assert!(r.open(&P, &lane1, 0).is_ok());
    // Forge the header of lane 0, counter 0: it can't authenticate, and if it could it
    // would be a replay; either way it is dropped.
    let first = i.seal(&P, Class::Ip, false, 0, &ip(), 0).expect("seals");
    let mut forged = first.clone();
    forged[8..16].copy_from_slice(&0u64.to_le_bytes());
    assert!(r.open(&P, &forged, 0).is_err());
    assert!(r.open(&P, &first, 0).is_ok());
}

#[test]
fn a_lane_or_a_class_version_1_drops_is_refused_before_decryption() {
    let (mut i, mut r) = normal(1, 0);
    let good = i.seal(&P, Class::Ip, false, 0, &ip(), 0).expect("seals");
    // Lane 2 of 2.
    let mut bad_lane = good.clone();
    bad_lane[2] = 2;
    assert_eq!(r.open(&P, &bad_lane, 0).err(), Some(Dropped::Lane));
    // Class 1 and class 3.
    for class in [1u8, 3] {
        let mut bad_class = good.clone();
        bad_class[1] = class;
        assert_eq!(r.open(&P, &bad_class, 0).err(), Some(Dropped::Class));
    }
    assert_eq!(r.failed_decryptions(), 0, "none of them reached the AEAD");
    // Another session's index.
    let mut elsewhere = good.clone();
    elsewhere[4] ^= 1;
    assert_eq!(r.open(&P, &elsewhere, 0).err(), Some(Dropped::Index));
    // A changed byte of the sealed part fails the tag and is counted.
    let mut forged = good.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(
        r.open(&P, &forged, 0).err(),
        Some(Dropped::InLane(RecvDrop::Auth))
    );
    assert_eq!(r.failed_decryptions(), 1);
    assert!(r.open(&P, &good, 0).is_ok());
    // Sending: no such lane, and no class 1 or 3.
    assert_eq!(
        i.seal(&P, Class::Ip, false, 2, &ip(), 0).err(),
        Some(SendRefused::Lane)
    );
    assert_eq!(
        i.seal(&P, Class::Stream, false, 0, &ip(), 0).err(),
        Some(SendRefused::NotAllowed)
    );
    assert_eq!(
        i.seal(&P, Class::Reserved, false, 0, &ip(), 0).err(),
        Some(SendRefused::NotAllowed)
    );
}

#[test]
fn a_session_without_data_sends_and_accepts_only_lane_0_control_traffic() {
    for kind in [Kind::Restricted, Kind::ControlOnly, Kind::Join] {
        // Sending.
        let (mut i, mut r) = ends(1, kind, kind, 0);
        assert_eq!(
            i.seal(&P, Class::Ip, false, 0, &ip(), 0).err(),
            Some(SendRefused::NotAllowed)
        );
        assert_eq!(
            i.seal(&P, Class::LatencyCritical, false, 0, &ip(), 0).err(),
            Some(SendRefused::NotAllowed)
        );
        assert_eq!(
            i.seal(&P, Class::Ip, false, 1, &[], 0).err(),
            Some(SendRefused::NotAllowed),
            "lane 1"
        );
        for (plaintext, probe, what) in [
            (vec![], false, What::Empty),
            (control(), false, What::Control),
            (ip(), true, What::Probe),
        ] {
            let packet = i
                .seal(&P, Class::Ip, probe, 0, &plaintext, 0)
                .expect("allowed");
            assert_eq!(r.open(&P, &packet, 0).expect("accepted").what, what);
        }
        // Receiving what a peer should not have sent: the far end thinks the session is
        // normal. Each is dropped after it authenticated, and counted.
        let (mut i, mut r) = ends(2, Kind::Normal, kind, 0);
        let packets = [
            i.seal(&P, Class::Ip, false, 0, &ip(), 0).expect("seals"),
            i.seal(&P, Class::LatencyCritical, false, 0, &ip(), 0)
                .expect("seals"),
            i.seal(&P, Class::Ip, false, 1, &[], 0).expect("seals"),
        ];
        for packet in &packets {
            assert_eq!(
                r.open(&P, packet, 0).err(),
                Some(Dropped::Limited),
                "{kind:?}"
            );
        }
        assert_eq!(r.limited_drops(), 3);
        assert_eq!(r.failed_decryptions(), 0);
        // N31 (`n-negatives`): "§10's IP packet, and a class 2 packet, on a restricted
        // session and on a join session", each observed as "6/limited". The record
        // carries the IP packet's bytes; they are what is sealed here.
        let named = match kind {
            Kind::Restricted => "a restricted session",
            Kind::Join => "a join session",
            _ => continue,
        };
        let o = observed_negative("N31");
        // Its 20 bytes, padded with zeros to a multiple of 16 as §6 pads a plaintext.
        let mut recorded = o.get("ip_packet").bytes();
        assert_eq!(recorded.len(), 20, "N31: the record's IP packet");
        recorded.resize(32, 0);
        let (mut i, mut r) = ends(3, Kind::Normal, kind, 0);
        for (class, what) in [(Class::Ip, "IP"), (Class::LatencyCritical, "class 2")] {
            assert_eq!(
                o.get(&format!("{what} on {named}")).text(),
                "6/limited",
                "N31: the record's verdict"
            );
            let packet = i.seal(&P, class, false, 0, &recorded, 0).expect("seals");
            assert_eq!(
                r.open(&P, &packet, 0).err(),
                Some(Dropped::Limited),
                "N31: {what} on {named}"
            );
        }
        assert_eq!(r.limited_drops(), 2, "N31: counted");
    }
}

#[test]
fn a_session_with_a_hub_carries_no_ip_in_either_direction() {
    let secrets = |n: u8| session_secrets(&P, &[n; 32], &[n ^ 0xff; 32]).expect("ok");
    let mut member = Session::new(
        &P,
        SessionParams::new(
            Suite::ChaChaPoly,
            Role::Initiator,
            Kind::Normal,
            INDEX_I,
            INDEX_R,
            secrets(1),
            0,
        )
        .with_lanes(2)
        .with_hub(true),
    )
    .expect("ok");
    assert_eq!(
        member.seal(&P, Class::Ip, false, 0, &ip(), 0).err(),
        Some(SendRefused::NotAllowed)
    );
    assert_eq!(
        member
            .seal(&P, Class::LatencyCritical, false, 0, &ip(), 0)
            .err(),
        Some(SendRefused::NotAllowed)
    );
    assert!(member.seal(&P, Class::Ip, false, 0, &control(), 0).is_ok());
    assert!(
        member.seal(&P, Class::Ip, true, 1, &ip(), 0).is_ok(),
        "a probe, on any lane"
    );
    // A hub receiving IP from a member that sends it anyway.
    let mut sender = Session::new(
        &P,
        SessionParams::new(
            Suite::ChaChaPoly,
            Role::Initiator,
            Kind::Normal,
            INDEX_I,
            INDEX_R,
            secrets(2),
            0,
        )
        .with_lanes(2),
    )
    .expect("ok");
    let mut hub = Session::new(
        &P,
        SessionParams::new(
            Suite::ChaChaPoly,
            Role::Responder,
            Kind::Normal,
            INDEX_R,
            INDEX_I,
            secrets(2),
            0,
        )
        .with_lanes(2)
        .with_hub(true),
    )
    .expect("ok");
    let packet = sender
        .seal(&P, Class::Ip, false, 0, &ip(), 0)
        .expect("seals");
    assert_eq!(hub.open(&P, &packet, 0).err(), Some(Dropped::Limited));
    let packet = sender
        .seal(&P, Class::LatencyCritical, false, 1, &ip(), 0)
        .expect("seals");
    assert_eq!(hub.open(&P, &packet, 0).err(), Some(Dropped::Limited));
    let packet = sender
        .seal(&P, Class::Ip, false, 0, &control(), 0)
        .expect("seals");
    assert_eq!(
        hub.open(&P, &packet, 0).expect("accepted").what,
        What::Control
    );
    assert_eq!(hub.limited_drops(), 2);
}

#[test]
fn the_control_marker_makes_a_control_frame_only_on_class_0_lane_0() {
    let (mut i, mut r) = normal(1, 0);
    let packet = i
        .seal(&P, Class::Ip, false, 0, &control(), 0)
        .expect("seals");
    assert_eq!(r.open(&P, &packet, 0).expect("opens").what, What::Control);
    let packet = i
        .seal(&P, Class::Ip, false, 1, &control(), 0)
        .expect("seals");
    assert_eq!(r.open(&P, &packet, 0).expect("opens").what, What::Ip);
    let packet = i
        .seal(&P, Class::LatencyCritical, false, 0, &control(), 0)
        .expect("seals");
    assert_eq!(r.open(&P, &packet, 0).expect("opens").what, What::Ip);
}

#[test]
fn a_session_ends_at_reject_after_and_each_side_rekeys_at_its_own_time() {
    let (mut i, mut r) = normal(1, 1_000);
    assert!(!i.rekey_due(120_999));
    assert!(i.rekey_due(121_000));
    assert!(!r.rekey_due(135_999));
    assert!(r.rekey_due(136_000));
    let packet = i
        .seal(&P, Class::Ip, false, 0, &ip(), 180_999)
        .expect("still alive");
    assert!(r.open(&P, &packet, 180_999).is_ok());
    assert!(!i.is_over(180_999));
    assert!(i.is_over(181_000));
    let late = i.seal(&P, Class::Ip, false, 0, &ip(), 181_000);
    assert_eq!(late.err(), Some(SendRefused::Erased));
    // A packet sealed in time and arriving late is not accepted.
    let (mut i, mut r) = normal(2, 0);
    let packet = i
        .seal(&P, Class::Ip, false, 0, &ip(), 179_000)
        .expect("seals");
    assert_eq!(r.open(&P, &packet, 180_000).err(), Some(Dropped::Erased));
}

#[test]
fn a_keepalive_is_owed_ten_seconds_after_unanswered_data() {
    let (mut i, mut r) = normal(1, 0);
    assert!(!r.keepalive_due(60_000), "nothing was received");
    // An empty packet asks for nothing.
    let empty = i.seal(&P, Class::Ip, false, 0, &[], 1_000).expect("seals");
    r.open(&P, &empty, 1_000).expect("opens");
    assert!(!r.keepalive_due(60_000));
    // Data does: ten seconds after the first unanswered packet.
    let data = i
        .seal(&P, Class::Ip, false, 0, &ip(), 2_000)
        .expect("seals");
    r.open(&P, &data, 2_000).expect("opens");
    let more = i
        .seal(&P, Class::Ip, false, 0, &ip(), 9_000)
        .expect("seals");
    r.open(&P, &more, 9_000).expect("opens");
    assert!(!r.keepalive_due(11_999));
    assert!(r.keepalive_due(12_000));
    // Anything sent settles it.
    r.seal(&P, Class::Ip, false, 0, &[], 12_000)
        .expect("the keepalive");
    assert!(!r.keepalive_due(60_000));
}

#[test]
fn a_peer_looks_dead_fifteen_seconds_after_data_nothing_answered() {
    let (mut i, mut r) = normal(1, 0);
    i.seal(&P, Class::Ip, false, 0, &[], 0).expect("seals");
    assert!(!i.looks_dead(60_000), "an empty packet expects no answer");
    i.seal(&P, Class::Ip, false, 0, &ip(), 1_000)
        .expect("seals");
    i.seal(&P, Class::Ip, false, 0, &ip(), 9_000)
        .expect("seals");
    assert!(!i.looks_dead(15_999));
    assert!(
        i.looks_dead(16_000),
        "counted from the first unanswered packet"
    );
    assert!(!i.is_over(16_000), "the session is kept meanwhile");
    // Anything authentic from the peer, even an empty packet, settles it.
    let keepalive = r.seal(&P, Class::Ip, false, 0, &[], 16_500).expect("seals");
    i.open(&P, &keepalive, 16_500).expect("opens");
    assert!(!i.looks_dead(60_000));
    // A forged packet does not.
    i.seal(&P, Class::Ip, false, 0, &ip(), 20_000)
        .expect("seals");
    let mut forged = r.seal(&P, Class::Ip, false, 0, &[], 21_000).expect("seals");
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert!(i.open(&P, &forged, 21_000).is_err());
    assert!(i.looks_dead(35_000));
}

#[test]
fn the_newest_normal_session_is_current_and_the_one_before_is_kept_while_used() {
    let mut mine = PeerSessions::new();
    let (first_i, mut first_r) = normal(1, 0);
    let (second_i, _second_r) = normal(2, 50_000);
    assert_eq!(mine.install(first_i, 0), Slot::Current);
    assert_eq!(mine.install(second_i, 50_000), Slot::Current);
    assert_eq!(
        mine.for_data(50_000).expect("a session").local_index(),
        INDEX_I + 2
    );
    assert_eq!(
        mine.get(Slot::Previous).expect("kept").local_index(),
        INDEX_I + 1
    );
    // The peer still sends on the first: accepted, and each packet keeps it 10 s more.
    for t in [55_000u64, 64_000, 73_000] {
        let packet = first_r
            .seal(&P, Class::Ip, false, 0, &ip(), t)
            .expect("seals");
        mine.tick(t);
        let (slot, _) = mine
            .open(&P, &packet, t)
            .expect("accepted on the previous session");
        assert_eq!(slot, Slot::Previous);
    }
    mine.tick(82_999);
    assert!(mine.get(Slot::Previous).is_some());
    mine.tick(83_000);
    assert!(
        mine.get(Slot::Previous).is_none(),
        "10 s after the last packet on it"
    );
    assert!(mine.get(Slot::Current).is_some());
}

#[test]
fn a_previous_session_nobody_uses_goes_after_ten_seconds_and_never_outlives_its_own_age() {
    let mut mine = PeerSessions::new();
    let (a, _) = normal(1, 0);
    let (b, _) = normal(2, 50_000);
    mine.install(a, 0);
    mine.install(b, 50_000);
    mine.tick(59_999);
    assert!(mine.get(Slot::Previous).is_some());
    mine.tick(60_000);
    assert!(mine.get(Slot::Previous).is_none());
    // Used right up to its own REJECT_AFTER, it still ends there.
    let mut mine = PeerSessions::new();
    let (a, mut a_r) = normal(3, 0);
    let (b, _) = normal(4, 170_000);
    mine.install(a, 0);
    mine.install(b, 170_000);
    let packet = a_r
        .seal(&P, Class::Ip, false, 0, &ip(), 179_000)
        .expect("seals");
    assert!(mine.open(&P, &packet, 179_000).is_ok());
    mine.tick(180_000);
    assert!(mine.get(Slot::Previous).is_none());
}

#[test]
fn a_session_without_data_never_displaces_another_slot() {
    let mut mine = PeerSessions::new();
    let (normal_i, _) = normal(1, 0);
    let (control_only, _) = ends(2, Kind::ControlOnly, Kind::ControlOnly, 0);
    mine.install(normal_i, 0);
    assert_eq!(mine.install(control_only, 0), Slot::ControlOnly);
    // Restricted sessions arrive every ten seconds (anyone with the X25519 key can).
    for k in 0..5u8 {
        let (restricted, _) = ends(
            10 + k,
            Kind::Restricted,
            Kind::Restricted,
            10_000 * u64::from(k),
        );
        assert_eq!(
            mine.install(restricted, 10_000 * u64::from(k)),
            Slot::RestrictedMine
        );
        assert_eq!(
            mine.get(Slot::Current).expect("untouched").local_index(),
            INDEX_I + 1
        );
        assert_eq!(
            mine.get(Slot::ControlOnly)
                .expect("untouched")
                .local_index(),
            INDEX_I + 2
        );
        assert!(
            mine.get(Slot::Previous).is_none(),
            "nothing was made previous"
        );
        assert_eq!(
            mine.get(Slot::RestrictedMine)
                .expect("the newest")
                .local_index(),
            INDEX_I + 10 + u32::from(k)
        );
    }
    assert_eq!(
        mine.for_data(40_000).expect("the normal one").local_index(),
        INDEX_I + 1
    );
    // §5 (draft 76): of the two made with a pair key, the one that became Established
    // last carries a control frame, here the control-only one; the five restricted
    // sessions made after it draw none.
    assert_eq!(mine.slot_for_control(40_000), Some(Slot::ControlOnly));
    assert!(mine.has_normal_or_control_only(40_000));
    // A normal session made after the control-only one carries it in its turn.
    let (newer, _) = normal(3, 41_000);
    assert_eq!(mine.install(newer, 41_000), Slot::Current);
    assert_eq!(mine.slot_for_control(41_000), Some(Slot::Current));
}

#[test]
fn with_only_sessions_without_data_nothing_is_current() {
    let mut mine = PeerSessions::new();
    assert_eq!(mine.slot_for_control(0), None);
    let (restricted, _) = ends(1, Kind::Restricted, Kind::Restricted, 0);
    mine.install(restricted, 0);
    assert!(mine.for_data(0).is_none());
    assert_eq!(mine.slot_for_control(0), Some(Slot::RestrictedMine));
    assert!(!mine.has_normal_or_control_only(0));
    let (control_only, _) = ends(2, Kind::ControlOnly, Kind::ControlOnly, 0);
    mine.install(control_only, 0);
    assert_eq!(
        mine.slot_for_control(0),
        Some(Slot::ControlOnly),
        "preferred to the restricted one"
    );
    assert!(mine.has_normal_or_control_only(0));
    assert!(mine.for_data(0).is_none());
    // Each ends at its own REJECT_AFTER.
    mine.tick(180_000);
    assert!(mine.is_empty());
}

#[test]
fn a_lease_that_is_out_makes_a_normal_session_carry_no_data_until_it_is_back() {
    let mut mine = PeerSessions::new();
    let (i, mut r) = normal(1, 0);
    mine.install(i, 0);
    mine.set_lease_out(true);
    assert!(mine.for_data(0).is_none());
    let s = mine.get_mut(Slot::Current).expect("still there");
    assert_eq!(
        s.seal(&P, Class::Ip, false, 0, &ip(), 0).err(),
        Some(SendRefused::NotAllowed)
    );
    assert!(s.seal(&P, Class::Ip, false, 0, &control(), 0).is_ok());
    let data = r.seal(&P, Class::Ip, false, 0, &ip(), 0).expect("seals");
    assert_eq!(mine.open(&P, &data, 0).err(), Some(Dropped::Limited));
    mine.set_lease_out(false);
    assert!(mine.for_data(0).is_some());
    let data = r.seal(&P, Class::Ip, false, 0, &ip(), 0).expect("seals");
    assert!(mine.open(&P, &data, 0).is_ok());
}

#[test]
fn a_removed_peer_loses_every_session_at_once() {
    let mut mine = PeerSessions::new();
    let (a, mut a_r) = normal(1, 0);
    let (b, _) = ends(2, Kind::Restricted, Kind::Restricted, 0);
    mine.install(a, 0);
    mine.install(b, 0);
    mine.erase_all();
    assert!(mine.is_empty());
    let packet = a_r.seal(&P, Class::Ip, false, 0, &ip(), 0).expect("seals");
    assert_eq!(mine.open(&P, &packet, 0).err(), Some(Dropped::Index));
}

/// A transport packet's buffer around `plaintext`: 16 bytes for the header, 16 for the
/// tag.
fn in_buffer(plaintext: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 16 + plaintext.len() + 16];
    buf[16..16 + plaintext.len()].copy_from_slice(plaintext);
    buf
}

#[test]
fn sealing_and_opening_in_place_give_the_bytes_the_copying_calls_give() {
    // Two pairs of ends from the same secrets: one uses the calls that return vectors,
    // the other works in the caller's buffer.
    let (mut i1, mut r1) = normal(1, 0);
    let (mut i2, mut r2) = normal(1, 0);
    for lane in [0u8, 1] {
        let packet = i1
            .seal(&P, Class::Ip, false, lane, &ip(), 0)
            .expect("sealed");
        let mut buf = in_buffer(&ip());
        i2.seal_in_place(&P, Class::Ip, false, lane, &mut buf, 0)
            .expect("sealed in place");
        assert_eq!(buf, packet, "the same packet, byte for byte");
        let got = r1.open(&P, &packet, 0).expect("opened");
        let opened = r2.open_in_place(&P, &mut buf, 0).expect("opened in place");
        assert_eq!(opened.plaintext, 16..48);
        assert_eq!((opened.lane, opened.class), (got.lane, got.class));
        assert_eq!(opened.what, got.what);
        assert_eq!(&buf[opened.plaintext], &got.plaintext[..]);
        assert_eq!(&got.plaintext[..], &ip()[..]);
    }
    // An empty packet: nothing between the header and the tag.
    let mut buf = in_buffer(&[]);
    i2.seal_in_place(&P, Class::Ip, false, 0, &mut buf, 0)
        .expect("sealed in place");
    let opened = r2.open_in_place(&P, &mut buf, 0).expect("opened in place");
    assert_eq!((opened.plaintext, opened.what), (16..16, What::Empty));
}

#[test]
fn a_packet_opened_in_place_and_not_handed_over_leaves_no_plaintext_behind() {
    // A replay: it authenticates, the window refuses it, and the buffer holds zeros.
    let (mut i, mut r) = normal(1, 0);
    let packet = i.seal(&P, Class::Ip, false, 0, &ip(), 0).expect("sealed");
    let mut first = packet.clone();
    r.open_in_place(&P, &mut first, 0).expect("the first copy");
    assert_eq!(&first[16..48], &ip()[..], "the plaintext, for the caller");
    let mut again = packet.clone();
    assert_eq!(
        r.open_in_place(&P, &mut again, 0).err(),
        Some(Dropped::InLane(RecvDrop::Replay))
    );
    assert_eq!(
        &again[16..48],
        &[0u8; 32][..],
        "a replay's plaintext is erased"
    );

    // A packet its session may not carry: IP to an end without data.
    let (mut i, mut r) = ends(2, Kind::Normal, Kind::ControlOnly, 0);
    let mut buf = in_buffer(&ip());
    i.seal_in_place(&P, Class::Ip, false, 0, &mut buf, 0)
        .expect("the sender may");
    assert_eq!(
        r.open_in_place(&P, &mut buf, 0).err(),
        Some(Dropped::Limited)
    );
    assert_eq!(
        &buf[16..48],
        &[0u8; 32][..],
        "a refused packet's plaintext is erased"
    );
    assert_eq!(r.limited_drops(), 1);

    // A forgery: no plaintext ever existed. The failure is counted as before.
    let (mut i, mut r) = normal(3, 0);
    let mut forged = i.seal(&P, Class::Ip, false, 0, &ip(), 0).expect("sealed");
    forged[20] ^= 1;
    assert_eq!(
        r.open_in_place(&P, &mut forged, 0).err(),
        Some(Dropped::InLane(RecvDrop::Auth))
    );
    assert_eq!(r.failed_decryptions(), 1);
}

#[test]
fn a_refused_seal_in_place_leaves_the_buffer_as_it_was() {
    use k5p::lane::SendError;
    // A session without data refuses IP: the caller still has its packet to hold.
    let (mut i, _) = ends(1, Kind::Restricted, Kind::Restricted, 0);
    let mut buf = in_buffer(&ip());
    let before = buf.clone();
    assert_eq!(
        i.seal_in_place(&P, Class::Ip, false, 0, &mut buf, 0).err(),
        Some(SendRefused::NotAllowed)
    );
    assert_eq!(buf, before);
    // A lane the session doesn't have, and a buffer that is no whole packet.
    let (mut i, _) = normal(1, 0);
    assert_eq!(
        i.seal_in_place(&P, Class::Ip, false, 2, &mut buf, 0).err(),
        Some(SendRefused::Lane)
    );
    assert_eq!(buf, before);
    for len in [0usize, 31, 16 + 20 + 16] {
        let mut odd = vec![0x45u8; len];
        let before = odd.clone();
        assert_eq!(
            i.seal_in_place(&P, Class::Ip, false, 0, &mut odd, 0).err(),
            Some(SendRefused::Seal(SendError::Unpadded)),
            "{len} bytes"
        );
        assert_eq!(odd, before);
    }
    // None of that used a counter: the next packet is the lane's first.
    let packet = i.seal(&P, Class::Ip, false, 0, &ip(), 0).expect("sealed");
    assert_eq!(counter_of(&packet), 1);
}

#[test]
fn a_probe_counts_for_the_timers_as_an_empty_packet_does() {
    // `k5p-paths-v1.md` §2: sent or received, a probe arms neither timer.
    let (mut i, mut r) = normal(40, 0);
    let probe = i
        .seal(&P, Class::Ip, true, 0, &[7; 48], 100)
        .expect("seals");
    assert_eq!(
        i.dead_at(),
        None,
        "a probe sent is not waiting for an answer"
    );
    assert_eq!(r.open(&P, &probe, 100).expect("opens").what, What::Probe);
    assert_eq!(r.keepalive_at(), None, "a probe received is owed nothing");

    // Data arms both, as before.
    let data = i.seal(&P, Class::Ip, false, 0, &ip(), 200).expect("seals");
    assert_eq!(i.dead_at(), Some(200 + 15_000));
    assert_eq!(r.open(&P, &data, 200).expect("opens").what, What::Ip);
    assert_eq!(r.keepalive_at(), Some(200 + 10_000));

    // A probe sent is still something sent: like an empty packet, it settles the
    // keepalive this side owed, and starts no wait of its own.
    let answer = r
        .seal(&P, Class::Ip, true, 0, &[9; 48], 300)
        .expect("seals");
    assert_eq!(r.keepalive_at(), None);
    assert_eq!(r.dead_at(), None);
    // And received, it is the peer being heard.
    assert_eq!(i.open(&P, &answer, 300).expect("opens").what, What::Probe);
    assert_eq!(i.dead_at(), None);
    assert_eq!(i.keepalive_at(), None);
}

/// K5P d34 §5: two restricted slots, by who initiated. A restricted session the peer
/// initiated (all an impostor holding the peer's X25519 key can make) only ever replaces
/// another the peer initiated; the one this machine initiated stays.
#[test]
fn a_restricted_session_replaces_only_the_one_in_its_own_slot() {
    let mut mine = PeerSessions::new();
    // This machine initiated one (its initiator end) at 0 s.
    let (initiated, _) = ends(1, Kind::Restricted, Kind::Restricted, 0);
    assert_eq!(mine.install(initiated, 0), Slot::RestrictedMine);
    // The peer initiated others (their responder ends here), one every ten seconds.
    for k in 0..5u8 {
        let at = 10_000 * u64::from(k + 1);
        let (_, answered) = ends(10 + k, Kind::Restricted, Kind::Restricted, at);
        assert_eq!(mine.install(answered, at), Slot::RestrictedTheirs);
        assert_eq!(
            mine.get(Slot::RestrictedMine)
                .expect("never displaced")
                .local_index(),
            INDEX_I + 1
        );
        assert_eq!(
            mine.get(Slot::RestrictedTheirs)
                .expect("the newest of the peer's")
                .local_index(),
            INDEX_R + 10 + u32::from(k)
        );
        // The one Established first comes first: an exchange and control frames go there.
        assert_eq!(
            mine.restricted_slots(),
            [Slot::RestrictedMine, Slot::RestrictedTheirs]
        );
        assert_eq!(mine.slot_for_control(at), Some(Slot::RestrictedMine));
        assert!(mine.get(Slot::Current).is_none() && mine.get(Slot::Previous).is_none());
    }
    // A newer one this machine initiated replaces its own, and is now the later one.
    let (again, _) = ends(2, Kind::Restricted, Kind::Restricted, 60_000);
    assert_eq!(mine.install(again, 60_000), Slot::RestrictedMine);
    assert_eq!(
        mine.restricted_slots(),
        [Slot::RestrictedTheirs, Slot::RestrictedMine]
    );
    assert_eq!(mine.slot_for_control(60_000), Some(Slot::RestrictedTheirs));
}

/// K5P d34 §8.5: a normal session erases every restricted session with the peer, both
/// slots (here as the endpoint does it, `erase_restricted`); a control-only one stays.
#[test]
fn both_restricted_sessions_go_together_and_nothing_else_does() {
    let mut mine = PeerSessions::new();
    let (initiated, _) = ends(1, Kind::Restricted, Kind::Restricted, 0);
    let (_, answered) = ends(2, Kind::Restricted, Kind::Restricted, 0);
    let (control_only, _) = ends(3, Kind::ControlOnly, Kind::ControlOnly, 0);
    mine.install(initiated, 0);
    mine.install(answered, 0);
    mine.install(control_only, 0);
    assert!(
        Slot::RESTRICTED
            .iter()
            .all(|slot| mine.get(*slot).is_some())
    );
    mine.erase_restricted();
    assert!(
        Slot::RESTRICTED
            .iter()
            .all(|slot| mine.get(*slot).is_none())
    );
    assert!(mine.get(Slot::ControlOnly).is_some());
    // Each restricted one also ends at its own REJECT_AFTER, in either slot.
    let (initiated, _) = ends(4, Kind::Restricted, Kind::Restricted, 0);
    let (_, answered) = ends(5, Kind::Restricted, Kind::Restricted, 1_000);
    mine.install(initiated, 0);
    mine.install(answered, 1_000);
    mine.tick(180_000);
    assert!(mine.get(Slot::RestrictedMine).is_none());
    assert!(mine.get(Slot::RestrictedTheirs).is_some());
    mine.tick(181_000);
    assert!(mine.get(Slot::RestrictedTheirs).is_none());
}

/// N56 (K5P draft 43; §5 `KEEP_PREVIOUS`): every session a newer normal one replaced is
/// kept by its OWN ten seconds, so several can be previous at once; and the stated
/// limit: the four newest. When a fifth becomes previous the oldest is erased, though
/// the peer sent on it a second before.
#[test]
fn n56_each_previous_session_has_its_own_ten_seconds_and_a_fifth_erases_the_oldest() {
    let mut mine = PeerSessions::new();
    // Five normal sessions, 2 s apart: the fifth is current, the four before previous.
    let mut theirs = Vec::new();
    for n in 1..=5u8 {
        let at = u64::from(n - 1) * 2_000;
        let (i, r) = normal(n, at);
        assert_eq!(mine.install(i, at), Slot::Current);
        theirs.push(r);
    }
    let index_in = |mine: &PeerSessions, slot: Slot| mine.get(slot).map(Session::local_index);
    assert_eq!(index_in(&mine, Slot::Current), Some(INDEX_I + 5));
    assert_eq!(index_in(&mine, Slot::Previous), Some(INDEX_I + 4));
    assert_eq!(index_in(&mine, Slot::Earlier(1)), Some(INDEX_I + 3));
    assert_eq!(index_in(&mine, Slot::Earlier(2)), Some(INDEX_I + 2));
    assert_eq!(index_in(&mine, Slot::Earlier(3)), Some(INDEX_I + 1));
    // At 9 s the peer sends on all four: each is accepted, in its own slot.
    for (k, slot) in [
        Slot::Earlier(3),
        Slot::Earlier(2),
        Slot::Earlier(1),
        Slot::Previous,
    ]
    .into_iter()
    .enumerate()
    {
        let packet = theirs[k]
            .seal(&P, Class::Ip, false, 0, &ip(), 9_000)
            .expect("seals");
        mine.tick(9_000);
        let (got, _) = mine.open(&P, &packet, 9_000).expect("accepted");
        assert_eq!(got, slot);
    }
    // A sixth session at 10 s makes a fifth previous: the oldest goes, heard or not.
    let (i, _r) = normal(6, 10_000);
    assert_eq!(mine.install(i, 10_000), Slot::Current);
    assert_eq!(mine.slot_of(INDEX_I + 1), None, "the oldest is erased");
    assert_eq!(index_in(&mine, Slot::Previous), Some(INDEX_I + 5));
    assert_eq!(index_in(&mine, Slot::Earlier(3)), Some(INDEX_I + 2));
    let late = theirs[0]
        .seal(&P, Class::Ip, false, 0, &ip(), 10_500)
        .expect("seals");
    assert!(
        mine.open(&P, &late, 10_500).is_err(),
        "a packet on the erased session opens under nothing"
    );
    // Each by its own limit: sessions 2 to 4 were heard at 9 s and end at 19 s; session
    // 5 became previous at 10 s, has not been heard since, and ends at 20 s.
    assert_eq!(mine.next_deadline(), Some(19_000));
    mine.tick(18_999);
    assert_eq!(index_in(&mine, Slot::Earlier(3)), Some(INDEX_I + 2));
    mine.tick(19_000);
    assert_eq!(index_in(&mine, Slot::Previous), Some(INDEX_I + 5));
    assert_eq!(index_in(&mine, Slot::Earlier(1)), None);
    mine.tick(19_999);
    assert!(mine.get(Slot::Previous).is_some());
    mine.tick(20_000);
    assert!(mine.get(Slot::Previous).is_none());
    assert_eq!(index_in(&mine, Slot::Current), Some(INDEX_I + 6));
}
