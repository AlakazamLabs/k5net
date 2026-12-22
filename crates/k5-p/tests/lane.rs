//! One lane: sealing and opening, the key update, the look-ahead and the replay window
//! (`spec/k5p-v1.md` §6 and §7).

mod common;

use k5p::keys::{Secret, lane_key, next_lane_secret};
use k5p::lane::*;
use k5p::wire::{Class, Transport, TransportHeader};
use k5p_crypto::{AeadAlg, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const ALG: AeadAlg = AeadAlg::ChaCha20Poly1305;

fn secret(b: u8) -> Secret {
    Zeroizing::new([b; 32])
}

fn pair(first_counter: u64) -> (SendLane, RecvLane) {
    let tx = SendLane::new(&P, ALG, 1, secret(0x51), first_counter).expect("ok");
    let rx = RecvLane::new(&P, ALG, secret(0x51), 0).expect("ok");
    (tx, rx)
}

fn open(rx: &mut RecvLane, packet: &[u8], now_ms: u64) -> Result<Vec<u8>, RecvDrop> {
    let t = Transport::parse(packet).expect("a sealed packet parses");
    rx.open(&P, &t.header, t.aad, t.sealed, now_ms)
        .map(|p| p.to_vec())
}

#[test]
fn replay_window_accepts_each_counter_once_within_8192() {
    let mut w = ReplayWindow::new();
    assert_eq!(w.highest(), None);
    assert!(w.accept(5));
    assert!(!w.accept(5), "the same counter twice");
    assert!(w.accept(3), "an earlier counter inside the window, once");
    assert!(!w.accept(3));
    assert!(w.accept(5 + 8191));
    assert_eq!(w.highest(), Some(8196));
    assert!(!w.is_new(5), "5 was seen");
    assert!(w.is_new(6), "8190 below the top is inside and unseen");
    let mut w = ReplayWindow::new();
    assert!(w.accept(10_000));
    assert!(
        w.accept(10_000 - 8191),
        "the lowest counter inside the window"
    );
    assert!(!w.accept(10_000 - 8192), "one below the window");
    assert!(!w.accept(0));
    // A jump of more than the window clears everything that was seen.
    assert!(w.accept(1_000_000));
    assert!(w.accept(1_000_000 - 1));
    assert!(!w.accept(10_000));
}

#[test]
fn replay_window_never_accepts_twice_across_a_sliding_run() {
    let mut w = ReplayWindow::new();
    let mut g: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut seen = std::collections::HashSet::new();
    let mut top = 0u64;
    for _ in 0..200_000 {
        g ^= g << 13;
        g ^= g >> 7;
        g ^= g << 17;
        // Mostly forward, sometimes back, sometimes far back.
        let c = match g % 10 {
            0..=5 => top + (g >> 8) % 4,
            6..=8 => top.saturating_sub((g >> 8) % 9000),
            _ => top + (g >> 8) % 20_000,
        };
        let fresh = seen.insert(c);
        let in_window = top < REPLAY_WINDOW || c > top - REPLAY_WINDOW || c > top;
        let accepted = w.accept(c);
        if accepted {
            assert!(fresh, "counter {c} was accepted twice");
            top = top.max(c);
        } else {
            assert!(
                !fresh || !in_window,
                "a new counter {c} inside the window (top {top}) was refused"
            );
        }
    }
}

#[test]
fn a_packet_round_trips_and_a_replay_or_a_change_is_refused() {
    let (mut tx, mut rx) = pair(0);
    let plain = [0xA0u8; 32];
    let packet = tx.seal(&P, Class::Ip, false, 7, &plain, 0).expect("seals");
    assert_eq!(packet.len(), 16 + 32 + 16);
    assert_eq!(open(&mut rx, &packet, 0), Ok(plain.to_vec()));
    assert_eq!(
        open(&mut rx, &packet, 0),
        Err(RecvDrop::Replay),
        "the tag verifies, the counter is old"
    );
    for i in [1usize, 2, 4, 8, 16, 40, 63] {
        let fresh = tx.seal(&P, Class::Ip, false, 7, &plain, 0).expect("seals");
        let mut bad = fresh.clone();
        bad[i] ^= 1;
        let got = open(&mut rx, &bad, 0);
        assert!(
            matches!(got, Err(RecvDrop::Auth) | Err(RecvDrop::Phase)),
            "byte {i} changed: {got:?}"
        );
        assert_eq!(
            open(&mut rx, &fresh, 0),
            Ok(plain.to_vec()),
            "the untouched packet still opens"
        );
    }
    // An empty plaintext is a keepalive: 32 bytes on the wire.
    let empty = tx.seal(&P, Class::Ip, false, 7, &[], 0).expect("seals");
    assert_eq!(empty.len(), 32);
    assert_eq!(open(&mut rx, &empty, 0), Ok(Vec::new()));
    assert_eq!(
        tx.seal(&P, Class::Ip, false, 7, &[0u8; 15], 0),
        Err(SendError::Unpadded)
    );
}

#[test]
fn the_counter_is_never_reset_and_starts_where_it_is_told() {
    let (mut tx, mut rx) = pair(1);
    assert_eq!(
        tx.next_counter(),
        1,
        "the initiator's lane 0 starts after CONF's counter 0"
    );
    rx.mark_received(0);
    let p1 = tx.seal(&P, Class::Ip, false, 1, &[], 0).expect("seals");
    assert_eq!(Transport::parse(&p1).expect("parses").header.counter, 1);
    // A forged packet at counter 0 could only be a replay of CONF's nonce: refused.
    assert_eq!(open(&mut rx, &p1, 0), Ok(Vec::new()));
    tx.advance(&P).expect("ok");
    let p2 = tx.seal(&P, Class::Ip, false, 1, &[], 0).expect("seals");
    let h = Transport::parse(&p2).expect("parses").header;
    assert_eq!((h.phase, h.counter), (1, 2), "a new phase keeps counting");
}

#[test]
fn the_sender_moves_on_after_60_seconds_and_only_when_it_sends() {
    let (mut tx, _) = pair(0);
    tx.seal(&P, Class::Ip, false, 1, &[], 1_000).expect("seals");
    assert_eq!(tx.phase(), 0);
    tx.seal(&P, Class::Ip, false, 1, &[], 60_999)
        .expect("seals");
    assert_eq!(tx.phase(), 0, "59.999 s after the phase's first packet");
    tx.seal(&P, Class::Ip, false, 1, &[], 61_000)
        .expect("seals");
    assert_eq!(tx.phase(), 1, "60 s after the phase's first packet");
    // A long silence moves one phase, at the next packet, not one per minute.
    tx.seal(&P, Class::Ip, false, 1, &[], 10_000_000)
        .expect("seals");
    assert_eq!(tx.phase(), 2, "a sender never skips a phase");
}

#[test]
fn the_sender_asks_for_a_handshake_before_phase_250() {
    let (mut tx, _) = pair(0);
    for _ in 0..249 {
        tx.advance(&P).expect("phases 1 to 249");
    }
    assert_eq!(tx.phase(), 249);
    assert_eq!(tx.advance(&P), Err(SendError::NeedsHandshake));
    // Sealing in phase 249 still works until that phase is spent.
    tx.seal(&P, Class::Ip, false, 1, &[], 0).expect("seals");
    assert_eq!(
        tx.seal(&P, Class::Ip, false, 1, &[], 60_000),
        Err(SendError::NeedsHandshake)
    );
}

#[test]
fn the_receiver_follows_each_phase_and_keeps_the_previous_key_for_a_while() {
    let (mut tx, mut rx) = pair(0);
    let late = tx
        .seal(&P, Class::Ip, false, 1, &[1u8; 16], 0)
        .expect("seals");
    let first = tx
        .seal(&P, Class::Ip, false, 1, &[2u8; 16], 0)
        .expect("seals");
    assert_eq!(open(&mut rx, &first, 0), Ok(vec![2u8; 16]));
    for phase in 1..=5u8 {
        tx.advance(&P).expect("ok");
        let pkt = tx
            .seal(&P, Class::Ip, false, 1, &[phase; 16], 100)
            .expect("seals");
        assert_eq!(open(&mut rx, &pkt, 100), Ok(vec![phase; 16]));
        assert_eq!(rx.phase(), phase);
        assert!(rx.has_previous_key());
    }
    // A packet of phase 0, delayed: the receiver is at phase 5 and holds only phase 4.
    assert_eq!(open(&mut rx, &late, 100), Err(RecvDrop::Phase));
}

/// N24b, on the reference's bytes (`spec/vectors/n-negatives.json`): V2's session keys,
/// lane 1, initiator to responder. The first packet of phase 1 (counter 3) authenticates
/// at t; nothing arrives for 3 s; the held-back phase-0 packet (counter 2, never seen)
/// is dropped at t + 3 s, before decryption, because its phase byte names an erased
/// key; in a separate run it is accepted at t + 2.999 s. (The vector's two earlier
/// phase-0 packets are not in the file and change nothing here.)
#[test]
fn n24b_the_previous_key_is_gone_three_seconds_on_whatever_arrives() {
    let file = common::vector("n-negatives");
    let observed = file
        .get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == "N24b")
        .expect("N24b")
        .get("observed");
    let old = observed.get("phase_0_packet").bytes();
    let new = observed.get("phase_1_packet").bytes();
    assert_eq!(
        (old[2], old[3], old[8]),
        (1, 0, 2),
        "lane 1, phase 0, counter 2"
    );
    assert_eq!(
        (new[2], new[3], new[8]),
        (1, 1, 3),
        "lane 1, phase 1, counter 3"
    );
    // V2's session, in the suite the packets were made in: exactly one of the two.
    let v2 = common::vector("v02-pair-key-named");
    let receiver = |alg: AeadAlg, suite: &str| {
        let c_i2r: [u8; 32] = v2.get(suite).get("session").get("c_i2r").array();
        let ls = k5p::keys::lane_secret(&P, &c_i2r, 1).expect("ok");
        RecvLane::new(&P, alg, ls, 0).expect("ok")
    };
    let suites = [
        (AeadAlg::Aes256Gcm, "suite 1"),
        (AeadAlg::ChaCha20Poly1305, "suite 2"),
    ];
    let t = 20_000;
    let made_in: Vec<_> = suites
        .into_iter()
        .filter(|(alg, suite)| open(&mut receiver(*alg, suite), &new, t).is_ok())
        .collect();
    assert_eq!(made_in.len(), 1, "the packets open in exactly one suite");
    let (alg, suite) = made_in[0];

    // At t + 3 s.
    let mut rx = receiver(alg, suite);
    assert!(open(&mut rx, &new, t).is_ok());
    assert_eq!((rx.phase(), rx.has_previous_key()), (1, true));
    assert_eq!(rx.previous_erase_at(), Some(t + 3_000));
    // The same instant, as the owner's timer reads it without the lane's lock.
    let signal = rx.erase_signal();
    let read = || signal.load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(read(), t + 3_000);
    assert_eq!(open(&mut rx, &old, t + 3_000), Err(RecvDrop::Phase));
    assert!(!rx.has_previous_key());
    assert_eq!(read(), NO_ERASE_DUE, "no previous key: nothing is due");
    assert_eq!(
        observed.get("at_t_plus_3_s").text(),
        "drop at 7/phase (previous key erased); AEAD attempts: 0"
    );

    // In a separate run, at t + 2.999 s.
    let mut rx = receiver(alg, suite);
    assert!(open(&mut rx, &new, t).is_ok());
    assert!(open(&mut rx, &old, t + 2_999).is_ok());
    assert_eq!(observed.get("at_t_plus_2_999_s").text(), "accepted");

    // By the owner's timer alone, with no packet at all.
    let mut rx = receiver(alg, suite);
    assert!(open(&mut rx, &new, t).is_ok());
    rx.expire_previous(t + 2_999);
    assert!(rx.has_previous_key());
    let signal = rx.erase_signal();
    let read = || signal.load(std::sync::atomic::Ordering::Acquire);
    assert_eq!(read(), t + 3_000);
    rx.expire_previous(t + 3_000);
    assert!(!rx.has_previous_key());
    assert_eq!(read(), NO_ERASE_DUE);
    assert_eq!(open(&mut rx, &old, t + 3_000), Err(RecvDrop::Phase));

    // A lane that is erased while it holds a previous key: nothing is due any more.
    let mut rx = receiver(alg, suite);
    assert!(open(&mut rx, &new, t).is_ok());
    let signal = rx.erase_signal();
    assert_eq!(signal.load(std::sync::atomic::Ordering::Acquire), t + 3_000);
    drop(rx);
    assert_eq!(
        signal.load(std::sync::atomic::Ordering::Acquire),
        NO_ERASE_DUE
    );
}

#[test]
fn a_reordered_packet_of_the_previous_phase_still_opens_until_the_key_is_erased() {
    // By time: 3 seconds after the first packet under the new key.
    let (mut tx, mut rx) = pair(0);
    let old_a = tx
        .seal(&P, Class::Ip, false, 1, &[1u8; 16], 0)
        .expect("seals");
    let old_b = tx
        .seal(&P, Class::Ip, false, 1, &[2u8; 16], 0)
        .expect("seals");
    tx.advance(&P).expect("ok");
    let new_1 = tx
        .seal(&P, Class::Ip, false, 1, &[3u8; 16], 0)
        .expect("seals");
    let new_2 = tx
        .seal(&P, Class::Ip, false, 1, &[4u8; 16], 0)
        .expect("seals");
    assert_eq!(open(&mut rx, &new_1, 1_000), Ok(vec![3u8; 16]));
    assert_eq!(
        open(&mut rx, &old_a, 3_999),
        Ok(vec![1u8; 16]),
        "2.999 s later: still held"
    );
    assert_eq!(open(&mut rx, &new_2, 4_000), Ok(vec![4u8; 16]));
    assert!(
        !rx.has_previous_key(),
        "3 s after the first packet under the current key"
    );
    assert_eq!(open(&mut rx, &old_b, 4_000), Err(RecvDrop::Phase));

    // By count: 8192 packets under the new key.
    let (mut tx, mut rx) = pair(0);
    let old = tx
        .seal(&P, Class::Ip, false, 1, &[1u8; 16], 0)
        .expect("seals");
    tx.advance(&P).expect("ok");
    for n in 0..8192u32 {
        let pkt = tx.seal(&P, Class::Ip, false, 1, &[], 0).expect("seals");
        assert_eq!(open(&mut rx, &pkt, 0), Ok(Vec::new()));
        assert_eq!(rx.has_previous_key(), n < 8191, "after packet {n}");
    }
    assert_eq!(open(&mut rx, &old, 0), Err(RecvDrop::Phase));
}

#[test]
fn a_packet_three_phases_ahead_is_accepted_through_the_look_ahead() {
    let (mut tx, mut rx) = pair(0);
    let p0 = tx
        .seal(&P, Class::Ip, false, 1, &[0xA0u8; 32], 0)
        .expect("seals");
    assert_eq!(open(&mut rx, &p0, 0), Ok(vec![0xA0u8; 32]));
    tx.advance(&P).expect("ok");
    tx.advance(&P).expect("ok");
    let p2 = tx
        .seal(&P, Class::Ip, false, 1, &[0xA2u8; 32], 0)
        .expect("seals");
    tx.advance(&P).expect("ok");
    let p3 = tx
        .seal(&P, Class::Ip, false, 1, &[0xA3u8; 32], 0)
        .expect("seals");
    assert_eq!(open(&mut rx, &p3, 0), Ok(vec![0xA3u8; 32]));
    assert_eq!(rx.phase(), 3, "phase 3 is current");
    assert_eq!(
        open(&mut rx, &p2, 0),
        Ok(vec![0xA2u8; 32]),
        "phase 2 is the previous key"
    );
    // And the lane goes on from there.
    tx.advance(&P).expect("ok");
    let p4 = tx
        .seal(&P, Class::Ip, false, 1, &[0xA4u8; 32], 0)
        .expect("seals");
    assert_eq!(open(&mut rx, &p4, 0), Ok(vec![0xA4u8; 32]));
    assert_eq!(rx.phase(), 4);
}

#[test]
fn each_look_ahead_distance_lands_on_the_right_keys() {
    for jump in 2..=5u8 {
        let (mut tx, mut rx) = pair(0);
        for _ in 0..jump - 1 {
            tx.advance(&P).expect("ok");
        }
        let below = tx
            .seal(&P, Class::Ip, false, 1, &[jump - 1; 16], 0)
            .expect("seals");
        tx.advance(&P).expect("ok");
        let at = tx
            .seal(&P, Class::Ip, false, 1, &[jump; 16], 0)
            .expect("seals");
        tx.advance(&P).expect("ok");
        let above = tx
            .seal(&P, Class::Ip, false, 1, &[jump + 1; 16], 0)
            .expect("seals");
        assert_eq!(open(&mut rx, &at, 0), Ok(vec![jump; 16]), "jump {jump}");
        assert_eq!(rx.phase(), jump);
        assert_eq!(
            open(&mut rx, &below, 0),
            Ok(vec![jump - 1; 16]),
            "the phase below is previous"
        );
        assert_eq!(
            open(&mut rx, &above, 0),
            Ok(vec![jump + 1; 16]),
            "the phase above is next"
        );
    }
}

#[test]
fn far_ahead_phases_cost_nothing_when_stale_or_over_budget_and_one_attempt_otherwise() {
    let (mut tx, mut rx) = pair(0);
    for _ in 0..10 {
        let pkt = tx.seal(&P, Class::Ip, false, 1, &[], 0).expect("seals");
        assert_eq!(open(&mut rx, &pkt, 0), Ok(Vec::new()));
    }
    // A forged packet marked p + 3 with a counter not above the highest seen.
    let mut stale = tx.seal(&P, Class::Ip, false, 1, &[], 0).expect("seals");
    stale[3] = 3;
    stale[8..16].copy_from_slice(&9u64.to_le_bytes());
    assert_eq!(open(&mut rx, &stale, 0), Err(RecvDrop::Stale));
    // Forged packets with fresh counters: 16 get one AEAD attempt each, the 17th none.
    for n in 0..16u64 {
        let mut forged = stale.clone();
        forged[8..16].copy_from_slice(&(1_000 + n).to_le_bytes());
        assert_eq!(
            open(&mut rx, &forged, 0),
            Err(RecvDrop::Auth),
            "attempt {n}"
        );
    }
    let mut forged = stale.clone();
    forged[8..16].copy_from_slice(&2_000u64.to_le_bytes());
    assert_eq!(open(&mut rx, &forged, 0), Err(RecvDrop::Budget));
    assert_eq!(
        rx.phase(),
        0,
        "nothing a forged packet does moves the phase"
    );
    // The budget refills at 16 a second: one token after 63 ms, not after 62.
    assert_eq!(open(&mut rx, &forged, 62), Err(RecvDrop::Budget));
    assert_eq!(open(&mut rx, &forged, 63), Err(RecvDrop::Auth));
    // A phase outside p - 1 .. p + 5 is dropped before any cryptography.
    for phase in [6u8, 7, 100, 254] {
        let mut far = stale.clone();
        far[3] = phase;
        far[8..16].copy_from_slice(&3_000u64.to_le_bytes());
        assert_eq!(
            open(&mut rx, &far, 10_000),
            Err(RecvDrop::Phase),
            "phase {phase}"
        );
    }
    // p - 1 with no previous key held.
    let mut back = stale.clone();
    back[3] = 255;
    assert_eq!(open(&mut rx, &back, 10_000), Err(RecvDrop::Phase));
    // The real traffic is untouched by all of it.
    let real = tx.seal(&P, Class::Ip, false, 1, &[], 0).expect("seals");
    assert_eq!(open(&mut rx, &real, 10_000), Ok(Vec::new()));
}

#[test]
fn a_replayed_packet_of_the_next_phase_does_not_move_the_phase_twice() {
    let (mut tx, mut rx) = pair(0);
    tx.advance(&P).expect("ok");
    let pkt = tx.seal(&P, Class::Ip, false, 1, &[], 0).expect("seals");
    assert_eq!(open(&mut rx, &pkt, 0), Ok(Vec::new()));
    assert_eq!(rx.phase(), 1);
    assert_eq!(open(&mut rx, &pkt, 0), Err(RecvDrop::Replay));
    assert_eq!(rx.phase(), 1);
}

#[test]
fn phase_numbers_wrap_at_256_for_the_receiver() {
    // A receiver never sees 256 phases in one session (the sender stops at 250), but its
    // arithmetic is modulo 256, and this checks the comparison is.
    let mut ls = secret(0x51);
    for _ in 0..254 {
        ls = next_lane_secret(&P, &ls).expect("ok");
    }
    let _ = lane_key(&P, &ls).expect("ok");
    let (_, mut rx) = pair(0);
    let (mut tx, _) = pair(0);
    for phase in 1..=249u16 {
        tx.advance(&P).expect("ok");
        let pkt = tx.seal(&P, Class::Ip, false, 1, &[], 0).expect("seals");
        assert_eq!(open(&mut rx, &pkt, 0), Ok(Vec::new()), "phase {phase}");
    }
    assert_eq!(rx.phase(), 249);
}

#[test]
fn the_two_suites_and_two_lane_secrets_do_not_open_each_other() {
    let mut tx = SendLane::new(&P, AeadAlg::Aes256Gcm, 0, secret(1), 0).expect("ok");
    let pkt = tx
        .seal(&P, Class::Ip, false, 1, &[0u8; 16], 0)
        .expect("seals");
    let mut same = RecvLane::new(&P, AeadAlg::Aes256Gcm, secret(1), 0).expect("ok");
    let mut other_suite = RecvLane::new(&P, AeadAlg::ChaCha20Poly1305, secret(1), 0).expect("ok");
    let mut other_secret = RecvLane::new(&P, AeadAlg::Aes256Gcm, secret(2), 0).expect("ok");
    assert_eq!(open(&mut other_suite, &pkt, 0), Err(RecvDrop::Auth));
    assert_eq!(open(&mut other_secret, &pkt, 0), Err(RecvDrop::Auth));
    assert_eq!(open(&mut same, &pkt, 0), Ok(vec![0u8; 16]));
    assert_eq!(same.highest(), Some(0));
}

/// N26, against the reference's own counts (`spec/vectors/n-negatives.json`): 100 forged
/// packets marked `p + 5` with fresh counters cost 16 AEAD attempts at one instant, and
/// 31 when spread evenly over one second; the phase does not move.
#[test]
fn n26_forged_look_ahead_packets_cost_what_the_reference_counted() {
    let file = common::vector("n-negatives");
    let observed = file
        .get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == "N24-N27")
        .expect("the transport negatives")
        .get("observed");
    let cases = [
        ("N26 100 forged p+5 packets, (a) all at one instant", 0u64),
        (
            "N26 100 forged p+5 packets, (b) spread evenly over one second",
            10,
        ),
    ];
    for (name, step_ms) in cases {
        let (_, mut rx) = pair(0);
        let (mut attempts, mut refused) = (0u32, 0u32);
        for i in 0..100u64 {
            let header = TransportHeader {
                class: Class::Ip,
                probe: false,
                lane: 1,
                phase: 5,
                receiver_index: 7,
                counter: 1_000 + i,
            };
            let aad = header.encode();
            match rx.open(&P, &header, &aad, &[0u8; 16], i * step_ms) {
                Err(RecvDrop::Auth) => attempts += 1,
                Err(RecvDrop::Budget) => refused += 1,
                other => panic!("{name}: packet {i} gave {other:?}"),
            }
        }
        assert_eq!(rx.phase(), 0, "{name}: the phase is unchanged");
        let want = observed.get(name).text();
        let mine = format!(
            "{attempts} AEAD attempts; phase unchanged; drops {{'7/fwd-2': {refused}, '7/fwd-4': {attempts}}}"
        );
        assert_eq!(mine, want, "{name}");
    }
}

/// The replay window's count for lane records (`k5p-paths-v1.md` §7.3): the total
/// accepted, and how many counters above a given one, checked against a set kept beside
/// it, over a run that goes forward, back and far ahead; above a counter more than 8191
/// below the highest it answers `None`.
#[test]
fn replay_window_counts_what_it_accepted_and_what_lies_above_a_counter() {
    let mut w = ReplayWindow::new();
    assert_eq!(
        w.accepted(Some(0)),
        Accepted {
            highest: None,
            total: 0,
            above: Some(0)
        }
    );
    let mut g: u64 = 0x2545_F491_4F6C_DD1D;
    let mut seen = std::collections::BTreeSet::new();
    let mut top = 0u64;
    for step in 0..60_000u64 {
        g ^= g << 13;
        g ^= g >> 7;
        g ^= g << 17;
        let c = match g % 16 {
            0..=10 => top + (g >> 8) % 3,
            11..=14 => top.saturating_sub((g >> 8) % 9000),
            _ => top + (g >> 8) % 12_000,
        };
        if w.accept(c) {
            assert!(seen.insert(c), "accepted twice: {c}");
        }
        top = top.max(c);
        let a = w.accepted(None);
        assert_eq!(
            (a.highest, a.total, a.above),
            (Some(top), seen.len() as u64, None)
        );
        if step % 97 == 0 {
            for back in [0u64, 1, 2, 63, 64, 65, 500, 8190, 8191, 8192, 9000] {
                let at = top.saturating_sub(back);
                let want = (top - at < REPLAY_WINDOW).then(|| seen.range(at + 1..).count() as u64);
                assert_eq!(w.accepted_above(at), want, "above {at}, top {top}");
                assert_eq!(w.accepted(Some(at)).above, want);
            }
            assert_eq!(w.accepted_above(top + 5), Some(0));
        }
    }
}

/// A receiving lane answers the same as its window, and counts what it opened.
#[test]
fn a_receiving_lane_counts_what_it_opened() {
    let (mut tx, mut rx) = pair(0);
    let mut kept = Vec::new();
    for k in 0..10u64 {
        let p = tx
            .seal(&P, Class::Ip, false, 7, &[k as u8; 16], 0)
            .expect("ok");
        if k % 3 == 1 {
            kept.push(p);
            continue;
        }
        open(&mut rx, &p, 0).expect("opens");
    }
    let a = rx.accepted(Some(5));
    assert_eq!(a.highest, Some(9));
    assert_eq!(a.total, 7, "three were held back");
    // Above 5: 6, 8 and 9 (7 was held back).
    assert_eq!(a.above, Some(3));
    for p in &kept {
        open(&mut rx, p, 0).expect("opens late");
    }
    assert_eq!(rx.accepted(Some(5)).above, Some(4));
    assert_eq!(rx.accepted(None).total, 10);
}

/// Marks against a set kept beside the window: at every step each mark's count is the
/// number of accepted counters at or below it, and it is final exactly when it is 8192
/// or more below the highest. Steps go forward, back inside the window, and far ahead.
#[test]
fn marks_count_what_was_accepted_at_or_below_them_and_freeze_when_the_window_passes() {
    let mut w = ReplayWindow::new();
    assert_eq!(w.mark(), None, "nothing accepted yet");
    assert!(w.marks().iter().all(Option::is_none));
    let mut g: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut seen = std::collections::BTreeSet::new();
    let mut top = 0u64;
    let mut made: Vec<u64> = Vec::new();
    for step in 0..80_000u64 {
        g ^= g << 13;
        g ^= g >> 7;
        g ^= g << 17;
        let c = match g % 32 {
            0..=20 => top + (g >> 8) % 3,
            21..=29 => top.saturating_sub((g >> 8) % 9000),
            30 => top + (g >> 8) % 5000,
            _ => top + (g >> 8) % 20_000,
        };
        if w.accept(c) {
            assert!(seen.insert(c));
        }
        top = top.max(c);
        if step % 41 == 0 {
            assert_eq!(w.mark(), Some(top));
            if made.last() != Some(&top) {
                made.push(top);
            }
            // A second mark at the same counter adds nothing.
            assert_eq!(w.mark(), Some(top));
        }
        if step % 7 == 0 {
            let got: Vec<Mark> = w.marks().iter().flatten().copied().collect();
            let want: Vec<u64> = made.iter().rev().take(MARKS).rev().copied().collect();
            assert_eq!(
                got.iter().map(|m| m.counter).collect::<Vec<_>>(),
                want,
                "the newest {MARKS} marks, oldest first"
            );
            for m in &got {
                assert_eq!(
                    m.count,
                    seen.range(..=m.counter).count() as u64,
                    "step {step}: at or below {}, top {top}",
                    m.counter
                );
                assert_eq!(m.is_final, top - m.counter >= REPLAY_WINDOW);
            }
        }
    }
}

/// `k5p-paths-v1.md` PN48 at the receiver: one lane at 100,000 packets a second for 10
/// seconds, nothing lost. A mark every 50 ms and a report every 500 ms: every report has
/// a settled mark (final, or 250 ms old), it is at least 8192 below the highest, its
/// count says nothing is missing, and the newest settled one is always final here.
#[test]
fn pn48_a_fast_lane_always_has_a_settled_mark() {
    let mut w = ReplayWindow::new();
    let per_ms = 100u64;
    let mut made_at: Vec<(u64, u64)> = Vec::new(); // (counter, ms)
    let mut last: Option<Mark> = None;
    let mut reports = 0;
    for ms in 0..10_000u64 {
        for k in 0..per_ms {
            assert!(w.accept(ms * per_ms + k));
        }
        if ms % 50 == 49 {
            let c = w.mark().expect("something accepted");
            made_at.push((c, ms));
        }
        if ms % 500 == 499 {
            let highest = w.highest().expect("something accepted");
            let settled = w
                .marks()
                .iter()
                .flatten()
                .rev()
                .find(|m| {
                    let at = made_at
                        .iter()
                        .find(|(c, _)| *c == m.counter)
                        .expect("made")
                        .1;
                    m.is_final || ms - at >= 250
                })
                .copied()
                .expect("a fast lane has a settled mark at every report");
            assert!(settled.is_final);
            assert!(highest - settled.counter >= REPLAY_WINDOW);
            assert!(highest - settled.counter < REPLAY_WINDOW + 50 * per_ms + per_ms);
            assert_eq!(settled.count, settled.counter + 1, "nothing is missing");
            if let Some(prev) = last {
                assert!(settled.counter > prev.counter);
                // The sender's loss between two records: what it sent in the range, less
                // the growth of the count.
                let sent = settled.counter - prev.counter;
                assert_eq!(sent - (settled.count - prev.count), 0);
            }
            last = Some(settled);
            reports += 1;
        }
    }
    assert_eq!(reports, 20);
}

/// A slow lane: 100 packets a second with one lost and one late. The mark settles by
/// its 250 ms, not by the window; the late packet is in its count once it has arrived,
/// and the lost one never is.
#[test]
fn a_slow_lanes_mark_counts_a_late_packet_and_not_a_lost_one() {
    let mut w = ReplayWindow::new();
    for c in 0..50u64 {
        if c != 20 && c != 30 {
            assert!(w.accept(c));
        }
    }
    assert_eq!(w.mark(), Some(49));
    let m = w.marks()[0].expect("one mark");
    assert_eq!((m.counter, m.count, m.is_final), (49, 48, false));
    for c in 50..80u64 {
        assert!(w.accept(c));
    }
    assert!(w.accept(30), "the late one");
    let m = w.marks()[0].expect("one mark");
    assert_eq!((m.count, m.is_final), (49, false), "20 is still missing");
    // A receiving lane gives the same.
    let (mut tx, mut rx) = pair(0);
    assert_eq!(rx.mark(), None);
    for k in 0..4u8 {
        let p = tx.seal(&P, Class::Ip, false, 7, &[k; 16], 0).expect("ok");
        open(&mut rx, &p, 0).expect("opens");
    }
    assert_eq!(rx.mark(), Some(3));
    let m = rx.marks()[0].expect("one mark");
    assert_eq!((m.counter, m.count, m.is_final), (3, 4, false));
}
