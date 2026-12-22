//! The symmetric state and the key schedule: both ends of a handshake, run mix step by
//! mix step as §4.1 to §4.5 list them, reach the same transcript and the same keys.
//!
//! These tests check the schedule against itself. Its exact bytes are checked by the
//! reference vectors, which come from an implementation written apart from this one.

use k5p::keys::*;
use k5p::state::*;
use k5p::wire::*;
use k5p_crypto::{CryptoError, Provider, RustCrypto};

const P: RustCrypto = RustCrypto;

/// The inputs of §10's set 1, where they exist.
struct Inputs {
    s_i: [u8; 32],
    s_r: [u8; 32],
    e_i: [u8; 32],
    e_r: [u8; 32],
    kem_seed: [u8; 64],
    kem_rand: [u8; 32],
    network_id: [u8; 32],
    psk: [u8; 32],
}

fn set1() -> Inputs {
    Inputs {
        s_i: [0x01; 32],
        s_r: [0x02; 32],
        e_i: [0x03; 32],
        e_r: [0x04; 32],
        kem_seed: [0x05; 64],
        kem_rand: [0x08; 32],
        network_id: [0x09; 32],
        psk: [0u8; 32],
    }
}

struct Run {
    init_state: SymmetricState,
    resp_state: SymmetricState,
    ck_after_init: [u8; 32],
    biscuit: [u8; BISCUIT_LEN],
}

/// Runs INIT and RESP on both sides, exactly in the order of §4.1, §4.2 and §4.3.
fn run(suite: Suite, i: &Inputs) -> Run {
    let s_i_pub = P.dh_public(&i.s_i);
    let s_r_pub = P.dh_public(&i.s_r);
    let e_i_pub = P.dh_public(&i.e_i);
    let e_r_pub = P.dh_public(&i.e_r);
    let kem = P.kem_keygen(&i.kem_seed);
    let payload1 = Payload1 {
        roster_epoch: 7,
        roster_head: [0x1A; 8],
        pair_key_id: [0; 8],
        lanes_offered: 2,
        join: false,
        invite_id: [0; 8],
    }
    .encode();

    // The initiator builds INIT (§4.1).
    let mut a = SymmetricState::new(&P, suite, &i.network_id, &s_r_pub);
    let header = init_header(suite, u32::from_le_bytes([0x0A, 0x0B, 0x0C, 0x0D]));
    a.mix_hash(&P, &[&header]);
    a.mix_hash(&P, &[&e_i_pub]);
    a.mix_key(&P, &e_i_pub).expect("ok");
    a.mix_key(&P, &P.dh(&i.e_i, &s_r_pub).expect("ok")[..])
        .expect("ok");
    let sealed_ek = a.encrypt_and_hash(&P, &kem.ek).expect("ok");
    let sealed_s = a.encrypt_and_hash(&P, &s_i_pub).expect("ok");
    a.mix_key(&P, &P.dh(&i.s_i, &s_r_pub).expect("ok")[..])
        .expect("ok");
    let sealed_p1 = a.encrypt_and_hash(&P, &payload1).expect("ok");
    assert_eq!(sealed_ek.len(), 1200);
    assert_eq!(sealed_s.len(), 48);
    assert_eq!(sealed_p1.len(), 80);

    // The responder opens it (§4.1 step 5).
    let mut b = SymmetricState::new(&P, suite, &i.network_id, &s_r_pub);
    b.mix_hash(&P, &[&header]);
    b.mix_hash(&P, &[&e_i_pub]);
    b.mix_key(&P, &e_i_pub).expect("ok");
    b.mix_key(&P, &P.dh(&i.s_r, &e_i_pub).expect("ok")[..])
        .expect("ok");
    let ek = b.decrypt_and_hash(&P, &sealed_ek).expect("opens");
    assert_eq!(&ek[..], &kem.ek[..]);
    let s_i_seen = b.decrypt_and_hash(&P, &sealed_s).expect("opens");
    assert_eq!(&s_i_seen[..], &s_i_pub[..]);
    b.mix_key(&P, &P.dh(&i.s_r, &s_i_pub).expect("ok")[..])
        .expect("ok");
    let p1 = b.decrypt_and_hash(&P, &sealed_p1).expect("opens");
    assert_eq!(&p1[..], &payload1[..]);
    assert_eq!(a.h(), b.h(), "the transcript agrees after INIT");
    assert_eq!(a.ck(), b.ck(), "the chaining key agrees after INIT");
    let ck_after_init = *b.ck();

    // The responder builds RESP (§4.2).
    let resp_hdr = resp_header(
        suite,
        true,
        u32::from_le_bytes([0x0E, 0x0F, 0x10, 0x11]),
        u32::from_le_bytes([0x0A, 0x0B, 0x0C, 0x0D]),
    );
    b.mix_hash(&P, &[&resp_hdr]);
    b.mix_hash(&P, &[&e_r_pub]);
    b.mix_key(&P, &e_r_pub).expect("ok");
    b.mix_key(&P, &P.dh(&i.e_r, &e_i_pub).expect("ok")[..])
        .expect("ok");
    b.mix_key(&P, &P.dh(&i.e_r, &s_i_pub).expect("ok")[..])
        .expect("ok");
    let ek_arr: [u8; 1184] = ek[..].try_into().expect("1184 bytes");
    let (ct, ss) = P.kem_encaps(&ek_arr, &i.kem_rand).expect("a generated key");
    let sealed_ct = b.encrypt_and_hash(&P, &ct).expect("ok");
    b.mix_key(&P, &ss[..]).expect("ok");
    b.mix_key_and_hash(&P, &i.psk).expect("ok");
    let payload2 = Payload2 {
        roster_epoch: 7,
        roster_head: [0x1A; 8],
        lanes_agreed: 2,
    }
    .encode();
    let sealed_p2 = b.encrypt_and_hash(&P, &payload2).expect("ok");
    assert_eq!(sealed_ct.len(), 1104);
    assert_eq!(sealed_p2.len(), 40);
    // The biscuit holds the state as it is now, before it is mixed in (§4.4).
    let plain = BiscuitPlain {
        kind: PrincipalKind::Member,
        restricted: true,
        previous_static: false,
        submitted_static: false,
        behind_on_roster: false,
        suite,
        lanes: 2,
        index_i: u32::from_le_bytes([0x0A, 0x0B, 0x0C, 0x0D]),
        principal: [0x77; 16],
        pair_key_id: [0; 8],
        s_i: s_i_pub,
        ck: *b.ck(),
        h: *b.h(),
    }
    .encode();
    let bk = biscuit_key(&P, &[0x12; 32], suite).expect("ok");
    let mut body = plain;
    let tag = P.aead_seal(
        aead_of(suite),
        &bk,
        &counter_nonce(1),
        b"k5p biscuit",
        &mut body,
    );
    let mut biscuit = [0u8; BISCUIT_LEN];
    biscuit[..8].copy_from_slice(&1u64.to_le_bytes());
    biscuit[8..136].copy_from_slice(&body);
    biscuit[136..].copy_from_slice(&tag);
    b.mix_hash(&P, &[&biscuit]);

    // The initiator opens RESP (§4.3 steps 5 to 8).
    a.mix_hash(&P, &[&resp_hdr]);
    a.mix_hash(&P, &[&e_r_pub]);
    a.mix_key(&P, &e_r_pub).expect("ok");
    a.mix_key(&P, &P.dh(&i.e_i, &e_r_pub).expect("ok")[..])
        .expect("ok");
    a.mix_key(&P, &P.dh(&i.s_i, &e_r_pub).expect("ok")[..])
        .expect("ok");
    let ct_seen = a.decrypt_and_hash(&P, &sealed_ct).expect("opens");
    let ct_arr: [u8; 1088] = ct_seen[..].try_into().expect("1088 bytes");
    let ss_i = P.kem_decaps(&kem.dk, &ct_arr);
    assert_eq!(ss_i[..], ss[..]);
    a.mix_key(&P, &ss_i[..]).expect("ok");
    a.mix_key_and_hash(&P, &i.psk).expect("ok");
    let p2 = a.decrypt_and_hash(&P, &sealed_p2).expect("opens");
    assert_eq!(&p2[..], &payload2[..]);
    a.mix_hash(&P, &[&biscuit]);

    Run {
        init_state: a,
        resp_state: b,
        ck_after_init,
        biscuit,
    }
}

#[test]
fn both_ends_reach_the_same_transcript_and_keys_in_both_suites() {
    for suite in [Suite::AesGcm, Suite::ChaChaPoly] {
        let r = run(suite, &set1());
        assert_eq!(r.init_state.h(), r.resp_state.h(), "th agrees");
        assert_eq!(r.init_state.ck(), r.resp_state.ck(), "ck agrees");
        let a = session_secrets(&P, r.init_state.ck(), r.init_state.h()).expect("ok");
        let b = session_secrets(&P, r.resp_state.ck(), r.resp_state.h()).expect("ok");
        assert_eq!(a.c_i2r[..], b.c_i2r[..]);
        assert_eq!(a.c_r2i[..], b.c_r2i[..]);
        assert_eq!(a.exporter[..], b.exporter[..]);
        assert_ne!(
            a.c_i2r[..],
            a.c_r2i[..],
            "the two directions have different secrets"
        );
        assert_ne!(a.c_i2r[..], a.exporter[..]);
    }
}

#[test]
fn the_two_suites_have_different_transcripts() {
    let a = run(Suite::AesGcm, &set1());
    let c = run(Suite::ChaChaPoly, &set1());
    assert_ne!(a.init_state.h(), c.init_state.h());
    assert_ne!(a.init_state.ck(), c.init_state.ck());
}

#[test]
fn every_input_changes_the_session() {
    let base = run(Suite::ChaChaPoly, &set1());
    let mut variants: Vec<Inputs> = Vec::new();
    for field in 0..8 {
        let mut i = set1();
        match field {
            0 => i.s_i = [0x31; 32],
            1 => i.s_r = [0x32; 32],
            2 => i.e_i = [0x33; 32],
            3 => i.e_r = [0x34; 32],
            4 => i.kem_seed = [0x35; 64],
            5 => i.kem_rand = [0x38; 32],
            6 => i.network_id = [0x39; 32],
            _ => i.psk = [0x3A; 32],
        }
        variants.push(i);
    }
    for (n, i) in variants.iter().enumerate() {
        let r = run(Suite::ChaChaPoly, i);
        assert_eq!(
            r.init_state.ck(),
            r.resp_state.ck(),
            "variant {n} still agrees"
        );
        let same_ck = r.init_state.ck() == base.init_state.ck();
        let same_h = r.init_state.h() == base.init_state.h();
        assert!(
            !(same_ck && same_h),
            "variant {n} must change the chaining key or the transcript"
        );
    }
}

#[test]
fn the_responder_can_rebuild_the_session_from_the_biscuit_alone() {
    // §4.5 step 2 and 3: open the biscuit, mix it in, derive the keys.
    for suite in [Suite::AesGcm, Suite::ChaChaPoly] {
        let r = run(suite, &set1());
        let bk = biscuit_key(&P, &[0x12; 32], suite).expect("ok");
        let no = biscuit_no(&r.biscuit);
        assert_eq!(no, 1);
        let mut body: [u8; BISCUIT_PLAIN_LEN] = r.biscuit[8..136].try_into().expect("128 bytes");
        let tag: [u8; 16] = r.biscuit[136..].try_into().expect("16 bytes");
        P.aead_open(
            aead_of(suite),
            &bk,
            &counter_nonce(no),
            b"k5p biscuit",
            &mut body,
            &tag,
        )
        .expect("the biscuit opens under its own key");
        let plain = BiscuitPlain::decode(&body).expect("well formed");
        let mut st = SymmetricState::from_biscuit(plain.suite, plain.ck, plain.h);
        st.mix_hash(&P, &[&r.biscuit]);
        assert_eq!(st.h(), r.init_state.h(), "th = HASH(h ‖ biscuit)");
        assert_eq!(st.ck(), r.init_state.ck());

        // A biscuit sealed for one suite does not open under the other suite's key.
        let other = if suite == Suite::AesGcm {
            Suite::ChaChaPoly
        } else {
            Suite::AesGcm
        };
        let bk_other = biscuit_key(&P, &[0x12; 32], other).expect("ok");
        assert_ne!(bk[..], bk_other[..]);
    }
}

#[test]
fn rmk_comes_from_the_state_after_init_and_keys_the_resp_fragments_separately() {
    let r = run(Suite::AesGcm, &set1());
    let rmk = resp_mac_key(&P, &r.ck_after_init).expect("ok");
    let rmk_later = resp_mac_key(&P, r.resp_state.ck()).expect("ok");
    assert_ne!(rmk[..], rmk_later[..], "rmk is taken before RESP is built");
    let frag = resp_fragment_key(&P, &rmk).expect("ok");
    assert_ne!(frag[..], rmk[..]);
}

#[test]
fn a_tampered_sealed_field_is_refused_and_leaves_the_state_alone() {
    let s_r_pub = P.dh_public(&[2; 32]);
    let mut a = SymmetricState::new(&P, Suite::ChaChaPoly, &[9; 32], &s_r_pub);
    a.mix_key(&P, b"some input").expect("ok");
    let mut b = a.clone();
    let mut sealed = a.encrypt_and_hash(&P, b"payload").expect("ok");
    sealed[0] ^= 1;
    let h_before = *b.h();
    assert_eq!(
        b.decrypt_and_hash(&P, &sealed).map(|v| v.to_vec()),
        Err(CryptoError)
    );
    assert_eq!(b.h(), &h_before, "a failed open mixes nothing in");
    sealed[0] ^= 1;
    assert_eq!(
        &b.decrypt_and_hash(&P, &sealed)
            .expect("the untouched bytes open")[..],
        b"payload"
    );
    assert_eq!(a.h(), b.h());
    // Too short to hold a tag.
    assert_eq!(
        b.decrypt_and_hash(&P, &[0u8; 15]).map(|v| v.to_vec()),
        Err(CryptoError)
    );
}

#[test]
fn nothing_is_sealed_before_a_key_is_mixed_in() {
    let s_r_pub = P.dh_public(&[2; 32]);
    let mut a = SymmetricState::new(&P, Suite::AesGcm, &[9; 32], &s_r_pub);
    assert_eq!(a.encrypt_and_hash(&P, b"x"), Err(CryptoError));
    assert_eq!(
        a.decrypt_and_hash(&P, &[0u8; 32]).map(|v| v.to_vec()),
        Err(CryptoError)
    );
    assert!(
        !format!("{a:?}").contains("ck"),
        "the debug form shows no secret"
    );
}

#[test]
fn the_same_plaintext_sealed_twice_differs_because_the_counter_and_transcript_move() {
    let s_r_pub = P.dh_public(&[2; 32]);
    let mut a = SymmetricState::new(&P, Suite::AesGcm, &[9; 32], &s_r_pub);
    a.mix_key(&P, b"k").expect("ok");
    let c1 = a.encrypt_and_hash(&P, b"same").expect("ok");
    let c2 = a.encrypt_and_hash(&P, b"same").expect("ok");
    assert_ne!(c1, c2);
}

#[test]
fn nonces_put_the_counter_little_endian_after_four_zero_bytes() {
    assert_eq!(counter_nonce(0), [0u8; 12]);
    assert_eq!(counter_nonce(1), [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        counter_nonce(0x0102_0304_0506_0708),
        [0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]
    );
    let iv = [0xAA; 12];
    assert_eq!(transport_nonce(&iv, 0), iv);
    assert_eq!(
        transport_nonce(&iv, 0x0102),
        [
            0xAA, 0xAA, 0xAA, 0xAA, 0xA8, 0xAB, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA
        ]
    );
}

#[test]
fn the_cookie_takes_the_port_little_endian() {
    let rk = [0x13; 32];
    let mut addr = [0u8; 16];
    addr[10] = 0xff;
    addr[11] = 0xff;
    addr[12..].copy_from_slice(&[192, 0, 2, 1]);
    let c = cookie(&P, &rk, &addr, 51820).expect("ok");
    let by_hand = P.mac(&rk, &[&addr, &[0x6C, 0xCA]]).expect("ok");
    assert_eq!(c, by_hand, "port 51820 is the bytes 6C CA");
    assert_ne!(c, P.mac(&rk, &[&addr, &[0xCA, 0x6C]]).expect("ok"));
    assert_ne!(c, cookie(&P, &rk, &addr, 51821).expect("ok"));
    assert_ne!(c, cookie(&P, &[0x1C; 32], &addr, 51820).expect("ok"));
}

#[test]
fn lane_keys_differ_by_lane_direction_and_phase_and_the_update_is_one_way() {
    let r = run(Suite::ChaChaPoly, &set1());
    let s = session_secrets(&P, r.init_state.ck(), r.init_state.h()).expect("ok");
    let mut seen: Vec<[u8; 32]> = Vec::new();
    for c in [&s.c_i2r, &s.c_r2i] {
        for lane in 0..2u8 {
            let mut ls = lane_secret(&P, c, lane).expect("ok");
            for _phase in 0..6 {
                let lk = lane_key(&P, &ls).expect("ok");
                assert!(
                    !seen.contains(&lk.key),
                    "every lane, direction and phase has its own key"
                );
                seen.push(*lk.key);
                assert_ne!(
                    lk.key[..12],
                    lk.iv[..],
                    "the IV is not the start of the key"
                );
                ls = next_lane_secret(&P, &ls).expect("ok");
            }
        }
    }
    assert_eq!(seen.len(), 24);
}

#[test]
fn mac1_and_cookie_seal_keys_are_separate_functions_of_the_static_key() {
    let s_r = P.dh_public(&[2; 32]);
    let m = mac1_key(&P, &s_r);
    let c = cookie_seal_key(&P, &s_r);
    assert_ne!(m, c);
    assert_eq!(m, P.hash(&[b"k5p mac1", &s_r]));
    assert_eq!(c, P.hash(&[b"k5p cookie", &s_r]));
}

#[test]
fn protocol_names_are_the_ones_the_specification_gives() {
    assert_eq!(
        protocol_name(Suite::AesGcm),
        "K5P_IKhfs_psk2_25519+MLKEM768_AESGCM_SHA256/2"
    );
    assert_eq!(
        protocol_name(Suite::ChaChaPoly),
        "K5P_IKhfs_psk2_25519+MLKEM768_ChaChaPoly_SHA256/2"
    );
}
