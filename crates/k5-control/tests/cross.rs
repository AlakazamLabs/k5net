//! Cross-verification (the release review's condition): signatures made here, and the
//! reference's, are also verified by a second library, AWS-LC through `aws-lc-rs`, which
//! shares no code with the libraries this crate signs and verifies with.

mod common;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, ML_DSA_65, UnparsedPublicKey};
use common::vector;
use k5control::sig::{FreshBytes, HybridSecret, MLDSA_SIG_LEN, Rnd, hybrid_verify, mldsa_verify};
use k5control::state::{HybridPublic, State};
use k5p_crypto::RustCrypto;
use p256::elliptic_curve::sec1::ToSec1Point as _;

const P: RustCrypto = RustCrypto;

struct Counting(u64);

impl FreshBytes for Counting {
    fn fill(&mut self, out: &mut [u8; 32]) {
        self.0 += 1;
        out[..8].copy_from_slice(&self.0.to_le_bytes());
        out[8] = 0x5A;
    }
}

/// Both halves of a hybrid signature over `label ‖ object`, by AWS-LC.
fn aws_verifies_hybrid(key: &HybridPublic, label: &[u8], object: &[u8], sig: &[u8]) -> bool {
    let message = [label, object].concat();
    let ed = UnparsedPublicKey::new(&ED25519, &key.ed[..])
        .verify(&message, &sig[..64])
        .is_ok();
    let mldsa = UnparsedPublicKey::new(&ML_DSA_65, &key.mldsa[..])
        .verify(&message, &sig[64..])
        .is_ok();
    ed && mldsa
}

#[test]
fn the_references_signatures_verify_under_a_second_library() {
    let file = vector("tier1/cv1");
    let e0 = &file.get("objects").list()[0];
    let state = State::decode(&P, &e0.get("state").bytes()).expect("the state");
    let message = e0.get("cosign_message_hex").bytes();
    let (label, object) = message.split_at(b"k5r cosign".len());
    let cosign = e0.get("cosign").bytes();
    assert!(aws_verifies_hybrid(&state.signer, label, object, &cosign));
    assert!(!aws_verifies_hybrid(&state.standby, label, object, &cosign));

    // The approvals. A token signs HASH("k5r approve" ‖ body), and HASH is SHA-256: for
    // P-256 that digest is the message hash itself, so AWS-LC, which hashes the message
    // with SHA-256 for this algorithm, is given the message.
    let body = e0.get("body").bytes();
    let approved = [&b"k5r approve"[..], &body[..]].concat();
    let digest = k5control::sig::token_digest(&P, b"k5r approve", &body);
    let mut p256_seen = 0;
    for approval in e0.get("approvals").list() {
        let record = state.admin[approval.get("key_index").number() as usize];
        let sig = approval.get("sig").bytes();
        match record[0] {
            1 => {
                assert!(
                    UnparsedPublicKey::new(&ED25519, &record[1..33])
                        .verify(&digest, &sig)
                        .is_ok()
                );
            }
            2 => {
                // AWS-LC takes the point uncompressed.
                let point = p256::PublicKey::from_sec1_bytes(&record[1..])
                    .expect("on the curve")
                    .to_sec1_point(false);
                assert!(
                    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point.as_bytes())
                        .verify(&approved, &sig)
                        .is_ok()
                );
                p256_seen += 1;
            }
            other => panic!("alg {other}"),
        }
    }
    assert_eq!(p256_seen, 1);
}

#[test]
fn a_hundred_hedged_signatures_made_here_verify_under_a_second_library() {
    let mut source = Counting(0);
    for n in 0..100u8 {
        let signer = HybridSecret::from_seed(&P, &[n; 32]).expect("a key pair");
        let object = vec![n; usize::from(n) * 7];
        let sig = signer
            .sign(b"k5r heartbeat", &object, Rnd::fresh(&mut source))
            .expect("signs");
        hybrid_verify(signer.public(), b"k5r heartbeat", &object, &sig).expect("here");
        assert!(
            aws_verifies_hybrid(signer.public(), b"k5r heartbeat", &object, &sig[..]),
            "signature {n} under AWS-LC"
        );
        let mut broken = sig.clone();
        broken[64 + usize::from(n)] ^= 0x80;
        assert!(!aws_verifies_hybrid(
            signer.public(),
            b"k5r heartbeat",
            &object,
            &broken[..]
        ));
    }
}

/// One ML-DSA-65 signature and message under `key`, judged here and by AWS-LC.
fn both(key: &HybridPublic, message: &[u8], sig: &[u8; MLDSA_SIG_LEN]) -> (bool, bool) {
    let ours = mldsa_verify(&key.mldsa, message, sig).is_ok();
    let theirs = UnparsedPublicKey::new(&ML_DSA_65, &key.mldsa[..])
        .verify(message, &sig[..])
        .is_ok();
    (ours, theirs)
}

/// An ML-DSA-65 signature is the challenge (48 bytes), the response z (3,200), and the
/// hint: 55 positions, then one running count for each of the 6 rows.
const HINT_AT: usize = 48 + 3200;
const OMEGA: u8 = 55;

#[test]
fn a_signature_whose_hint_is_not_the_one_encoding_is_refused_here_and_there() {
    // The library's verifier once took hints whose last count was past the limit
    // (fixed before the version pinned here). This does not rest on that word.
    let signer = HybridSecret::from_seed(&P, &[0x24; 32]).expect("a key pair");
    let message = [&b"k5r heartbeat"[..], b"the object"].concat();
    let hybrid = signer
        .sign(
            b"k5r heartbeat",
            b"the object",
            Rnd::fresh(&mut Counting(7)),
        )
        .expect("signs");
    let mut sig = [0u8; MLDSA_SIG_LEN];
    sig.copy_from_slice(&hybrid[64..]);
    assert_eq!(both(signer.public(), &message, &sig), (true, true));
    let counts = HINT_AT + usize::from(OMEGA);
    let used = sig[MLDSA_SIG_LEN - 1];
    assert!(used <= OMEGA);

    // Every other value of each row's running count.
    for row in 0..6 {
        for value in 0..=255u8 {
            if value == sig[counts + row] {
                continue;
            }
            let mut other = sig;
            other[counts + row] = value;
            assert_eq!(
                both(signer.public(), &message, &other),
                (false, false),
                "row {row} count {value}"
            );
        }
    }
    // Every unused position must be zero: one made non-zero is another encoding.
    for at in usize::from(used)..usize::from(OMEGA) {
        for value in [1u8, 0x80, 0xFF] {
            let mut other = sig;
            other[HINT_AT + at] = value;
            assert_eq!(
                both(signer.public(), &message, &other),
                (false, false),
                "padding {at} = {value}"
            );
        }
    }
    // Every used position, each other value: positions in a row must ascend, and a
    // changed hint gives another w1.
    for at in 0..usize::from(used) {
        for delta in [1u8, 2, 0x80, 0xFF] {
            let mut other = sig;
            other[HINT_AT + at] = other[HINT_AT + at].wrapping_add(delta);
            assert_eq!(
                both(signer.public(), &message, &other),
                (false, false),
                "hint {at} + {delta}"
            );
        }
    }
}

#[test]
fn on_four_thousand_changed_signatures_this_verifier_and_a_second_agree() {
    // A verifier that accepts too much (the library's once did: its bound on z was
    // twice what FIPS 204 allows) is not caught by checking that good signatures pass.
    // Here every changed signature must get the same verdict from both, and none of
    // them may pass.
    let signer = HybridSecret::from_seed(&P, &[0x42; 32]).expect("a key pair");
    let message = [&b"k5r cosign"[..], b"an entry"].concat();
    let hybrid = signer
        .sign(b"k5r cosign", b"an entry", Rnd::fresh(&mut Counting(99)))
        .expect("signs");
    let mut sig = [0u8; MLDSA_SIG_LEN];
    sig.copy_from_slice(&hybrid[64..]);
    assert_eq!(both(signer.public(), &message, &sig), (true, true));

    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut accepted = 0;
    for n in 0..4000u32 {
        let mut other = sig;
        // A third each: one bit anywhere; a whole byte in z, where the bound is; the
        // top bits of one 20-bit coefficient of z set, which makes it as large as the
        // encoding allows.
        match n % 3 {
            0 => {
                let at = next() as usize % MLDSA_SIG_LEN;
                other[at] ^= 1 << (next() % 8);
            }
            1 => {
                let at = 48 + next() as usize % 3200;
                other[at] = next() as u8;
            }
            _ => {
                // 4 coefficients of 20 bits in every 10 bytes.
                let at = 48 + (next() as usize % 320) * 10;
                for byte in &mut other[at..at + 10] {
                    *byte = if next() % 2 == 0 { 0x00 } else { 0xFF };
                }
            }
        }
        if other == sig {
            continue;
        }
        let (ours, theirs) = both(signer.public(), &message, &other);
        assert_eq!(ours, theirs, "the two verifiers differ on change {n}");
        accepted += usize::from(ours);
    }
    assert_eq!(accepted, 0, "no changed signature verifies");
}
