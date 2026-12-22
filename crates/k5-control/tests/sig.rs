//! Signatures against the reference's bytes (CV1's entry 0) and the rules of §1.

mod common;

use common::{hex, vector};
use k5control::sig::{
    FreshBytes, HYBRID_SIG_LEN, HybridSecret, Rnd, hybrid_verify, token_digest, token_verify,
};
use k5control::state::State;
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;

/// A source that never gives the same bytes twice (a test's stand-in for the kernel's).
struct Counting(u64);

impl FreshBytes for Counting {
    fn fill(&mut self, out: &mut [u8; 32]) {
        self.0 += 1;
        out[..8].copy_from_slice(&self.0.to_le_bytes());
    }
}

/// `(r, n - s)` for a P-256 signature `(r, s)`: the other signature the equation takes.
fn high_s_twin(sig: &[u8; 64]) -> [u8; 64] {
    // n, the order of the P-256 group, big-endian.
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    let mut out = *sig;
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(N[i]) - i16::from(sig[32 + i]) - borrow;
        borrow = i16::from(d < 0);
        out[32 + i] = (d + 256 * borrow) as u8;
    }
    assert_eq!(borrow, 0, "s is below n");
    out
}

fn sig_of(json: &common::Json) -> Box<[u8; HYBRID_SIG_LEN]> {
    let bytes = json.bytes();
    let mut out = Box::new([0u8; HYBRID_SIG_LEN]);
    out.copy_from_slice(&bytes);
    out
}

#[test]
fn cv1_entry_0_its_token_approvals_and_its_co_signature() {
    let file = vector("tier1/cv1");
    let e0 = &file.get("objects").list()[0];
    let body = e0.get("body").bytes();
    let state = State::decode(&P, &e0.get("state").bytes()).expect("the state");

    // The approvals: each token signs HASH("k5r approve" ‖ body).
    let digest = token_digest(&P, b"k5r approve", &body);
    assert_eq!(hex(&digest), e0.get("approval_digest").text());
    let mut algs = Vec::new();
    for approval in e0.get("approvals").list() {
        let index = approval.get("key_index").number() as usize;
        let record = state.admin[index];
        let sig: [u8; 64] = approval.get("sig").array();
        token_verify(&record, &digest, &sig).expect("the reference's approval verifies");
        let mut wrong = digest;
        wrong[0] ^= 1;
        assert!(
            token_verify(&record, &wrong, &sig).is_err(),
            "another digest"
        );
        if record[0] == 2 {
            // The high-s twin of a valid P-256 signature, (r, n - s), satisfies the
            // ECDSA equation too. It is refused: one signature, one encoding (§1).
            let twin = high_s_twin(&sig);
            assert_ne!(twin, sig);
            assert!(
                token_verify(&record, &digest, &twin).is_err(),
                "the high-s twin"
            );
        }
        algs.push(record[0]);
    }
    assert_eq!(algs, [1, 1, 2], "tokA and tokB are Ed25519, tokC is P-256");

    // The co-signature: hybrid, over "k5r cosign" ‖ what the record's hex gives.
    let message = e0.get("cosign_message_hex").bytes();
    let label = b"k5r cosign";
    assert_eq!(&message[..label.len()], label);
    let object = &message[label.len()..];
    let cosign = sig_of(e0.get("cosign"));
    hybrid_verify(&state.signer, label, object, &cosign).expect("the co-signature verifies");
    assert!(
        hybrid_verify(&state.standby, label, object, &cosign).is_err(),
        "not under the standby key"
    );
    // Each half matters: one flipped bit in either refuses the whole.
    for at in [0, 63, 64, HYBRID_SIG_LEN - 1] {
        let mut broken = cosign.clone();
        broken[at] ^= 1;
        assert!(
            hybrid_verify(&state.signer, label, object, &broken).is_err(),
            "byte {at}"
        );
    }

    // The signer's key from its seed (inputs.json: the byte 24 repeated), and the same
    // signature made here with the vectors' rnd of 32 zero bytes.
    let signer = HybridSecret::from_seed(&P, &[0x24; 32]).expect("a key pair");
    assert_eq!(signer.public(), &state.signer, "the derived public key");
    let made = signer
        .sign(label, object, Rnd::fixed([0; 32]))
        .expect("signs");
    assert_eq!(
        hex(&made[..]),
        hex(&cosign[..]),
        "the co-signature, byte for byte"
    );
}

#[test]
fn two_hedged_signatures_of_one_message_differ_and_both_verify() {
    let signer = HybridSecret::from_seed(&P, &[0x24; 32]).expect("a key pair");
    let mut source = Counting(0);
    let a = signer
        .sign(b"k5r cosign", b"one message", Rnd::fresh(&mut source))
        .expect("signs");
    let b = signer
        .sign(b"k5r cosign", b"one message", Rnd::fresh(&mut source))
        .expect("signs");
    assert_eq!(a[..64], b[..64], "Ed25519 is deterministic");
    assert_ne!(a[64..], b[64..], "the ML-DSA parts differ: hedged");
    for sig in [&a, &b] {
        hybrid_verify(signer.public(), b"k5r cosign", b"one message", sig).expect("verifies");
        assert!(hybrid_verify(signer.public(), b"k5r device", b"one message", sig).is_err());
    }
}
