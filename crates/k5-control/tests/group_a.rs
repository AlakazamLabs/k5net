//! The reference's record of job 78's group A (`vectors/control/ref/node/
//! audit78-group-a.json`), the rows this crate decides: C1.1 and C1.5 (a P-256
//! signature), C1.2 (a hybrid signature), and C3's malformed states.
//!
//! **How strong each tie to the record is.**
//! - **C1.1 and C1.5: on the record's BYTES.** Its six signatures are given to this
//!   crate's verifier under the record's key record for tokC (required to be tier 1's)
//!   and the record's digest (required to be this crate's for the record's entry body),
//!   and each verdict is compared with the record's.
//! - **C1.2: on the record's BYTES.** Its three hybrid signatures, the signer's public
//!   key, the label and the two objects are the record's; each verdict is compared.
//! - **C3: by outcome only, and the states are this test's own.** The record names
//!   eleven faults "of p0's state" in words. Here each is made in tier 1's state after
//!   `e8` (three tokens, members with addresses), which may not be the record's p0; what
//!   is compared is that each named fault is refused, and for which kind of reason. The
//!   record's reasons are its own words; this crate's are `Malformed`'s variants, and
//!   the pairing is written out below.
//!
//! The entry and heartbeat halves of C1.1 and C1.2 (an entry refused at §2.4 step 2, a
//! heartbeat at §6.2 step 2) are judged where entries and heartbeats are: `k5-roster`.

mod common;

use common::{Json, vector};
use k5control::sig::{HYBRID_SIG_LEN, TOKEN_SIG_LEN, hybrid_verify, token_digest, token_verify};
use k5control::state::{HybridPublic, Malformed, State};
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;

/// The record's row with this id.
fn row(id: &str) -> Json {
    let file = vector("node/audit78-group-a");
    file.get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == id)
        .unwrap_or_else(|| panic!("no row {id}"))
        .clone()
}

fn entries(map: &Json) -> &[(String, Json)] {
    match map {
        Json::Object(pairs) => pairs,
        other => panic!("not a map: {other:?}"),
    }
}

#[test]
fn c1_1_and_c1_5_only_the_low_s_64_byte_form_of_a_p256_signature_verifies() {
    let r = row("C1.1-C1.5");
    // tokC's key record and the digest, as the record gives them; and each must be what
    // this crate has: the record of tier 1's tokC, and HASH("k5r approve" ‖ entry_body).
    let tok_c: [u8; 34] = r.get("tokC_key_record").array();
    let cv1 = vector("tier1/cv1");
    let tier1: [u8; 34] = cv1
        .get("admin_order")
        .list()
        .iter()
        .find(|k| k.get("key").text() == "tokC")
        .expect("tokC")
        .get("key_record")
        .array();
    assert_eq!(tok_c, tier1, "tokC's key record");
    let theirs: [u8; 32] = r.get("digest").array();
    let digest = token_digest(&P, b"k5r approve", &r.get("entry_body").bytes());
    println!("the record's digest: {}", common::hex(&theirs));
    println!("this crate's digest: {}", common::hex(&digest));
    assert_eq!(digest, theirs, "the digest tokC signed");
    let cases = entries(r.get("token_level"));
    assert_eq!(cases.len(), 6);
    let mut verified = Vec::new();
    for (name, case) in cases {
        let bytes = case.get("signature").bytes();
        let theirs = matches!(case.get("verifies"), Json::Bool(true));
        // A signature is 64 bytes: anything else (DER) is no signature at all here.
        let ours = match <[u8; TOKEN_SIG_LEN]>::try_from(bytes.as_slice()) {
            Ok(sig) => token_verify(&tok_c, &digest, &sig).is_ok(),
            Err(_) => {
                assert!(name.starts_with("DER"), "{name}: {} bytes", bytes.len());
                false
            }
        };
        assert_eq!(ours, theirs, "{name}");
        if ours {
            verified.push(name.as_str());
        }
    }
    assert_eq!(verified, ["low s (as signed)"], "only the one form");
}

#[test]
fn c1_2_the_records_hybrid_signatures_with_either_half_from_another_object() {
    let r = row("C1.2");
    let level = r.get("signature_level");
    let key_bytes = r.get("signer_public_key").bytes();
    assert_eq!(
        key_bytes.len(),
        32 + 1952,
        "Ed25519's key, then ML-DSA-65's"
    );
    let mut ed = [0u8; 32];
    ed.copy_from_slice(&key_bytes[..32]);
    let mut mldsa = Box::new([0u8; 1952]);
    mldsa.copy_from_slice(&key_bytes[32..]);
    let key = HybridPublic { ed, mldsa };
    let signed = level.get("signed");
    let label = signed.get("label").text().as_bytes().to_vec();
    let (object, other) = (
        signed.get("object").bytes(),
        signed.get("another object").bytes(),
    );
    let cases = entries(level.get("signatures"));
    assert_eq!(cases.len(), 3);
    let mut verdicts = Vec::new();
    for (name, case) in cases {
        let sig: [u8; HYBRID_SIG_LEN] = case.get("bytes").array();
        let ours = hybrid_verify(&key, &label, &object, &sig).is_ok();
        assert_eq!(
            ours,
            matches!(case.get("verifies over the object"), Json::Bool(true)),
            "{name}"
        );
        // Neither mixed one is a signature over the other object either.
        assert!(hybrid_verify(&key, &label, &other, &sig).is_err(), "{name}");
        verdicts.push(ours);
    }
    assert_eq!(verdicts, [true, false, false]);
}

/// Tier 1's state after `e8`: three tokens, a standby, members with addresses.
fn state_after_e8() -> State {
    let cv2 = vector("tier1/cv2");
    let e8 = cv2
        .get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == "e8")
        .expect("e8");
    State::decode(&P, &e8.get("state").bytes()).expect("tier 1's state")
}

#[test]
fn c3_each_of_the_eleven_faults_makes_a_state_malformed() {
    let r = row("C3-states");
    let good = state_after_e8();
    assert!(good.admin.len() >= 3 && !good.members.is_empty());
    assert_eq!(State::decode(&P, &good.encode()).as_ref(), Ok(&good));
    let net = u32::from_be_bytes(good.header.v4_net);
    let mask = u32::MAX << (32 - u32::from(good.header.v4_len));
    // Each fault, as a change of the good state's bytes; and the kinds of reason this
    // crate may give for it (`Malformed`), beside the record's own words.
    type Fault = Box<dyn Fn(&State) -> Vec<u8>>;
    let with = |f: fn(&mut State)| -> Fault {
        Box::new(move |s: &State| {
            let mut s = s.clone();
            f(&mut s);
            s.encode()
        })
    };
    let faults: Vec<(&str, Fault, &[Malformed])> = vec![
        (
            "n_admin 1",
            with(|s| s.admin.truncate(1)),
            &[Malformed::Count],
        ),
        (
            "n_admin 7",
            with(|s| {
                while s.admin.len() < 7 {
                    let mut k = *s.admin.last().expect("a key");
                    k[1] = k[1].wrapping_add(1);
                    s.admin.push(k);
                }
            }),
            &[Malformed::Count],
        ),
        (
            "admin keys out of order",
            with(|s| s.admin.swap(0, 1)),
            &[Malformed::Order],
        ),
        (
            "a recovery hold with no recovery key",
            with(|s| {
                assert!(s.admin.iter().all(|k| k[0] != 3), "no recovery key in it");
                s.policy.hold_with_recovery = 86_400;
            }),
            &[Malformed::Policy],
        ),
        (
            "two tokens and no held form",
            with(|s| {
                s.admin.truncate(2);
                s.policy.hold_one = 0;
                s.policy.hold_with_recovery = 0;
                s.policy.hold_recovery_alone = 0;
            }),
            &[Malformed::Policy],
        ),
        (
            "no standby",
            // The standby's presence byte, which stands before its keys: 1 becomes 0.
            Box::new(|s: &State| {
                let mut bytes = s.encode();
                let at = bytes
                    .windows(32)
                    .position(|w| w == s.standby.ed)
                    .expect("the standby's key in the state");
                assert_eq!(bytes[at - 1], 1, "its presence byte");
                bytes[at - 1] = 0;
                bytes
            }),
            &[Malformed::Standby],
        ),
        (
            "the standby is the active key",
            with(|s| {
                s.standby = HybridPublic {
                    ed: s.signer.ed,
                    mldsa: s.signer.mldsa.clone(),
                }
            }),
            &[Malformed::Standby, Malformed::SharedKey],
        ),
        (
            "a member's v4 is the network address",
            Box::new(move |s: &State| {
                let mut s = s.clone();
                s.members[0].v4 = net.to_be_bytes();
                s.encode()
            }),
            &[Malformed::Address],
        ),
        (
            "a member's v4 is the broadcast address",
            Box::new(move |s: &State| {
                let mut s = s.clone();
                s.members[0].v4 = (net | !mask).to_be_bytes();
                s.encode()
            }),
            &[Malformed::Address],
        ),
        (
            "a member's v6 outside the prefix",
            with(|s| s.members[0].v6[0] ^= 0x80),
            &[Malformed::Address],
        ),
        (
            "a member's v6 with a zero interface id",
            with(|s| s.members[0].v6[8..].fill(0)),
            &[Malformed::Address],
        ),
    ];
    let theirs = entries(r.get("variants"));
    assert_eq!(theirs.len(), 11);
    assert_eq!(
        theirs.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
        faults.iter().map(|(k, ..)| *k).collect::<Vec<_>>(),
        "the record's eleven, in its order"
    );
    for ((name, fault, kinds), (_, their_reason)) in faults.iter().zip(theirs) {
        assert!(their_reason.text().starts_with("malformed"), "{name}");
        let got = State::decode(&P, &fault(&good));
        match got {
            Err(why) => assert!(
                kinds.contains(&why),
                "{name}: refused as {why:?}, the record says {:?}",
                their_reason.text()
            ),
            Ok(_) => panic!(
                "{name}: this crate takes the state; the record: {}",
                their_reason.text()
            ),
        }
    }
}
