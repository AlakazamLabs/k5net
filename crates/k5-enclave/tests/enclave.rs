//! The Secure Enclave path on a Mac with no Touch ID and nobody at it (the compute
//! Macs): keys of the test-only access controls (`dev-no-biometry`), which a release
//! build refuses. What needs a person (the Touch ID prompt, a cancel, a finger added,
//! the access control `biometryCurrentSet` itself) is the owner's checklist
//! (dist/v0.1/RUN-SHEET.md); it can't be shown here.
//!
//! Each test makes its own keys. A key is never permanent: nothing is left in any
//! keychain, and the blob dies with the test.

#![cfg(all(target_os = "macos", feature = "dev-no-biometry"))]

use k5control::sig::{token_digest, token_verify};
use k5control::state::State;
use k5enclave::der::{P256_HALF_ORDER, key_record};
// In this process (no child): these tests run as the node's user. The same operations
// through the child, and as root, are k5-net's tests/enclave_as_user.rs.
use k5enclave::here::{decrypt, enroll, load, sign};
use k5enclave::{Access, Error, encrypt};
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// The string value after `"name": "` in a vector file (the first one).
fn field<'a>(text: &'a str, name: &str) -> &'a str {
    let key = format!("\"{name}\": \"");
    let at = text.find(&key).unwrap_or_else(|| panic!("no {name}")) + key.len();
    &text[at..at + text[at..].find('"').expect("closed")]
}

#[test]
fn a_key_is_made_loads_back_as_itself_and_signs_what_verifies() {
    let k = enroll(Access::TestPrivateKeyUse).expect("an Enclave key of private-key use");
    assert!(
        !k.blob.is_empty() && k.blob.len() <= 2048,
        "{}",
        k.blob.len()
    );
    assert_eq!(k.public[0], 4);
    load(&k.blob, &k.public, Access::TestPrivateKeyUse).expect("it loads back as itself");
    let record = key_record(&k.public).expect("a record");
    let digest = [0x5au8; 32];
    let sig = sign(
        &k.blob,
        &k.public,
        Access::TestPrivateKeyUse,
        "a test",
        &digest,
    )
    .expect("it signs");
    token_verify(&record, &digest, &sig).expect("the signature verifies under its record");
    assert!(token_verify(&record, &[0x5b; 32], &sig).is_err());
}

/// Control vectors, tier 1 cv1: entry 0 with a P-256 token (tokC). The Enclave's nonce is
/// random, so RFC 6979's bytes can't be compared: the digest computed here is the one
/// the vector's own tokC signature verifies over, and the Enclave's signature over it
/// verifies under the Enclave key's record, with `s` in the lower half.
#[test]
fn the_vectors_p256_case_signed_by_the_enclave_verifies() {
    let path = format!(
        "{}/../../vectors/control/ref/tier1/cv1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let body = hex(field(&text, "body"));
    let state = State::decode(&P, &hex(field(&text, "state"))).expect("the vector's state");
    let digest = token_digest(&P, b"k5r approve", &body);
    // tokC's approval in the entry's approvals (the admin order above them names it too).
    let approvals = text.find("\"approvals\"").expect("the approvals");
    let at = approvals
        + text[approvals..]
            .find("\"key\": \"tokC\"")
            .expect("tokC's approval");
    let approval = hex(field(&text[at..], "record"));
    assert_eq!(approval.len(), 65);
    let tok_c = state.admin[usize::from(approval[0])];
    assert_eq!(tok_c[0], 2, "tokC is P-256");
    let mut vector_sig = [0u8; 64];
    vector_sig.copy_from_slice(&approval[1..]);
    token_verify(&tok_c, &digest, &vector_sig)
        .expect("the vector's own signature, over our digest");

    let k = enroll(Access::TestPrivateKeyUse).expect("a key");
    let record = key_record(&k.public).expect("a record");
    let sig = sign(
        &k.blob,
        &k.public,
        Access::TestPrivateKeyUse,
        "cv1",
        &digest,
    )
    .expect("signs");
    token_verify(&record, &digest, &sig).expect("the Enclave's signature verifies");
    assert!(sig[32..] <= P256_HALF_ORDER[..], "s is in the lower half");
    assert!(
        token_verify(&tok_c, &digest, &sig).is_err(),
        "not under another key"
    );
}

/// The Enclave's `s` falls in the upper half about one time in two: forty signatures
/// leave a chance of 2^-40 that none needed turning. Each is in the lower half and
/// verifies (control §1 refuses an upper `s`).
#[test]
fn every_signature_leaves_with_s_in_the_lower_half() {
    let k = enroll(Access::TestPrivateKeyUse).expect("a key");
    let record = key_record(&k.public).expect("a record");
    for n in 0..40u8 {
        let digest = [n; 32];
        let sig = sign(
            &k.blob,
            &k.public,
            Access::TestPrivateKeyUse,
            "low s",
            &digest,
        )
        .expect("signs");
        assert!(
            sig[32..] <= P256_HALF_ORDER[..],
            "signature {n}: s in the upper half"
        );
        token_verify(&record, &digest, &sig).expect("verifies");
    }
}

/// A blob that is not the record's (another key's: a swapped file), or a record that is
/// not the blob's: refused, nothing signed. A load that dropped the token handle would
/// make a new key, and is refused the same way.
#[test]
fn another_keys_blob_is_refused() {
    let a = enroll(Access::TestPrivateKeyUse).expect("a");
    let b = enroll(Access::TestPrivateKeyUse).expect("b");
    assert_eq!(
        load(&b.blob, &a.public, Access::TestPrivateKeyUse),
        Err(Error::NotThisKey)
    );
    assert_eq!(
        sign(&b.blob, &a.public, Access::TestPrivateKeyUse, "x", &[1; 32]),
        Err(Error::NotThisKey)
    );
    let mut other = a.public;
    other[20] ^= 1;
    assert_eq!(
        load(&a.blob, &other, Access::TestPrivateKeyUse),
        Err(Error::NotThisKey)
    );
}

/// The restored key's access control is read back and must be the one asked for: a key
/// of private-key use alone is refused as a Touch ID key (what a release build asks
/// for) and as a user-presence key.
#[test]
fn the_access_control_is_read_back_and_must_match() {
    let k = enroll(Access::TestPrivateKeyUse).expect("a key");
    assert_eq!(
        load(&k.blob, &k.public, Access::TouchId),
        Err(Error::AccessControl)
    );
    assert_eq!(
        load(&k.blob, &k.public, Access::TestUserPresence),
        Err(Error::AccessControl)
    );
    assert_eq!(
        sign(&k.blob, &k.public, Access::TouchId, "x", &[1; 32]),
        Err(Error::AccessControl)
    );
    let u = enroll(Access::TestUserPresence).expect("a user-presence key");
    assert_eq!(
        load(&u.blob, &u.public, Access::TestPrivateKeyUse),
        Err(Error::AccessControl)
    );
    load(&u.blob, &u.public, Access::TestUserPresence).expect("as itself");
}

/// The refusal path a cancel takes: a key that needs the user, and nobody may be asked
/// (the context allows no interaction). LocalAuthentication refuses (on the compute
/// Macs, `com.apple.LocalAuthentication` -1004, not interactive); nothing is signed,
/// and nothing waits.
#[test]
fn with_no_user_to_ask_nothing_is_signed() {
    let u = enroll(Access::TestUserPresence).expect("a user-presence key");
    let started = std::time::Instant::now();
    let r = sign(
        &u.blob,
        &u.public,
        Access::TestUserPresence,
        "nobody here",
        &[3; 32],
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(30),
        "the refusal waited {:?}",
        started.elapsed()
    );
    match r {
        Err(Error::Refused {
            touch_id: true,
            ref domain,
            code,
        }) => {
            assert_eq!(domain, "com.apple.LocalAuthentication");
            assert_eq!(code, -1004, "LocalAuthentication's not-interactive refusal");
        }
        other => panic!("not LocalAuthentication's refusal: {other:?}"),
    }
}

/// A Touch ID key can't be made on a Mac with no Touch ID enrolled (the compute Macs):
/// the Enclave refuses (-25293), and the caller gets the error, with no key.
#[test]
fn a_touch_id_key_is_not_made_where_there_is_no_touch_id() {
    match enroll(Access::TouchId) {
        Err(Error::Create { code, .. }) => assert_eq!(code, -25293, "the Enclave's refusal"),
        other => panic!("a Touch ID key on a Mac with no Touch ID: {other:?}"),
    }
}

/// The standby's seal (`k5net standby create`): a seed encrypted to an Enclave key's
/// public half opens to the same seed with that key, and with nothing else. The
/// ciphertext holds no copy of the seed; another key's blob, a damaged ciphertext, or a
/// key judged against another public key opens nothing.
#[test]
fn a_seed_sealed_to_an_enclave_key_opens_with_that_key_alone() {
    let k = enroll(Access::TestPrivateKeyUse).expect("an Enclave key of private-key use");
    let other = enroll(Access::TestPrivateKeyUse).expect("another");
    let seed: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    let sealed = encrypt(&k.public, &seed).expect("it encrypts");
    // An ephemeral P-256 point (65), the 32 bytes, the GCM tag (16).
    assert_eq!(sealed.len(), 65 + 32 + 16, "{}", sealed.len());
    assert!(
        !sealed.windows(8).any(|w| seed.windows(8).any(|s| s == w)),
        "the ciphertext holds a run of the seed"
    );
    // Each sealing is fresh (a new ephemeral key).
    assert_ne!(encrypt(&k.public, &seed).unwrap(), sealed);
    let open = decrypt(
        &k.blob,
        &k.public,
        Access::TestPrivateKeyUse,
        "a test",
        &sealed,
    )
    .expect("it opens with its key");
    assert_eq!(open, seed);
    // Another key's blob, judged against its own public key: opens nothing.
    assert!(
        decrypt(
            &other.blob,
            &other.public,
            Access::TestPrivateKeyUse,
            "a test",
            &sealed
        )
        .is_err()
    );
    // Another key's blob, judged against this key's public key: refused before any use.
    assert_eq!(
        decrypt(
            &other.blob,
            &k.public,
            Access::TestPrivateKeyUse,
            "a test",
            &sealed
        ),
        Err(Error::NotThisKey)
    );
    // A damaged ciphertext: GCM refuses it.
    for at in [0, 70, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        assert!(
            decrypt(
                &k.blob,
                &k.public,
                Access::TestPrivateKeyUse,
                "a test",
                &bad
            )
            .is_err(),
            "a ciphertext changed at {at} opened"
        );
    }
    // Not a public key: nothing is encrypted.
    let mut not = k.public;
    not[0] = 2;
    assert_eq!(encrypt(&not, &seed), Err(Error::NoPublicKey));
}

/// A sealed seed whose key needs the user, with nobody to ask: nothing is decrypted.
#[test]
fn with_no_user_to_ask_nothing_is_decrypted() {
    let u = enroll(Access::TestUserPresence).expect("a user-presence key");
    let sealed = encrypt(&u.public, &[9u8; 32]).expect("encrypting needs no one");
    match decrypt(
        &u.blob,
        &u.public,
        Access::TestUserPresence,
        "nobody here",
        &sealed,
    ) {
        Err(Error::Decrypt {
            touch_id: true,
            ref domain,
            code,
        }) => {
            assert_eq!(domain, "com.apple.LocalAuthentication");
            assert_eq!(code, -1004, "LocalAuthentication's not-interactive refusal");
        }
        other => panic!("not LocalAuthentication's refusal: {other:?}"),
    }
}

/// The default unlock, Touch ID or the password (`userPresence`, the owner's ruling, plan
/// log 1498 and 1500): such a key is made where there is no Touch ID (it needs no enrolled
/// fingers), loads back as itself, and is refused as a Touch ID key or a key of private-key
/// use alone. Nothing is signed: its access allows a person, who would be waited for. Run
/// as root (scripts/enclave-root-run.sh), this says whether root can make it at all.
#[test]
fn a_touch_id_or_password_key_is_made_and_loads_as_itself() {
    let k = enroll(Access::TouchIdOrPassword).expect("a key of Touch ID or the password");
    assert_eq!(k.public[0], 4);
    load(&k.blob, &k.public, Access::TouchIdOrPassword).expect("it loads back as itself");
    assert_eq!(
        load(&k.blob, &k.public, Access::TouchId),
        Err(Error::AccessControl)
    );
    assert_eq!(
        load(&k.blob, &k.public, Access::TestPrivateKeyUse),
        Err(Error::AccessControl)
    );
}
