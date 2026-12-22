//! ML-DSA-65 at its edges: signatures the reference made with its own FIPS 204 signer
//! that a conforming verifier must refuse, though a lax one accepts them. Each has a
//! correct challenge, so nothing but the check in question stands in its way.
//!
//! How they were made: by the reference implementation's own FIPS 204 signer (pure
//! ML-DSA-65, empty context), which is a conforming signer. Its fixture generator
//! alone runs the signing loop with the check on `z` left out, or re-encodes the hint
//! field of a valid signature; every other step, the challenge included, is FIPS 204's.
//! No signer in this workspace can make them, and nothing here signs that way.
//!
//! The library this crate verifies with once failed exactly here (its bound on `z` was
//! twice FIPS 204's, and its hint decoding skipped a check; both fixed before the
//! version pinned). These cases do not rest on that being so: this verifier and AWS-LC
//! are each asked, and each must refuse.

mod common;

use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use common::{Json, hex, vector};
use k5control::sig::{MLDSA_SIG_LEN, mldsa_verify};
use k5control::state::MLDSA_PK_LEN;
use k5p_crypto::{Provider, RustCrypto};

const P: RustCrypto = RustCrypto;

/// (this verifier's verdict, AWS-LC's) for one signature of the file's message.
fn both(file: &Json, case: &Json) -> (bool, bool) {
    let key: [u8; MLDSA_PK_LEN] = file.get("key").get("pk").array();
    assert_eq!(
        hex(&P.hash(&[&key])),
        file.get("key").get("pk_sha256").text()
    );
    let message = file.get("message").bytes();
    assert_eq!(file.get("context").text(), "", "an empty context");
    let sig: [u8; MLDSA_SIG_LEN] = case.get("signature").array();
    assert_eq!(hex(&P.hash(&[&sig])), case.get("signature_sha256").text());
    let ours = mldsa_verify(&key, &message, &sig).is_ok();
    let theirs = UnparsedPublicKey::new(&ML_DSA_65, &key[..])
        .verify(&message, &sig[..])
        .is_ok();
    (ours, theirs)
}

#[test]
fn a_signer_response_at_or_over_the_bound_is_refused_and_one_just_below_accepted() {
    let file = vector("mldsa-edge/z-bound");
    assert_eq!(file.get("bound").number(), 524_092, "gamma1 - beta");
    let cases = file.get("cases");

    let over = cases.get("z_over");
    assert!(over.get("max_abs_z").number() > 524_092);
    assert_eq!(over.get("verdict_without_the_z_check").text(), "accepts");
    assert_eq!(both(&file, over), (false, false), "z over the bound");

    let at = cases.get("z_exactly_at_the_bound");
    assert_eq!(at.get("max_abs_z").number(), 524_092);
    assert_eq!(at.get("verdict_without_the_z_check").text(), "accepts");
    assert_eq!(both(&file, at), (false, false), "z exactly at the bound");

    let below = cases.get("z_just_below");
    assert_eq!(below.get("max_abs_z").number(), 524_091);
    assert_eq!(both(&file, below), (true, true), "z one below the bound");
}

#[test]
fn a_hint_that_is_not_the_one_encoding_is_refused() {
    let file = vector("mldsa-edge/hint-noncanonical");
    assert_eq!(
        both(&file, file.get("valid")),
        (true, true),
        "the valid one"
    );
    let valid = file.get("valid").get("signature").bytes();
    let cases = file.get("cases");
    for name in [
        "extra_position_after_the_last_count",
        "repeated_position_in_the_last_row",
        "swapped_positions_in_a_row",
    ] {
        let case = cases.get(name);
        // Only the hint field differs from the valid signature.
        let sig = case.get("signature").bytes();
        assert_eq!(hex(&sig[..3248]), hex(&valid[..3248]), "{name}");
        assert_ne!(hex(&sig[3248..]), hex(&valid[3248..]), "{name}");
        assert!(
            case.get("a_lax_decoder_reads")
                .text()
                .ends_with("it accepts"),
            "{name}: a lax verifier would take it"
        );
        assert_eq!(both(&file, case), (false, false), "{name}");
    }
}
