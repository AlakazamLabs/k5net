//! The roster state against the reference's bytes (`vectors/control/ref/tier1`): every
//! state the vectors hold decodes, is well formed, encodes to the same bytes, and has
//! the recorded hash.

mod common;

use common::{hex, vector};
use k5control::state::{Malformed, State};
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;

/// Every object of a file that records a state.
fn states(file: &str) -> Vec<(String, Vec<u8>, String)> {
    vector(file)
        .get("objects")
        .list()
        .iter()
        .filter_map(|o| {
            let state = o.opt("state")?;
            if !matches!(state, common::Json::Text(_)) {
                return None;
            }
            Some((
                format!("{file}/{}", o.get("name").text()),
                state.bytes(),
                o.get("state_hash").text().to_string(),
            ))
        })
        .collect()
}

#[test]
fn every_state_of_tier_1_decodes_encodes_and_hashes_as_the_reference_has_it() {
    let mut seen = 0;
    for file in ["tier1/cv1", "tier1/cv2"] {
        for (name, bytes, hash) in states(file) {
            let state = State::decode(&P, &bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(hex(&state.encode()), hex(&bytes), "{name}: the bytes");
            assert_eq!(hex(&state.hash(&P)), hash, "{name}: state_hash");
            seen += 1;
        }
    }
    assert!(seen >= 2, "the vectors hold states: {seen} seen");
}

#[test]
fn a_state_is_exact_one_byte_more_or_less_is_malformed() {
    let (_, bytes, _) = states("tier1/cv1").remove(0);
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(State::decode(&P, &longer).err(), Some(Malformed::Trailing));
    assert_eq!(
        State::decode(&P, &bytes[..bytes.len() - 1]).err(),
        Some(Malformed::Short)
    );
    // A reserved byte of the header.
    let mut reserved = bytes.clone();
    reserved[13] = 1;
    assert_eq!(
        State::decode(&P, &reserved).err(),
        Some(Malformed::Reserved)
    );
}
