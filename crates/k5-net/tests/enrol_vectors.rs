//! Row CN178 (control draft 117, §1: an approval key enrolled by its typed fingerprint),
//! replayed from the reference's record, as mirrored into this tree
//! (`vectors/control/ref/node/node-enrol-fingerprint.json`): the same key records, the
//! same fingerprints as the new device shows them, and every typed form, each with the
//! outcome the record gives. So
//! `k5net network create` (its `approver` line, `tools::network::enrol_typed`) and the
//! reference agree on the bytes and the spelling.
//!
//! For each case B (the machine that makes the network) is given the record, as a file,
//! and what was typed. The record's outcomes are checked as the tool gives them:
//! - listed: the tool lists exactly the record given;
//! - not listed, compared: the tool says the fingerprint is not the record's, and its
//!   words hold neither the computed fingerprint nor the typed text (with or without
//!   hyphens, in either case);
//! - not listed, not compared: the tool says it is not a fingerprint (or, with nothing
//!   typed, that one is needed), before anything is compared.

#[path = "policy_vectors/json.rs"]
mod json;

use std::path::{Path, PathBuf};

use json::Json;
use k5net_daemon::tools;
use k5p_crypto::Provider as _;

const P: k5p_crypto::RustCrypto = k5p_crypto::RustCrypto;

fn record_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/control/ref/node/node-enrol-fingerprint.json")
}

/// The variants of a spelling that must not appear on a screen that shows neither value.
fn spellings(s: &str) -> Vec<String> {
    let bare: String = s.chars().filter(|c| *c != '-' && *c != ' ').collect();
    vec![
        s.to_lowercase(),
        s.to_uppercase(),
        bare.to_lowercase(),
        bare.to_uppercase(),
    ]
}

fn judge(case: &str, c: &Json, network: &[u8; 32], dir: &Path, computed: &str) {
    let record: [u8; 34] = c.get("the record given").array();
    let file = dir.join(format!(
        "{}.record",
        case.replace([' ', '(', ')', '\''], "_")
    ));
    std::fs::write(
        &file,
        tools::approver::record_text("n", &record, tools::approver::ACCESS_TOUCH_ID_OR_PASSWORD),
    )
    .unwrap();
    let typed = match c.get("typed") {
        Json::Null => None,
        t => Some(t.text().to_string()),
    };
    let listed = c.get("listed (key records)").list();
    let compared = c.get("compared").boolean();
    let got = tools::network::enrol_typed(&P, network, &file, typed.as_deref());
    match (listed, got) {
        ([one], Ok(r)) => {
            assert_eq!(r, one.array::<34>(), "{case}: listed another record");
            assert!(compared, "{case}");
        }
        ([], Err(why)) if compared => {
            assert!(why.contains("is not this record's"), "{case}: {why}");
            let typed = typed.unwrap();
            for shown in spellings(computed).iter().chain(&spellings(&typed)) {
                assert!(
                    !why.contains(shown.as_str()),
                    "{case}: shows {shown}: {why}"
                );
            }
        }
        ([], Err(why)) => {
            let want = if typed.is_some() {
                "is not an enrolment fingerprint"
            } else {
                "a fingerprint is needed"
            };
            assert!(why.contains(want), "{case}: {why}");
        }
        (l, got) => panic!(
            "{case}: the record says listed {} key(s); the tool: {got:?}",
            l.len()
        ),
    }
}

#[test]
fn cn178_replayed_from_the_references_record() {
    let path = record_path();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let file = Json::parse(&text);
    let cases = file.get("cases");
    let k: [u8; 34] = cases.get("K").array();
    let f = cases
        .get("F (K's fingerprint for a birth, as N shows it)")
        .text();
    let x: [u8; 32] = cases.get("X (network_id)").array();
    let fx = cases.get("K's fingerprint for X, as N shows it").text();
    let g = cases.get("the scanned label's value for K, spelled").text();
    // The spelling: the tool's own of K, for a birth and for X, is the record's.
    assert_eq!(tools::key_fp(&P, &k), f);
    assert_eq!(tools::enrol_text(&tools::enrol_fp(&P, &[0; 32], &k)), f);
    assert_eq!(tools::enrol_text(&tools::enrol_fp(&P, &x, &k)), fx);
    let scanned = P.hash(&[b"k5r enrol", &[0u8; 32][..], &k[..]]);
    assert_eq!(tools::enrol_text(&scanned[..16].try_into().unwrap()), g);

    let dir = std::env::temp_dir().join(format!("k5net-cn178-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut n = 0;
    for (name, c) in cases.pairs() {
        match name.as_str() {
            "(a)" | "(b)" | "(c)" | "(d)" | "(g)" => {
                let computed = tools::key_fp(&P, &c.get("the record given").array());
                judge(name, c, &[0; 32], &dir, &computed);
                n += 1;
            }
            "(e)" => {
                for (form, c) in c.pairs() {
                    judge(&format!("(e) {form}"), c, &[0; 32], &dir, f);
                    n += 1;
                }
            }
            "(f)" => {
                for (form, c) in c.pairs() {
                    judge(&format!("(f) {form}"), c, &x, &dir, fx);
                    n += 1;
                }
            }
            _ => {}
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    // (a) to (d), nine forms of (e), two of (f), and (g).
    assert_eq!(n, 16, "cases replayed");
}
