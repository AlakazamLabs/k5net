//! `k5-p` is a state machine with no randomness of its own: every random value (an
//! ephemeral key, an index, a biscuit key, a nonce) is handed to it by its caller, so
//! every run can be replayed exactly. This test keeps a randomness crate from being
//! added to it by accident.

use std::fs;
use std::path::Path;

/// The crates `k5-p` may depend on directly. Adding one is a decision, made here.
const ALLOWED: &[&str] = &["k5-p-crypto", "zeroize"];

/// Crates that draw randomness from the operating system or wrap one that does.
const FORBIDDEN: &[&str] = &[
    "rand",
    "rand_core",
    "getrandom",
    "rand_chacha",
    "fastrand",
    "ring",
];

fn dependency_names(manifest: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_deps = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            // `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, and the
            // `[dependencies.name]` form.
            let section = line.trim_matches(|c| c == '[' || c == ']');
            in_deps = section.ends_with("dependencies");
            if let Some((head, name)) = section.rsplit_once('.')
                && head.ends_with("dependencies")
            {
                // The table's own lines are that dependency's settings, not names.
                names.push(name.to_string());
                in_deps = false;
            }
            continue;
        }
        if in_deps
            && !line.is_empty()
            && !line.starts_with('#')
            && let Some((key, _)) = line.split_once('=')
        {
            let key = key.trim().trim_matches('"');
            let key = key.split('.').next().unwrap_or(key);
            names.push(key.to_string());
        }
    }
    names
}

#[test]
fn k5_p_depends_on_no_randomness_crate() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest = fs::read_to_string(&path).expect("the crate's own manifest is readable");
    let names = dependency_names(&manifest);
    for name in &names {
        assert!(
            !FORBIDDEN.contains(&name.as_str()),
            "k5-p must not depend on `{name}`: randomness is passed in by the caller"
        );
        assert!(
            ALLOWED.contains(&name.as_str()),
            "`{name}` is not on the list of crates k5-p may depend on; add it to ALLOWED on purpose"
        );
    }
}

#[test]
fn the_manifest_reader_sees_every_form() {
    let sample = "[package]\nname = \"x\"\n\n[dependencies]\nrand = \"1\"\nfoo.workspace = true\n\"bar\" = { version = \"1\" }\n\n[dev-dependencies]\ngetrandom = \"0.4\"\n\n[dependencies.baz]\nversion = \"1\"\n\n[lints]\nworkspace = true\n";
    let mut got = dependency_names(sample);
    got.sort();
    assert_eq!(got, ["bar", "baz", "foo", "getrandom", "rand"]);
}
