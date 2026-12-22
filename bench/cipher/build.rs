//! Records what was built: the resolved versions of the crypto crates (read
//! from the workspace Cargo.lock), the rustc version, the target, the target
//! features enabled at compile time and the RUSTFLAGS. The binary prints all of
//! it on every run, so a result can always be traced to its build.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// The crates whose resolved versions matter to the numbers.
const CRATES: &[&str] = &[
    "aead",
    "aegis",
    "aes",
    "aes-gcm",
    "aws-lc-rs",
    "aws-lc-sys",
    "cc",
    "chacha20",
    "chacha20poly1305",
    "cpufeatures",
    "ghash",
    "poly1305",
    "polyval",
    "ring",
];

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let lock = manifest.join("../../Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock.display());
    println!("cargo:rerun-if-changed=build.rs");

    let text =
        fs::read_to_string(&lock).unwrap_or_else(|e| panic!("cannot read {}: {e}", lock.display()));
    let mut found: Vec<String> = Vec::new();
    let mut name: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            name = None;
        } else if let Some(v) = line.strip_prefix("name = ") {
            name = Some(v.trim_matches('"').to_string());
        } else if let Some(v) = line.strip_prefix("version = ") {
            if let Some(n) = name.take() {
                if CRATES.contains(&n.as_str()) {
                    found.push(format!("{n}={}", v.trim_matches('"')));
                }
            }
        }
    }
    found.sort();
    for c in CRATES {
        // cc is only present when a C build is in the graph; everything else must be.
        if *c != "cc" && !found.iter().any(|f| f.starts_with(&format!("{c}="))) {
            panic!(
                "{c} is not in Cargo.lock; the dependency graph is not what the benchmark expects"
            );
        }
    }
    println!("cargo:rustc-env=BENCH_DEP_VERSIONS={}", found.join(" "));

    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let out = Command::new(&rustc)
        .arg("--version")
        .output()
        .unwrap_or_else(|e| panic!("cannot run {rustc} --version: {e}"));
    assert!(out.status.success(), "{rustc} --version failed");
    println!(
        "cargo:rustc-env=BENCH_RUSTC_VERSION={}",
        String::from_utf8_lossy(&out.stdout).trim()
    );
    println!(
        "cargo:rustc-env=BENCH_TARGET={}",
        env::var("TARGET").expect("TARGET")
    );
    println!(
        "cargo:rustc-env=BENCH_PROFILE={}",
        env::var("PROFILE").expect("PROFILE")
    );
    println!(
        "cargo:rustc-env=BENCH_TARGET_FEATURES={}",
        env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default()
    );
    println!(
        "cargo:rustc-env=BENCH_RUSTFLAGS={}",
        env::var("CARGO_ENCODED_RUSTFLAGS")
            .unwrap_or_default()
            .replace('\u{1f}', " ")
    );
}
