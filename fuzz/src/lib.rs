//! Fuzz targets for `k5-p`, `k5-net-io`, `k5-net`'s data loop and the daemon's parsers
//! (configuration, control protocol, HTTP; Linux and macOS),
//! `k5-net-path`'s path manager and `k5-net-traffic`'s sender, and a
//! mutational driver that needs no crate outside this workspace.
//!
//! A target is a function of bytes that must not panic, hang, or allocate past its
//! bound, and that asserts what it knows must hold. The driver here mutates seeds taken
//! from the specification's test vectors. It is NOT coverage-guided: it cannot learn
//! which inputs reached new code. The same target functions can be put under a
//! coverage-guided engine without change.
//!
//! Almost every K5P input sits behind a MAC or an AEAD, which no mutation gets past. So
//! a target for anything behind one comes in two forms: raw (the bytes as mutated, which
//! exercises everything before the check) and fixed up (the harness recomputes the MAC,
//! or seals the mutated plaintext with the real key, which exercises everything after).

pub mod alloc;
pub mod corpus;
pub mod driver;
pub mod mutate;
pub mod reach;
pub mod rng;
pub mod targets;
pub mod world;

/// One fuzz target.
pub struct Target {
    /// Its name.
    pub name: &'static str,
    /// What it exercises, in one line.
    pub what: &'static str,
    /// The code under test. Returning is passing.
    pub run: fn(&[u8]),
    /// Its seeds.
    pub seeds: fn() -> Vec<Vec<u8>>,
    /// Where its inputs' fields are.
    pub shape: mutate::Shape,
    /// The most bytes one input may make the code under test allocate.
    pub max_alloc: usize,
}

/// Every target.
pub fn targets() -> Vec<Target> {
    let mut all = Vec::new();
    all.extend(targets::parsers::targets());
    all.extend(targets::machines::targets());
    all.extend(targets::handles::targets());
    all.extend(targets::netio::targets());
    all.extend(targets::paths::targets());
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    all.extend(targets::dataplane::targets());
    all.extend(targets::bsd::targets());
    all.extend(targets::routes::targets());
    all.extend(targets::traffic::targets());
    all.extend(targets::relay::targets());
    all.extend(targets::policy::targets());
    all.extend(targets::control::targets());
    all.extend(targets::roster::targets());
    all.extend(targets::signer::targets());
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    all.extend(targets::daemon::targets());
    all.extend(targets::flood::targets());
    all.extend(targets::enclave::targets());
    all
}
