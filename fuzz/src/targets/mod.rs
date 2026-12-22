//! The targets, by kind.

pub mod bsd;
pub mod control;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod daemon;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod dataplane;
pub mod enclave;
pub mod flood;
pub mod handles;
pub mod machines;
pub mod netio;
pub mod parsers;
pub mod paths;
pub mod policy;
pub mod relay;
pub mod roster;
pub mod routes;
pub mod signer;
pub mod traffic;
