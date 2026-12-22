//! The k5net control plane's crate. Today it holds the **local** control: the protocol
//! of the daemon's root-only Unix socket ([`local`]), the command line that speaks it
//! ([`cli`], the `k5net-ctl` binary and `k5net <command>`), and the JSON writer their
//! `--json` output uses ([`json`]). The control plane proper is k5-control's objects and
//! frames, k5-roster's and k5-signer's rules and k5-node's machine, which the daemon runs;
//! the tools that make and change a test network are the `k5net` program's.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.

#![forbid(unsafe_code)]

#[cfg(unix)]
pub mod cli;
pub mod json;
pub mod local;
