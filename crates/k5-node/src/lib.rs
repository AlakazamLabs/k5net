//! One k5net machine's control plane: given what happened, what to do.
//!
//! [`Node::handle`] is given an [`Input`] and the time and answers with [`Effect`]s, to
//! be started in the order given. The node has no socket, clock, disk, thread, key or
//! randomness (interface §1): the daemon has those. It never blocks and never fails: a
//! refusal is an answer.
//!
//! Every decision is `k5-roster`'s. This crate carries frames to it, turns what it did
//! into effects, and orders them against the disk: nothing is acted on or passed on
//! before it is saved.

#![forbid(unsafe_code)]

#[cfg(all(feature = "test-nonce", not(debug_assertions)))]
compile_error!(
    "the feature `test-nonce` sets the node's nonces by hand: it is for tests and never for a release build"
);

pub mod files;
pub mod node;
pub mod types;

pub use node::{Counts, Node};
pub use types::*;
