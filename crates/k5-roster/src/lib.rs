//! What one k5net machine does with the control plane's objects
//! (`spec/k5p-control-v1.md`): the roster log it keeps and its verdict on each thing it
//! is handed. `k5control` gives the objects as bytes; this crate is the machine's rules.
//! No I/O, no clock and no randomness of its own.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.

#![forbid(unsafe_code)]

pub mod admit;
pub mod approve;
pub mod fetch;
pub mod log;
pub mod notice;
pub mod reroot;
pub mod time;
