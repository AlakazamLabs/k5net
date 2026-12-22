//! The k5net control plane's fixed-layout objects and signatures
//! (`spec/k5p-control-v1.md`): what each signed object is as bytes, the roster state and
//! its hash, the signatures over them, and the shape checks a decoder makes. No I/O, no
//! clock, and no randomness of its own.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.

#![forbid(unsafe_code)]

pub mod apply;
pub mod entry;
pub mod file;
pub mod frames;
pub mod keys;
pub mod objects;
pub mod policy;
pub mod sig;
pub mod state;
