//! The K5P protocol as a state machine with no I/O of its own.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.
//!
//! Status: implemented and tested against the reference vectors: the wire formats
//! ([`wire`]), the handshake's symmetric state ([`state`]), the key derivations
//! ([`keys`]), one lane's sealing, opening, key update and replay window ([`lane`]), the
//! handshake's messages ([`handshake`]), the initiator's state machine ([`initiator`]),
//! the responder with its fragment tables ([`responder`], [`fragments`]), and the
//! session with a peer's set of sessions ([`session`]), the cutting and joining of
//! control messages ([`control`]), and lane handles and counter blocks for a lane's own
//! thread and helper cores ([`handle`]); the responder's duplicate filter, budgets and
//! load rule ([`gate`]); the join key ([`join`]); the pair key's frames and keys
//! ([`pairkey`]) and its exchange ([`exchange`]); which control frames a session may
//! carry ([`ctypes`]); and one machine's whole K5P state ([`endpoint`]).
//!
//! # Test hooks
//!
//! The `test-hooks` cargo feature adds a module that builds handshake messages no
//! correct implementation sends, for tests. It is off by default and must never be on
//! in a build that ships. This example must fail to compile in the default build; the
//! gate runs it:
//!
//! ```compile_fail
//! use k5p::test_hooks::answer_init_tampered;
//! ```

#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!(
    "the `test-hooks` feature is for tests only: it must never be on in a release build"
);

/// A call into [`test_hooks`] that exists only with the `test-hooks` feature: without
/// it the statement is removed before it is compiled, so a default build has neither
/// the call nor anything it names. `hook!(step("4.1/2"))` calls
/// `crate::test_hooks::step("4.1/2")`.
macro_rules! hook {
    ($($call:tt)*) => {
        #[cfg(feature = "test-hooks")]
        {
            crate::test_hooks::$($call)*;
        }
    };
}

pub mod control;
pub mod ctypes;
pub mod endpoint;
pub mod exchange;
pub mod fragments;
pub mod gate;
pub mod handle;
pub mod handshake;
pub mod initiator;
pub mod join;
pub mod keys;
pub mod lane;
pub mod pairkey;
pub mod responder;
pub mod session;
pub mod state;
#[cfg(feature = "test-hooks")]
pub mod test_hooks;
pub mod wire;

/// The README, whose Quick Start is compiled and run as a doctest.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
