//! The relay of k5net (`spec/k5p-relay-v1.md`, draft 28): the envelope, the relay's control
//! frames, the names of relayed sources, the hub's path table and forwarding rule, and a
//! member's path sets.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.
//!
//! Plain state and bytes, no I/O: the daemon (`k5-net`) owns the sockets, the sessions and
//! the path rules, and asks this crate what to do.
//!
//! - [`envelope`]: `0x08`, `sub`, `path_id`, and the inner packet (§1).
//! - [`frames`]: `RELAY_OPEN`, `RELAY_GRANT`, `RELAY_REFUSE`, `RELAY_CLOSE`, `RELAY_SIZE`
//!   (§3).
//! - [`name`]: a relayed source's name (§5).
//! - [`size`]: the hub's figure and the forwarding limit (§4 step 5, §5).
//! - [`bucket`], [`fair`]: the hub's limits (§6).
//! - [`hub`]: the hub's table, `RELAY_OPEN`'s steps, forwarding, and when sets die (§3,
//!   §4, §7).
//! - [`member`]: a member's sets, opens, grants and closes, and the path an inbound
//!   envelope names (§3, §4, §7).

#![forbid(unsafe_code)]

pub mod bucket;
pub mod envelope;
pub mod fair;
pub mod frames;
pub mod hub;
pub mod member;
pub mod name;
pub mod size;

/// The README, whose Quick Start is compiled and run as a doctest.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
