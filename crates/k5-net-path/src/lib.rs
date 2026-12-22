//! Path management for k5net: candidates, probing, validation, failover and MTU discovery,
//! as `spec/k5p-paths-v1.md` (draft 32) gives them.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.
//!
//! # A state machine with no I/O
//!
//! [`PathManager`] makes no system call, reads no clock and draws no randomness of its
//! own. Time is a `u64` of milliseconds passed in (the continuous clock K5P uses), and
//! random bytes come from the caller's [`Random`]. Events go in; [`Action`]s come out,
//! into a vector the caller owns; and the caller asks where to send. So a model checker
//! can drive the same code with the same events.
//!
//! # The event alphabet
//!
//! **In** ([`Input`], through [`PathManager::handle`]):
//!
//! | Event | What it is |
//! |---|---|
//! | `Locals` | the machine's local addresses now (§9) |
//! | `PeerUp`, `PeerGone` | the roster: a peer, whether it is a hub, a hub's roster addresses, the stored hint (§1, §9) |
//! | `Admit`, `Lease` | the control plane's `admit(peer)`, and the direct and relayed leases (§4, §5) |
//! | `Suspended` | a suspension against this machine itself is in force, or no longer: the list it sends a hub is then a limited session's (K5P §2, §7.1) |
//! | `SessionUp`, `SessionDown` | a session Established or erased, with its kind and `lanes_agreed` |
//! | `SessionPromoted` | a control-only session became a normal one: its limited table goes into the pair table (§1, §7.1) |
//! | `RelayUp`, `RelayDown` | a relayed path granted or closed (§1, cause 2) |
//! | `RelaySize` | the hub's figure for a relayed path changed (`RELAY_SIZE`, Relay §5) |
//! | `RespFrom` | the initiator accepted a RESP from this address (§1, cause 3) |
//! | `Probe` | a probe that authenticated, with its session, lane, where it came from and its length (§2) |
//! | `Packet` | any other packet that authenticated: IP, control or empty (§4, §7.3) |
//! | `Control` | a whole `CAND`, `CAND_ACK` or `REPORT` (§7) |
//! | `ControlWaiting` | a control frame of a session waits for a path (§3) |
//! | `OuterIcmp` | an outer ICMP size message: ignored, and counted (§8) |
//!
//! plus **the clock**, [`PathManager::tick`] at [`PathManager::next_deadline`] (every
//! [`handle`](PathManager::handle) also runs what is due).
//!
//! **Asked** (the data loop's questions, each of which records what it allows):
//! [`send_data`](PathManager::send_data) (an IP packet on a lane: the path in use, and a
//! duplicate during failover, §5), [`send_control`](PathManager::send_control) (a control
//! frame or empty packet on a session: the same 30-second check as data, and a duplicate
//! during failover), [`send_on`](PathManager::send_on) (the sender's own
//! check on one path, §4), [`init_targets`](PathManager::init_targets) (where an INIT goes,
//! §9), [`inner_max`](PathManager::inner_max) (§8).
//!
//! **Out** ([`Action`]): seal and send a probe on a path under a session; send a control
//! message on a session; set or clear K5P's `small_path` mark; write or erase the hint;
//! and, for the sender's pacing, what a `REPORT` says of one of this machine's paths
//! (`Delivery`) and of one of a session's lanes (`LaneRecord`) (§7.3). The last two are
//! measurements: nothing is sent for them.
//!
//! Received packets are given to the path manager only after K5P has authenticated them
//! and its replay window has accepted them (§0): a replay never reaches it.
//!
//! # Modules
//!
//! - [`addr`]: 18-byte addresses and the ranges §7.1 names.
//! - [`wire`]: the probe and the `CAND`, `CAND_ACK` and `REPORT` bodies.
//! - [`timing`]: the numbers, the probing schedule and the round-trip estimator.
//! - [`budget`]: the budget per destination IP (§3).
//! - [`model`]: a small world of machines, NATs and an attacker that drives path managers
//!   with the §12 properties checked as it goes, for the tests and the fuzzer.

#![forbid(unsafe_code)]

pub mod addr;
pub mod budget;
mod manager;
pub mod model;
pub mod timing;
mod types;
pub mod wire;

pub use manager::{Config, LIMITED_MAX, PAIR_DIRECT_MAX, PathManager, Random};
pub use types::*;

/// The README, whose Quick Start is compiled and run as a doctest.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
