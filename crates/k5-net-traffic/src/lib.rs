//! The send side's traffic logic for k5net, with no I/O: which queue each inner packet
//! goes to, in what order and how many at a time packets are sent, when the sender
//! paces, and how ECN crosses the tunnel.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.
//!
//! Time goes in as nanoseconds (`u64`, from any fixed start), and decisions come out.
//! Every structure is sized when it is made and never grows, so nothing here allocates
//! after set-up, and every call costs a bounded amount of work, whatever the packets
//! (`tests/alloc.rs`, fuzz target 24).
//!
//! - [`packet`]: an inner packet's flow (its 5-tuple, or its protocol and addresses;
//!   fragments in a flow of their own), DSCP and ECN.
//! - [`flow`]: the fixed flow table, its eviction rule, and each flow's class, latency
//!   or bulk.
//! - [`sched`]: the latency queue ahead of bulk under its token bucket, small bulk queues
//!   with drop-from-head for stale bulk, and the burst cap toward relayed
//!   paths.
//! - [`pacer`]: pacing only on evidence, from the far side's lane records
//!   (`spec/k5p-paths-v1.md` §7.3).
//! - [`evidence`]: that evidence by counter: the receiver's `settled`, the sender's
//!   record of what it put on the wire, and the rules for taking a lane record.
//! - [`ecn`]: RFC 6040 normal-mode encapsulation and decapsulation.
//!
//! What is left open, listed
//! each with what this crate does meanwhile.
//!
//! # Why a crate of its own
//!
//! Its public API is more than a screen; it is plain code that both the daemon's data
//! loop and, for the burst cap, the hub's forwarder need; and as a crate with no
//! dependencies it can be tested, simulated and fuzzed without K5P.

#![forbid(unsafe_code)]

pub mod ecn;
pub mod evidence;
pub mod flow;
mod hash;
pub mod pacer;
pub mod packet;
mod ring;
pub mod sched;

pub use ecn::{Decap, Ecn, EcnCounts, decapsulate, outer_tos};
pub use evidence::{Judge, Ledger, MarkClock, MarkRead, Verdict};
pub use flow::{Class, FlowConfig, FlowStats, FlowTable};
pub use pacer::{Allowance, Interval, Pacer, PacerConfig, PacerStats, ReportLog};
pub use packet::{FlowKey, FlowKind, Inner, parse};
pub use sched::{Config, Pick, RELAYED_TRAIN_MAX, Refused, Stats, Traffic, Train, train_limit};
