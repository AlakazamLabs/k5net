//! The k5net daemon: its keys, and the data loop that joins a TUN device to K5P.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.
//!
//! Status: a daemon you can run (`k5net run`, `run`), with its control socket
//! (`control`), status, ping, doctor and trace, a metrics endpoint (`metrics`, `http`)
//! and service units (`INSTALL.md`). Lanes across cores (each lane seals and opens through
//! its own handles of the endpoint's sessions, with helper threads for one
//! flow that fills a lane), peers from a static file
//! (`static_peers`, development only). The data loop runs the path manager (paths are
//! validated by probes before data, sizes probed, failover), the senders' traffic logic
//! (latency ahead of bulk, pacing on evidence, ECN) and the network-change events.
//!
//! - [`keyfile`]: the machine's own key, made on first start from the operating system's
//!   randomness and kept in a file only its owner can read.
//! - [`random`]: that randomness, and the [`k5p::endpoint::Entropy`] the protocol draws
//!   from.
//! - [`inner`]: an inner packet that doesn't fit its path (`spec/k5p-paths-v1.md` §8):
//!   the ICMP sent back, and IPv4 fragmentation.
//! - `dataplane` (Linux and macOS): the loop of one lane, TUN to K5P to UDP and back.
//! - `pathtrace` (development only): the path manager's trace in the paths checker's
//!   format, for its monitor (the soak test).
//! - [`paths`]: the path manager in the loop: probes and validation before data,
//!   failover, "don't fragment" and sizes (`spec/k5p-paths-v1.md`).
//! - [`policy`]: the packet policy (`spec/k5net-policy-v1.md` draft 5): rule matching and
//!   `may_talk`, the form check, the flow and fragment tables, the refusal log. The data
//!   loop checks every packet against it, both ways (the sender's and the receiver's
//!   check, §3).
//! - [`hex`]: hexadecimal, for the key and peer files.
//! - [`elephant`]: one flow's batches sealed by helper threads from blocks of counters
//!   beside the lane's own thread, in counter order (K5P §7).
//! - [`pair_key_alarm`]: the alarm of a wrong pair-key tag in status (K5P §8.6): one for
//!   each peer, shown for 24 hours after its last wrong tag.
//! - [`clock`]: the daemon's clock, K5P's continuous one (it counts sleep).
//! - [`config`]: the daemon's configuration file, parsed strictly.
//! - `node` (Linux and macOS): the control side up to `k5-node`: the [`node::ControlNode`]
//!   trait, the control thread that feeds it and carries out its effects in order, and
//!   the disk thread for its files.
//! - [`log`]: one structured line per event, to standard error, with no secrets.
//! - [`trace`]: `k5net trace`'s ring of packet headers (never content).
//! - [`tap`]: `k5net ping`'s echo through the tunnel.
//! - `daemon`, `control`, `run`, `privileges` (Linux and macOS): the tunnel brought up
//!   and down, the root-only control socket and its commands, the program, and what the
//!   process holds after set-up.
//! - `appsock` (Linux and macOS): the app's socket, for the user at the console: status
//!   and doctor as JSON (a contract, `crates/k5-net-ctl/STATUS-JSON.md`), a stream of
//!   status changes, and the tunnel's switch (`up`, `down`).
//! - `metrics` and `http` (Linux and macOS): the Prometheus text and the localhost-only
//!   HTTP/1.1 responder that serves it.
//!
//! # Feature `dev-static-peers`
//!
//! Reads peers from a file instead of the control plane. Development only: it is off by
//! default, and a release build with it on does not compile.
//!
//! # Feature `dev-owed-events`
//!
//! Tests only: `Loop::hold_owed_events` keeps the endpoint's owed events (those of
//! `set_member` and `set_suspended`) for the next call with an output, in place of the
//! tick the daemon runs at once. Off by default, and a release build with it on does not
//! compile.
//!
//! # Feature `dev-approver-test`
//!
//! Tests only: the Mac approver's keys of the headless tests, with no Touch ID
//! (`tools::approver`, k5-enclave's `dev-no-biometry`). Off by default, and a release
//! build with it on does not compile.
//!
//! # Feature `dev-relay-hooks`
//!
//! Test hooks into the relay's state that the data loop never calls (the test of the
//! envelope guard makes the path table and the relay disagree, as only a bug could; relay
//! draft 20's EN40 (c) starts a handshake on a named relayed path, whatever the path
//! rules' handshake target is). Development only: off by default, and a release build
//! with it on does not compile.
//!
//! # Feature `dev-release-test-key`
//!
//! Tests only: the release test key (`release::TEST_SEED`), trusted for a test network
//! alone, so a test build can be upgraded. Off by default, and a release build with it on
//! does not compile: a production build neither contains nor accepts the test key.
//!
//! # Feature `dev-upgrade-broken`
//!
//! Tests only: `k5net run` waits forever and never comes up: the broken version the
//! bring-up test's upgrade stage rolls back from. Off by default, and a release build
//! with it on does not compile.
//!
//! # Feature `dev-shared-clock`
//!
//! Tests only: `clock::advance_shared` moves the process's clock forward, for every
//! daemon a test runs in the process at once (every reading of [`clock::Clock`] has the
//! offset added). Off by default, and a release build with it on does not compile.

#![forbid(unsafe_code)]

#[cfg(all(feature = "dev-owed-events", not(debug_assertions)))]
compile_error!(
    "the `dev-owed-events` feature is for tests only: it must never be on in a release build"
);
#[cfg(all(feature = "dev-approver-test", not(debug_assertions)))]
compile_error!(
    "the `dev-approver-test` feature is for tests only: it must never be on in a release build"
);
#[cfg(all(feature = "dev-static-peers", not(debug_assertions)))]
compile_error!(
    "the `dev-static-peers` feature is for development only: it must never be on in a \
     release build"
);

#[cfg(all(feature = "dev-relay-hooks", not(debug_assertions)))]
compile_error!(
    "the `dev-relay-hooks` feature is for tests only: it must never be on in a release \
     build"
);

#[cfg(all(feature = "dev-release-test-key", not(debug_assertions)))]
compile_error!(
    "the `dev-release-test-key` feature is for tests only: a release build neither \
     contains nor accepts the test key"
);

#[cfg(all(feature = "dev-upgrade-broken", not(debug_assertions)))]
compile_error!(
    "the `dev-upgrade-broken` feature is for tests only: it must never be on in a release \
     build"
);

#[cfg(all(feature = "dev-shared-clock", not(debug_assertions)))]
compile_error!(
    "the `dev-shared-clock` feature is for tests only: it must never be on in a release \
     build"
);

pub mod clock;
pub mod config;
pub mod elephant;
pub mod hex;
pub mod inner;
pub mod keyfile;
pub mod lanerec;
pub mod log;
pub mod pair_key_alarm;
pub mod paths;
pub mod policy;
pub mod random;
pub mod tap;
pub mod trace;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod appsock;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod control;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod daemon;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod dataplane;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod helper;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod http;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod install;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod metrics;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod names;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod node;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod privileges;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod relay;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod release;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod run;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod sealed;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod tools;
pub mod upgrade;

#[cfg(feature = "dev-static-peers")]
pub mod pathtrace;
#[cfg(feature = "dev-static-peers")]
pub mod static_peers;

use std::net::{IpAddr, SocketAddr};

use k5p_crypto::KEM_EK_LEN;

/// A peer, as the data loop needs it: who it is, where it is, and which inner addresses
/// are its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// Its `peer_id`.
    pub id: [u8; 16],
    /// Its static X25519 public key.
    pub static_key: [u8; 32],
    /// Its static ML-KEM encapsulation key.
    pub kem_key: Box<[u8; KEM_EK_LEN]>,
    /// The address its lane socket listens on: the first of its stand-in candidate list
    /// and the address of its stand-in relayed path (`paths`), where handshakes go.
    pub endpoint: SocketAddr,
    /// More addresses it can be reached at (more host records of its stand-in list).
    pub also: Vec<SocketAddr>,
    /// Its inner (tunnel) addresses: packets to them go to it, and packets from it must
    /// come from one of them.
    pub inner: Vec<IpAddr>,
    /// The largest K5P packet the path manager may confirm on a path to it (path MTU
    /// probing stops there, `spec/k5p-paths-v1.md` §8); the lane's slots are sized from
    /// it. Below 1408, the first handshake goes as fragments (K5P §4.8).
    pub path_size: usize,
}
