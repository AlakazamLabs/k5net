//! The daemon's control side, up to the line where `k5-node` sits
//! (and its review's rulings, section A).
//!
//! `k5-node` decides; the daemon does. The node is a [`ControlNode`]: given what happened
//! ([`Input`]) it answers with what to do ([`Effect`]), in order, and says when it next
//! wants time ([`ControlNode::next_deadline`]). The types are `k5-node`'s own (interface
//! v2.4), and its [`k5node::Node`] is the `ControlNode` the daemon runs; the daemon's own
//! tests also drive fakes.
//!
//! - [`run`]: the control thread. It owns the node; lanes, the disk thread and the
//!   daemon push inputs into its [`run::Inbox`]; it sleeps until the node's deadline or
//!   the next input (at most 1 s, the clock's rule), feeds each to the node with the
//!   time ([`crate::clock`]: the continuous clock, the one k5-p gets), and carries out the
//!   effects **started in order** (ruling A3): a k5-p effect at once on the
//!   [`run::Plane`]; a disk effect handed to the disk thread, which does them FIFO and
//!   answers with [`Input::Written`], [`Input::WriteFailed`] or [`Input::Read`]. It keeps
//!   a mirror of the k5-p effects for every new endpoint (A9), says `SessionDown` itself
//!   for every session it erased (A2), and can record every input and effect (A13).
//! - [`disk`]: the disk thread and the files: each `Write` is atomic (written beside,
//!   `fsync`, renamed, the directory `fsync`ed), a queued `Write` superseded by a later
//!   one of the same file is skipped (A4), and nothing is retried (A5).
//! - [`suspensions`]: what the status says of each suspension in force (control §7).
//!
//! The daemon spawns the control thread when it is given a node
//! (`daemon::Daemon::with_control`): each `up` gives the new endpoint the mirror and each
//! `down` tells the node its sessions are down; the local socket's version 2 carries the
//! operator's commands to it ([`run::Port`]); `k5net status` and `doctor` show its view.
//!
//! **Not built yet:** the packet policy's enforcement (the rules are kept in the form
//! `crate::policy` takes, and shown). `SessionUp` carries the peer's roster epoch and head
//! from k5-p's `Event::Established { roster }` (ruling C1); there is no `PeerHead`.

pub mod disk;
pub mod run;
pub mod suspensions;

#[cfg(test)]
mod tests;

use k5p_crypto::Provider;

pub use k5node::{
    Alarm, Answer, Command, DiskAction, DiskFinding, Effect, ExportKind, FETCH_PREFIX, FileId,
    FreshBytes, HubAddr, Input, JoinFrom, Key, KeyError, KeyKind, Lease, Missing, Now, Party,
    PeerId, PeerRecord, PolicyMember, ReadId, Role, Rule, SessionKind, SigningKey, WriteId,
};

/// What the node is told of a join session (interface v2.6): the static key K5P bound
/// the invite to at CONF (`Endpoint::invite_bound_to`), and the address the datagram
/// whose CONF made the session came from, an IPv4 address as `::ffff:a.b.c.d`.
pub fn join_from(static_key: [u8; 32], from: std::net::SocketAddr) -> JoinFrom {
    let addr = match from.ip() {
        std::net::IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(a) => a.octets(),
    };
    JoinFrom {
        static_key,
        addr,
        port: from.port(),
    }
}

/// The node's kind of a k5-p session (`k5-node` does not depend on k5-p: the daemon
/// converts).
pub fn session_kind(k: k5p::session::Kind) -> SessionKind {
    match k {
        k5p::session::Kind::Normal => SessionKind::Normal,
        k5p::session::Kind::Restricted => SessionKind::Restricted,
        k5p::session::Kind::ControlOnly => SessionKind::ControlOnly,
        k5p::session::Kind::Join => SessionKind::Join,
    }
}

/// The public parts of this machine's own keys (interface v2.12), which the node makes a
/// joiner's proposed record of (control §9.2): the device key's public half, the static
/// key `S` and the KEM key `ekS` of the key file, and the suites it takes. Nothing here is
/// secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnRecord {
    /// The device key's public half (Ed25519 and ML-DSA-65).
    pub device: k5control::state::HybridPublic,
    /// The static key `S` (X25519).
    pub s: [u8; 32],
    /// The static KEM key `ekS` (ML-KEM-768).
    pub ek_s: Box<[u8; k5p_crypto::KEM_EK_LEN]>,
    /// The K5P suites this machine takes (control §3.3: bit 0 suite 1, bit 1 suite 2).
    pub suites: u8,
}

/// The `suites` byte this machine writes in a record of its own (control §3.3, draft
/// 116): suite 2 always, and suite 1 as well only where it has hardware AES, so 3 with
/// it and 2 without, never 1. A joiner's proposed record, its own binding (`0x03`) and
/// the record file `network create` makes a hub's or a member's `0x05` and add of all
/// take it. K5P §4.1 then reads it: the suite of a handshake follows from the two
/// records' lists alone.
pub fn suites_written() -> u8 {
    suites_written_with(crate::dataplane::hardware_aes)
}

/// [`suites_written`] with the probe for hardware AES given (AES-NI and PCLMULQDQ on
/// x86-64, the AES and PMULL instructions on ARMv8; none elsewhere).
pub fn suites_written_with(hardware_aes: impl FnOnce() -> bool) -> u8 {
    if hardware_aes() {
        k5p::wire::Suites::BOTH.byte()
    } else {
        k5p::wire::Suites::TWO.byte()
    }
}

/// The node (interface §1): every control-plane decision. It has no socket, clock, disk,
/// thread or key; it never blocks and never fails (a refusal is an answer).
///
/// The four setters (interface v2.11 to v2.13) are told by the control thread, never
/// through an input: the seed after every start ([`ControlNode::seed`]), the public
/// parts of the machine's own keys ([`ControlNode::own_record`]) and the signer's
/// `longest_absence` ([`ControlNode::set_longest_absence`]) right after `Start`, and an
/// invite's `check_key` ([`ControlNode::check_key`]) just before the `IssueInvite` it
/// belongs to. A fake that has no use for them takes the defaults, which do nothing.
pub trait ControlNode: Send + 'static {
    /// Something happened: what to do about it, in order.
    fn handle<P: Provider>(&mut self, p: &P, now: Now, input: Input<'_>) -> Vec<Effect>;

    /// The earliest instant (`Now.ms`) a `Tick` is wanted, if any.
    fn next_deadline(&self) -> Option<u64>;

    /// `handle` emitted `Effect::SignNow`: the daemon lends that key, for this call only,
    /// with the system's generator. A key of the wrong kind, or no `SignNow` pending, is
    /// the node's to refuse.
    fn sign<P: Provider>(
        &mut self,
        p: &P,
        now: Now,
        key: Key<'_>,
        fresh: &mut dyn FreshBytes,
    ) -> Vec<Effect>;

    /// 32 fresh bytes from the operating system's generator, given after every start and
    /// never saved (interface v2.12): the node's nonces come from them.
    fn seed(&mut self, _seed: &[u8; 32]) {}

    /// The Ed25519 half of the active signer key of this machine's working state, if it
    /// has one: which of the signer's two keys `SignNow` lends after the retiring re-root
    /// (re-root part 2; control §5.4). `None` for a node with no roster.
    fn active_signer_ed(&self) -> Option<[u8; 32]> {
        None
    }

    /// The public parts of this machine's own keys (interface v2.12), given before any
    /// `Command::Join`.
    fn own_record(&mut self, _own: &OwnRecord) {}

    /// An invite's `check_key` (interface v2.13), given before the `IssueInvite` it
    /// belongs to.
    fn check_key(&mut self, _invite_id: [u8; 8], _check_key: &[u8; 32]) {}

    /// The signer's `longest_absence` in seconds (interface v2.11), given after every
    /// start when the configuration sets it.
    fn set_longest_absence(&mut self, _seconds: u64) {}

    /// Whether the working state lists `peer` (a member or a hub); `None` for a node with
    /// no roster. The control thread asks it once the roster moved (interface v2.20).
    fn listed(&self, _peer: &PeerId) -> Option<bool> {
        None
    }

    /// The static public key `S` the working state names for `peer` (a member or a
    /// hub): `None` for a node with no roster, `Some(None)` for a peer it does not
    /// list. The control thread asks it of this machine's own `peer_id` before it erases
    /// next keys that no binding names (review H3): never those the roster names.
    fn static_of(&self, _peer: &PeerId) -> Option<Option<[u8; 32]>> {
        None
    }

    /// This machine's roster, for what the status says of the suspensions in force
    /// ([`suspensions`]); `None` for a node with no roster.
    fn roster_machine(&self) -> Option<&k5roster::reroot::Machine> {
        None
    }

    /// The other good notices seen against a machine suspended here, by their ids
    /// (`k5node::Node::other_notices`).
    fn other_notices(&self, _peer: &PeerId) -> Vec<[u8; 8]> {
        Vec::new()
    }
}

/// The real node, in production.
impl ControlNode for k5node::Node {
    fn handle<P: Provider>(&mut self, p: &P, now: Now, input: Input<'_>) -> Vec<Effect> {
        k5node::Node::handle(self, p, now, input)
    }

    fn next_deadline(&self) -> Option<u64> {
        k5node::Node::next_deadline(self)
    }

    fn sign<P: Provider>(
        &mut self,
        p: &P,
        now: Now,
        key: Key<'_>,
        fresh: &mut dyn FreshBytes,
    ) -> Vec<Effect> {
        k5node::Node::sign(self, p, now, key, fresh)
    }

    fn seed(&mut self, seed: &[u8; 32]) {
        k5node::Node::seed(self, seed);
    }

    fn active_signer_ed(&self) -> Option<[u8; 32]> {
        self.machine().map(|m| m.log().state().signer.ed)
    }

    fn listed(&self, peer: &PeerId) -> Option<bool> {
        self.machine().map(|m| {
            let state = m.log().state();
            state.members.iter().any(|x| &x.peer_id == peer)
                || state.hubs.iter().any(|x| &x.peer_id == peer)
        })
    }

    fn static_of(&self, peer: &PeerId) -> Option<Option<[u8; 32]>> {
        self.machine().map(|m| {
            let state = m.log().state();
            state
                .members
                .iter()
                .find(|x| &x.peer_id == peer)
                .map(|x| x.s)
                .or_else(|| state.hubs.iter().find(|x| &x.peer_id == peer).map(|x| x.s))
        })
    }

    fn roster_machine(&self) -> Option<&k5roster::reroot::Machine> {
        self.machine()
    }

    fn other_notices(&self, peer: &PeerId) -> Vec<[u8; 8]> {
        k5node::Node::other_notices(self, peer)
    }

    fn own_record(&mut self, own: &OwnRecord) {
        k5node::Node::own_record(
            self,
            own.device.clone(),
            own.s,
            own.ek_s.clone(),
            own.suites,
        );
    }

    fn check_key(&mut self, invite_id: [u8; 8], check_key: &[u8; 32]) {
        k5node::Node::check_key(self, invite_id, check_key);
    }

    fn set_longest_absence(&mut self, seconds: u64) {
        k5node::Node::set_longest_absence(self, seconds);
    }
}
