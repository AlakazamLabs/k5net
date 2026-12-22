//! What goes in and comes out of the path manager: the event alphabet.

use crate::addr::{Addr, Prefix};
use crate::wire::{CandKind, Probe, Record};

/// A peer's `peer_id`.
pub type PeerId = [u8; 16];

/// One of the addresses a lane's socket sends from, named by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalId(pub u16);

/// A granted relayed path (Relay §3), named by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelayId(pub u32);

/// A path, named by the path manager. Never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathId(pub u32);

/// Where a packet goes or came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Via {
    /// From (to) a local address and socket, to (from) a remote address.
    Direct {
        /// The local address and socket.
        local: LocalId,
        /// The remote address.
        remote: Addr,
    },
    /// Through a granted relayed path.
    Relayed(RelayId),
}

/// What kind of interface a local address is on (§7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfaceKind {
    /// An ordinary interface: its addresses are host candidates.
    Normal,
    /// A point-to-point interface: it may carry paths, but is never listed.
    PointToPoint,
    /// Another tunnel's interface: never listed, never a path's source.
    Tunnel,
    /// Loopback: never listed, never a path's source.
    Loopback,
}

/// One address a lane socket sends from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Local {
    /// The caller's name for it.
    pub id: LocalId,
    /// The lane whose socket it is.
    pub lane: u8,
    /// The address (an interface address and the socket's port).
    pub addr: Addr,
    /// The prefix length of the interface address, in the 16-byte form's bits (an IPv4
    /// `/24` is 120).
    pub prefix: u8,
    /// The kind of interface.
    pub kind: IfaceKind,
}

impl Local {
    /// The interface's prefix.
    pub fn prefix(&self) -> Prefix {
        Prefix {
            ip: self.addr.ip,
            len: self.prefix,
        }
    }

    /// Whether paths may start here (§9): not loopback, not another tunnel.
    pub fn sends(&self) -> bool {
        matches!(self.kind, IfaceKind::Normal | IfaceKind::PointToPoint)
    }
}

/// A session's kind (K5P §2, §4.9, §8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionKind {
    /// Not restricted, not control-only, not a join session.
    Normal,
    /// No pair key was used.
    Restricted,
    /// A pair key was used; the lease is out. At a hub, whose sessions are under no
    /// lease (Control §6.3 rule 6): its end of the door of a suspended member (K5P §2).
    ControlOnly,
    /// Keyed by a join code.
    Join,
}

impl SessionKind {
    /// Whether it is a normal session (§0).
    pub fn is_normal(self) -> bool {
        self == SessionKind::Normal
    }
}

/// What an authenticated packet that is not a probe carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carried {
    /// An IP packet (class 0 or 2).
    Ip,
    /// A control frame (or one segment of one).
    Control,
    /// Nothing: a keepalive or an ACK.
    Empty,
}

/// A remembered direct address (§9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hint {
    /// The address.
    pub addr: Addr,
    /// The kind of path it was.
    pub kind: CandKind,
}

/// Something that happened. Every event the path manager takes is one of these; with
/// [`PathManager::tick`](crate::PathManager::tick) and the sending calls they are its
/// whole alphabet (crate documentation).
#[derive(Clone, Copy, Debug)]
pub enum Input<'a> {
    /// The machine's local addresses now: the whole set (§9).
    Locals(&'a [Local]),
    /// A peer is in the roster, or what the roster says of it changed. A hub has its
    /// roster addresses (§1, cause 4). `hint` is the remembered address read from the key
    /// store, with its age in milliseconds (§9).
    PeerUp {
        /// The peer.
        peer: PeerId,
        /// Whether it is a hub.
        hub: bool,
        /// A hub's roster addresses (empty for a member).
        roster: &'a [Addr],
        /// The hint and its age.
        hint: Option<(Hint, u64)>,
    },
    /// A peer left the roster: everything of it is erased, the hint too.
    PeerGone {
        /// The peer.
        peer: PeerId,
    },
    /// The control plane's `admit(peer)` (§4). No erases the peer's paths.
    Admit {
        /// The peer.
        peer: PeerId,
        /// Yes or no.
        yes: bool,
    },
    /// A suspension against this machine itself is in force here, or no longer (K5P §2):
    /// while it is, the list it sends a hub is a limited session's (§7.1).
    Suspended(bool),
    /// The leases for direct and relayed paths (§5, Control §6.3).
    Lease {
        /// The peer.
        peer: PeerId,
        /// Data may go on a direct path.
        direct: bool,
        /// Data may go on a relayed path.
        relayed: bool,
    },
    /// A session became Established.
    SessionUp {
        /// The peer.
        peer: PeerId,
        /// This machine's index for it.
        session: u32,
        /// Its kind.
        kind: SessionKind,
        /// Its `lanes_agreed`.
        lanes: u8,
    },
    /// A control-only session became a normal session (K5P draft 69: its lease
    /// returned): the same session, keys and age. Its limited table is taken into the
    /// pair table (§1, paths drafts 19 and 21), and it counts as a normal session becoming
    /// Established for §7.1's list. Nothing is sent because of it but that list.
    SessionPromoted {
        /// The peer.
        peer: PeerId,
        /// This machine's index for it.
        session: u32,
        /// Its `lanes_agreed`: a normal session's lanes from now.
        lanes: u8,
    },
    /// A session's keys were erased.
    SessionDown {
        /// The peer.
        peer: PeerId,
        /// This machine's index for it.
        session: u32,
    },
    /// A relayed path was granted (Relay §3).
    RelayUp {
        /// The peer at the other end.
        peer: PeerId,
        /// The caller's name for it.
        relay: RelayId,
        /// The hub it goes through.
        hub: PeerId,
        /// The lane it is for.
        lane: u8,
        /// Its starting size (Relay §5).
        size: usize,
    },
    /// The hub's figure for a relayed path changed (`RELAY_SIZE`, Relay §5): the path's
    /// size is never more than it; a larger figure is reached by the path's own probes.
    RelaySize {
        /// The peer at the other end.
        peer: PeerId,
        /// The caller's name for it.
        relay: RelayId,
        /// The hub's figure.
        size: usize,
    },
    /// A relayed path was closed.
    RelayDown {
        /// The peer.
        peer: PeerId,
        /// The path.
        relay: RelayId,
    },
    /// The initiator accepted a RESP that came from `from` to `local`, for the session
    /// `session` (already Established, §1 cause 3). Ignored unless the INIT was sent
    /// there ([`PathManager::init_targets`](crate::PathManager::init_targets)).
    RespFrom {
        /// The peer.
        peer: PeerId,
        /// The session the handshake made.
        session: u32,
        /// Where it arrived.
        local: LocalId,
        /// Where it came from.
        from: Addr,
    },
    /// A probe that authenticated (§0: tag verified and new to the replay window).
    Probe {
        /// The peer.
        peer: PeerId,
        /// The session it came on.
        session: u32,
        /// Its lane byte.
        lane: u8,
        /// Where it came from.
        via: Via,
        /// The length of the K5P packet it came in (on a relayed path, without the
        /// envelope).
        len: usize,
        /// Its plaintext.
        plaintext: &'a [u8],
    },
    /// A packet that authenticated and is not a probe.
    Packet {
        /// The peer.
        peer: PeerId,
        /// The session.
        session: u32,
        /// Its lane byte.
        lane: u8,
        /// Where it came from.
        via: Via,
        /// The length of the K5P packet.
        len: usize,
        /// What it carried.
        what: Carried,
    },
    /// A whole control message of this file's `ctype` range (§7).
    Control {
        /// The peer.
        peer: PeerId,
        /// The session it came on.
        session: u32,
        /// Its `ctype`.
        ctype: u8,
        /// Its body.
        body: &'a [u8],
    },
    /// A control frame waits for a path in this session's table (§3).
    ControlWaiting {
        /// The peer.
        peer: PeerId,
        /// The session.
        session: u32,
    },
    /// An ICMP message from the outer network about packet size. It changes nothing
    /// (§8); it is in the alphabet so that this is stated and tested.
    OuterIcmp {
        /// Where it says the packet came from.
        local: LocalId,
        /// Where it says the packet went.
        remote: Addr,
        /// The size it claims fits.
        mtu: u16,
    },
}

/// "Don't fragment" for one packet (§8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Df {
    /// The packet arrives whole or not at all.
    #[default]
    Set,
    /// The packet may be fragmented (the floor, §8).
    Clear,
}

/// Where one packet goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Send {
    /// The path.
    pub path: PathId,
    /// Where to.
    pub via: Via,
    /// The lane whose socket sends it (§5: a lane with no path of its own may send from
    /// lane 0's).
    pub socket_lane: u8,
    /// The path's confirmed size (§8).
    pub size: usize,
}

impl Send {
    /// "Don't fragment" for a K5P packet of `len` bytes on this path (§8): set, unless the
    /// packet is above the confirmed size, which only the floor allows (up to 1312).
    pub fn df(&self, len: usize) -> Df {
        if len > self.size { Df::Clear } else { Df::Set }
    }

    /// The largest inner packet it carries: `size − 32`, never below 1280.
    pub fn inner_max(&self) -> usize {
        crate::timing::inner_max(self.size)
    }
}

/// Where data on a lane goes now (§5): one path, and during failover a second one that
/// gets the same bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// The path in use.
    pub primary: Send,
    /// The next-best Validated path, while the path in use is Suspect.
    pub duplicate: Option<Send>,
}

/// What may be sent on a path, for the sender's own check (§4, PN13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sending {
    /// An IP packet of this many bytes (the K5P packet).
    Ip(usize),
    /// A control frame.
    Control,
    /// An empty packet.
    Empty,
}

/// Why something may not be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// No such peer, path or session.
    Unknown,
    /// The path is not Validated or Suspect: only probes go on it (§4).
    NotValidated,
    /// The lease for this kind of path is out, or `admit` says no (§5).
    NoLease,
    /// The packet is larger than the path carries (§8).
    TooBig,
    /// The lane is not used (§5).
    Lane,
}

/// Something the caller must do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Seal `probe` under `session` on `lane` with the probe flag and send it.
    SendProbe {
        /// The peer.
        peer: PeerId,
        /// The session to seal it under.
        session: u32,
        /// Its lane byte.
        lane: u8,
        /// Where to.
        via: Via,
        /// The lane whose socket sends it.
        socket_lane: u8,
        /// "Don't fragment".
        df: Df,
        /// The plaintext.
        probe: Probe,
    },
    /// Send this control message on `session` (K5P §8.1), by
    /// [`PathManager::send_control`](crate::PathManager::send_control).
    SendControl {
        /// The peer.
        peer: PeerId,
        /// The session.
        session: u32,
        /// `CAND`, `CAND_ACK` or `REPORT`.
        ctype: u8,
        /// The body.
        body: Vec<u8>,
    },
    /// Set or clear K5P's `small_path` mark for an address (§8, K5P §4.8).
    SmallPath {
        /// The peer.
        peer: PeerId,
        /// The address.
        addr: Addr,
        /// Set or clear.
        small: bool,
    },
    /// Keep this hint in the key store (§9), as of now.
    WriteHint {
        /// The peer.
        peer: PeerId,
        /// The hint.
        hint: Hint,
    },
    /// Erase the peer's hint from the key store (§9).
    EraseHint {
        /// The peer.
        peer: PeerId,
    },
    /// A `REPORT` record for one of this machine's paths to the peer arrived (§7.3): what
    /// the far side counted on it, for the sender's pacing. Measurement only: nothing is
    /// to be sent for it.
    Delivery {
        /// The peer.
        peer: PeerId,
        /// The path.
        path: PathId,
        /// `rx_packets`: non-probe packets that authenticated on it since the tag was
        /// first seen.
        rx_packets: u64,
        /// `rx_rate`: bytes a second received on it over the last second.
        rx_rate: u32,
        /// The path's `srtt` in microseconds, if measured (§6).
        srtt_us: Option<u64>,
    },
    /// A `REPORT`'s lane record arrived on a normal session, for a lane that session has
    /// (§7.3, draft 10): for the sender's pacing by counter, which the data loop judges
    /// against what it put on the wire. Measurement only.
    LaneRecord {
        /// The peer.
        peer: PeerId,
        /// The session the report came on (this machine's index).
        session: u32,
        /// The lane.
        lane: u8,
        /// `settled`: the highest counter the far side had on that lane a moment ago.
        settled: u64,
        /// `count`: packets it accepted on that lane with a counter at or below it.
        count: u64,
    },
}

/// Where a handshake's INIT goes (§9).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InitTargets {
    /// A relayed path, Validated or not (handshake packets may go on one, §3).
    pub relayed: Option<RelayId>,
    /// Direct addresses: a hub's roster addresses, or the hint.
    pub direct: Vec<(LocalId, Addr)>,
}

/// A path's state (§4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Only probes go on it.
    Probing,
    /// A token round trip answered.
    Validated,
    /// In use and a request went unanswered: duplicated, being checked.
    Suspect,
}

/// Which table a path is in (§1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Table {
    /// The pair table: the paths of normal sessions.
    Pair,
    /// The limited table of one limited session.
    Limited(u32),
}

/// What made a path (§1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// A record of the peer's list in force.
    Candidate(Record),
    /// A granted relayed path.
    Relay,
    /// The address an accepted RESP came from.
    Resp,
    /// A hub's roster address.
    Roster,
    /// The address a hub's request came from, authenticated on a normal session with that
    /// hub, when the pair table had no path to it (§1 cause 4): a hub that sends from an
    /// address its roster record does not name.
    HubAddress,
}

/// A look at one path, for status, tests and model checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathView {
    /// The path.
    pub id: PathId,
    /// Its table.
    pub table: Table,
    /// Its lane.
    pub lane: u8,
    /// Where it goes.
    pub via: Via,
    /// Its state.
    pub state: State,
    /// What made it.
    pub cause: Cause,
    /// Its rank (§1): 1 host, 2 reflexive, 3 relayed.
    pub rank: u8,
    /// Its confirmed size.
    pub size: usize,
    /// Its tag, if it has one.
    pub tag: Option<[u8; 4]>,
    /// `srtt` in milliseconds, if measured.
    pub srtt_ms: Option<u64>,
    /// `rto` in milliseconds.
    pub rto_ms: u64,
    /// Whether reports have ranked it last (§5).
    pub demoted: bool,
    /// When a packet last authenticated on it (§4: "mark alive").
    pub alive_at: Option<u64>,
}

/// How much the path manager holds now: the length of each of its tables, summed over
/// peers ([`PathManager::sizes`](crate::PathManager::sizes)). For soak tests and status:
/// each is bounded by the rules (paths and requests per table, tags, the budget's window),
/// so none should grow with time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sizes {
    /// Peers known.
    pub peers: usize,
    /// Sessions known, over every peer.
    pub sessions: usize,
    /// Limited tables, over every peer.
    pub limited_tables: usize,
    /// Paths, in every table.
    pub paths: usize,
    /// Requests outstanding or remembered, in every table.
    pub requests: usize,
    /// Rate samples kept on paths, over every path.
    pub samples: usize,
    /// Relayed paths granted.
    pub relays: usize,
    /// Tags seen in reports.
    pub tags: usize,
    /// Addresses an INIT was last sent to.
    pub init_sent: usize,
    /// IP addresses with requests in the budget's window, and the requests.
    pub budget_ips: usize,
    /// See `budget_ips`.
    pub budget_requests: usize,
    /// Hub reports, over every local address.
    pub hub_reports: usize,
    /// Local addresses.
    pub locals: usize,
}

/// What was dropped or refused, and why. Counters only ever grow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Probes dropped after authentication: bad kind, reserved bytes or length (§2).
    pub probe_malformed: u64,
    /// Responses that matched no outstanding request (§2).
    pub response_unmatched: u64,
    /// Responses that failed the address check (§2).
    pub response_address: u64,
    /// Responses accepted.
    pub response_accepted: u64,
    /// Requests answered.
    pub requests_answered: u64,
    /// Requests not answered: from one of the machine's own addresses, or from a hub's IP
    /// on a session with another peer.
    pub request_refused: u64,
    /// Requests not sent because of the budget (§3), counted each time one waits.
    pub budget_waits: u64,
    /// `CAND`s refused (malformed, or too many records for the session).
    pub cand_refused: u64,
    /// `CAND`s on a session that may not carry one, dropped (§7.1, PN32).
    pub cand_dropped: u64,
    /// `CAND`s acknowledged and ignored: an old `gen`, or an older session.
    pub cand_stale: u64,
    /// Candidate records skipped (§7.1).
    pub records_skipped: u64,
    /// `REPORT`s refused or dropped (malformed, or on a limited session).
    pub report_refused: u64,
    /// Report records naming an unknown tag, ignored.
    pub report_unknown_tag: u64,
    /// Lane records for a lane the report's session doesn't have, ignored (§7.3, d10).
    pub report_lane_unknown: u64,
    /// Report records from an older report that arrived late: a count below the highest
    /// seen for that tag on the same normal session, or any record on an older normal
    /// session than the highest's. Ignored for pacing too (paths d9, §7.3).
    pub report_stale: u64,
    /// Report records with a count below the highest on a newer normal session: the peer
    /// began counting again, and the highest starts over from them (paths d9, §7.3).
    pub report_restarts: u64,
    /// Kept paths (their record left the list) erased after 30 seconds with nothing
    /// authenticated on them (§7.1, d9).
    pub kept_erased: u64,
    /// Control messages of this file's range with an unused `ctype`.
    pub ctype_unknown: u64,
    /// Sends refused by the sender's own check (§4, PN13).
    pub send_refused: u64,
    /// Outer ICMP messages, ignored (§8).
    pub icmp_ignored: u64,
    /// Relayed paths that went from Suspect back to Probing (§4): what lets the data
    /// loop run Relay §3's re-open in the step it happens.
    pub relayed_to_probing: u64,
    /// Limited tables taken into the pair table: one each time a control-only session
    /// became normal (K5P draft 69; §1, paths drafts 19, 21 and 23).
    pub tables_promoted: u64,
    /// Paths such a table gave the pair table: moved in, or a pair path took its
    /// Validated state.
    pub paths_promoted: u64,
}
