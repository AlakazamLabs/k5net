//! The path manager (`k5-net-path`) in the data loop: what the loop tells it, what it
//! asks of it, and what the loop must send for it. One [`Paths`] per machine, for all its
//! peers, as `spec/k5p-paths-v1.md` has it (the budget per destination IP is the whole
//! machine's).
//!
//! - **In:** the local addresses ([`Paths::set_locals`], from the sockets and the
//!   network-change events, §9); each peer's stand-in candidate list (below); sessions
//!   that come and go; every packet K5P authenticated, with the address it came from:
//!   probes, IP, control frames, and this file's own frames (`CAND`, `CAND_ACK`,
//!   `REPORT`).
//! - **Asked:** where an IP packet goes ([`Paths::route_ip`]): only on a Validated path, so
//!   a direct address gets nothing but probes until a token round trip has answered (§3),
//!   with "don't fragment" per packet from the path's confirmed size (§8); where a control
//!   frame or an empty packet of a session goes ([`Paths::route_control`]).
//! - **Out** ([`Wire`]): probes the loop sends where the path manager names (sealed by
//!   the loop's [`ProbeSealer`], over `Endpoint::seal_probe`), control messages for K5P's
//!   `send_control`, K5P's `small_path` mark, and the far side's delivery reports for the
//!   sender's pacer.
//!
//! # Static peers (`dev-static-peers`, until the control plane and hubs, phase 3)
//!
//! **Compiled only with the `dev-static-peers` feature**, which
//! a release build refuses (`src/lib.rs`). Without it a peer added here has its first
//! address as a hint (§9: where an INIT goes), its own `CAND`s are applied as §7.1 says,
//! and its relayed paths are those hubs grant (`Paths::relay_change`). Without the
//! feature this doesn't compile (the gate runs the doc tests without it, and
//! `scripts/check.sh` checks the test is still here):
//!
//! ```compile_fail
//! let _ = k5net_daemon::paths::STANDIN_HUB;
//! ```
//!
//! With it, a static peer's addresses stand in for two things the control plane will
//! give:
//!
//! - **its candidate list:** each address is a host record of a list taken on each
//!   normal session; a `CAND` the peer sends is acknowledged and not applied, because the
//!   static file is the list;
//! - **a relayed path for lane 0**, granted at once, to its first address, with the
//!   relayed lease off: it carries probes, K5P's handshake and control frames, never data
//!   (§5). It is what lets the first, restricted session carry the pair-key exchange: at a
//!   member that session's limited table takes no list (§7.1, PN32), so without a relayed
//!   path it would have nowhere to send. It is validated like any path, by a probe under
//!   each session's table (§1).
//!
//! # Allocation
//!
//! An IP packet in or out costs no allocation: [`Paths::received`] records an IP packet
//! with `PathManager::packet`, which runs nothing that is due, and [`Paths::route_ip`]
//! asks `send_data`. The next deadline is kept and asked again only after something that
//! may have moved it earlier. Probes, control frames, timers and network events allocate.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use k5net_io::Df;
use k5net_path::addr::{Addr, Prefix};
use k5net_path::wire::{self, Probe};
#[cfg(feature = "dev-static-peers")]
use k5net_path::wire::{Cand, Record};
use k5net_path::{
    Action, Carried, Config, Counters, Input, Local, LocalId, PathId, PathManager, Random, Refused,
    RelayId, Sending, SessionKind, Via,
};

/// The hub id the stand-in relayed paths name (no such peer exists). Only with
/// `dev-static-peers`: a release build has no stand-in relayed path.
#[cfg(feature = "dev-static-peers")]
pub const STANDIN_HUB: [u8; 16] = [0xFF; 16];

/// How often a `small_path` mark that stands is set again: K5P drops a mark after 10
/// minutes (K5P §4.8), so half that.
pub const SMALL_PATH_REFRESH_MS: u64 = 300_000;

/// Seals a path probe: a K5P transport packet with `flags` bit 2 set and class 0 (K5P §6).
pub trait ProbeSealer {
    /// The whole transport packet for `plaintext` on `lane` of the session whose local
    /// index is `session`, or `None` if that session can't send it.
    fn seal_probe(
        &mut self,
        peer: &[u8; 16],
        session: u32,
        lane: u8,
        plaintext: &[u8],
        now_ms: u64,
    ) -> Option<Vec<u8>>;
}

/// What the loop must do for the path manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wire {
    /// Send a sealed probe to this address, with this "don't fragment".
    Datagram {
        /// The peer.
        peer: [u8; 16],
        /// The session it is sealed under (this machine's index).
        session: u32,
        /// The lane whose socket sends it (§5).
        lane: u8,
        /// Where to (a path address, as the path manager has it).
        to: SocketAddr,
        /// "Don't fragment".
        df: Df,
        /// The transport packet.
        bytes: Vec<u8>,
    },
    /// A control message for K5P's `send_control` to the peer.
    Control {
        /// The peer.
        peer: [u8; 16],
        /// The session the path manager meant it for.
        session: u32,
        /// The `ctype`.
        ctype: u8,
        /// The body.
        body: Vec<u8>,
    },
    /// Keep this hint for the peer in the key store, as of now, or erase the one kept
    /// (`None`) (§9: written when lane 0's direct path becomes Validated from Probing,
    /// and again when it is no longer Validated or Suspect; erased when the peer leaves
    /// the roster). The daemon writes it with the keys' protection (`keyfile`).
    Hint {
        /// The peer.
        peer: [u8; 16],
        /// The hint, or none.
        hint: Option<k5net_path::Hint>,
    },
    /// Set or clear K5P's `small_path` mark for one of the peer's addresses (K5P §4.8):
    /// K5P keeps a mark for each address, and a relayed path's name is one (relay §5).
    SmallPath {
        /// The peer.
        peer: [u8; 16],
        /// The address the mark is for: a direct address, or a relayed path's name.
        addr: SocketAddr,
        /// Set or clear.
        small: bool,
    },
    /// Handshakes with the peer now go to `to` (the first address named, another of its
    /// addresses, a relayed path in place of a direct one, or back): K5P is told
    /// (`Endpoint::handshake_target_changed`). It forgets nothing: it keeps a cookie and
    /// a `small_path` mark for each address (K5P §4.6, §4.8; relay §5: each relayed path
    /// has its own), and uses `to`'s from now on. The mark is set for `to` if the path
    /// there is small.
    TargetChanged {
        /// The peer.
        peer: [u8; 16],
        /// Where handshakes go now: a direct address, or a relayed path's name.
        to: SocketAddr,
        /// The new path is small (K5P §4.8): a relayed path below 1408 (relay §5), or a
        /// direct address the path rules marked small (§8).
        small: bool,
        /// Handshakes went to another address before: a move, not the first target.
        moved: bool,
    },
    /// The far side's count for one of the paths to the peer, for the sender's pacer
    /// (§7.3).
    Delivery {
        /// The peer.
        peer: [u8; 16],
        /// The path.
        path: PathId,
        /// `rx_packets`.
        rx_packets: u64,
        /// `rx_rate`, bytes a second.
        rx_rate: u32,
        /// The path's `srtt`, microseconds.
        srtt_us: Option<u64>,
    },
    /// A lane record of the far side's report, for the senders' pacing by counter
    /// (§7.3, draft 10).
    LaneRecord {
        /// The peer.
        peer: [u8; 16],
        /// The session the report came on (this machine's index).
        session: u32,
        /// The lane.
        lane: u8,
        /// `settled`.
        settled: u64,
        /// `count`.
        count: u64,
    },
}

/// What an authenticated packet carried, as the loop has it.
#[derive(Clone, Copy, Debug)]
pub enum Received<'a> {
    /// An IP packet.
    Ip,
    /// A control frame of another layer.
    Control,
    /// An empty packet.
    Empty,
    /// A path probe's plaintext.
    Probe(&'a [u8]),
    /// A control message of this file's range (`ctype` `0x30`-`0x37`).
    Paths(u8, &'a [u8]),
}

/// A socket address as a path address.
pub fn addr_of(a: SocketAddr) -> Addr {
    let ip = match a.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    Addr {
        ip: ip.octets(),
        port: a.port(),
    }
}

/// A path address as a socket address.
pub fn socket_of(a: Addr) -> SocketAddr {
    let ip = Ipv6Addr::from(a.ip);
    match ip.to_ipv4_mapped() {
        Some(v4) => SocketAddr::new(IpAddr::V4(v4), a.port),
        None => SocketAddr::new(IpAddr::V6(ip), a.port),
    }
}

/// An IP prefix as a path prefix (IPv4 in the 16-byte form).
pub fn prefix_of(addr: IpAddr, len: u8) -> Prefix {
    match addr {
        IpAddr::V4(v4) => Prefix::v4(v4.octets(), len),
        IpAddr::V6(v6) => Prefix {
            ip: v6.octets(),
            len: len.min(128),
        },
    }
}

fn df_of(df: k5net_path::Df) -> Df {
    match df {
        k5net_path::Df::Set => Df::Set,
        k5net_path::Df::Clear => Df::Clear,
    }
}

/// Where one packet goes, as the loop sends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Out {
    /// Where to (a path address).
    pub to: SocketAddr,
    /// "Don't fragment" for this packet (§8).
    pub df: Df,
    /// The path.
    pub path: PathId,
    /// Whether the path is relayed.
    pub relayed: bool,
    /// The lane whose socket sends it (§5: a lane with no Validated path of its own
    /// sends on lane 0's).
    pub socket_lane: u8,
}

/// The adapter's own counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathStats {
    /// Probes sealed and handed to the loop.
    pub probes_sent: u64,
    /// Probes the endpoint would not seal (the session had gone).
    pub probes_unsealed: u64,
    /// Probes received (requests and responses), handed to the path manager.
    pub probes_received: u64,
    /// `CAND`s from static peers, acknowledged and not applied (`dev-static-peers`
    /// only; always 0 without it).
    pub cand_static: u64,
    /// Control frames and empty packets with no path to go on: the data loop keeps such
    /// a frame waiting for one, at most `HOLD_MS`, and then drops it. Nothing resends
    /// what is dropped but its own sender's rule: K5P resends only its own frames (the
    /// handshake, K5P §9.1; the pair-key exchange, §8.4); k5-node sends a request again
    /// at 1, 2 and 4 s (control §8); a `HEAD` on a session with a hub comes again within
    /// 60 s (control §4.1, step 1). Anything else is gone: the sent-first `ENTRY` and
    /// `HEAD` (§2.4), and results such as `SUBMIT_RESULT`.
    pub control_no_path: u64,
    /// Times the path in use for data changed.
    pub path_changes: u64,
    /// Times K5P's `small_path` mark was set again before it lapsed.
    pub small_path_refreshed: u64,
    /// Times a peer's handshake target moved to another address (`Wire::TargetChanged`).
    pub target_changes: u64,
}

/// A relayed path a hub granted (relay §3), one lane of one path set, as the data loop
/// names it to the path manager: its address is the name relay §5 gives it (16 bytes that
/// begin `FF`, port 0), the one this machine sends under (`send`) and the one packets that
/// arrive on it carry (`recv`). The data loop wraps what goes to a `send` name in an
/// envelope for the hub, and names what it unwraps by its `recv` name.
struct Relayed {
    id: RelayId,
    peer: [u8; 16],
    hub: [u8; 16],
    lane: u8,
    send: SocketAddr,
    recv: SocketAddr,
}

/// The first id of a granted relayed path: the stand-in relayed paths of
/// `dev-static-peers` count from 1, below it.
const RELAY_ID_BASE: u32 = 0x8000_0000;

/// A lane of a set a member was granted, for its relayed path ([`Paths::relay_change`]).
#[derive(Clone, Copy, Debug)]
pub struct RelayLane {
    /// The other peer.
    pub peer: [u8; 16],
    /// The hub.
    pub hub: [u8; 16],
    /// The lane.
    pub lane: u8,
    /// The hub's figure for its size (§5).
    pub size: usize,
    /// The name it is sent under (§5, from the lane's `send_id`).
    pub send: [u8; 16],
    /// The name it is received under (§5, from the lane's `recv_id`).
    pub recv: [u8; 16],
}

/// A granted relayed path as [`Paths::relays`] gives it: `(hub, peer, lane, send name,
/// receive name)`, the two names (relay §5) as [`relay_name`] makes them.
pub type RelayedRow = ([u8; 16], [u8; 16], u8, SocketAddr, SocketAddr);

/// A relayed source's name (relay §5) as a socket address: the 16 bytes as an IPv6
/// address, port 0.
pub fn relay_name(name: &[u8; 16]) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(*name)), 0)
}

/// True if `a` is a relayed source's name (or a multicast address, which is never a
/// source): an IPv6 address that begins `FF` (relay §5).
pub fn is_relay_name(a: &SocketAddr) -> bool {
    matches!(a.ip(), IpAddr::V6(v) if v.octets()[0] == 0xFF)
}

struct PeerEntry {
    id: [u8; 16],
    /// The stand-in candidate list (path addresses); the first is the stand-in relayed
    /// path's address and where handshake messages go.
    #[cfg(feature = "dev-static-peers")]
    candidates: Vec<SocketAddr>,
    #[cfg(feature = "dev-static-peers")]
    relay: RelayId,
    /// The `small_path` mark the path manager last set, when it was last given, and the
    /// address it is for.
    small: Option<(bool, u64, SocketAddr)>,
    /// The path data last went on.
    current: Option<PathId>,
    /// Where handshake messages to the peer last went ([`Paths::handshake_target`]), or
    /// would go now ([`Paths::check_targets`]): when it changes, K5P is told, and uses
    /// the cookie and `small_path` mark it keeps for the new address (K5P §4.6, §4.8).
    target: Option<SocketAddr>,
    /// The direct addresses the path rules marked small (§8: 1408 tried and not
    /// confirmed), for a handshake target that moves back to one.
    small_addrs: Vec<SocketAddr>,
    /// The handshake running with the peer whose relayed paths are ranked: K5P's index for
    /// it ([`Paths::handshake_sent`]), and when it is given up ([`Paths::resend_due`]).
    init: Option<InitRun>,
}

/// A handshake whose relayed paths are ranked (paths §9, draft 27).
#[derive(Clone, Copy, Debug)]
struct InitRun {
    /// K5P's index for it: another one is another attempt, ranked anew.
    index: u32,
    /// Its resends so far (K5P §9.1 has two, at 1 s and at 3 s).
    resends: u32,
    /// After its last resend: when K5P gives it up (K5P §9.1), from which the next
    /// attempt ranks anew.
    ends_at: Option<u64>,
}

/// The path manager of one machine, for the data loop. See the module documentation.
pub struct Paths<R: Random> {
    pm: PathManager,
    rng: R,
    actions: Vec<Action>,
    scratch: Vec<u8>,
    peers: Vec<PeerEntry>,
    deadline: Option<u64>,
    dirty: bool,
    stats: PathStats,
    /// The trace for the paths checker's monitor, while one is recorded.
    #[cfg(feature = "dev-static-peers")]
    rec: Option<Box<crate::pathtrace::Recorder>>,
    /// The relayed paths hubs granted.
    relays: Vec<Relayed>,
    next_relay: u32,
}

impl<R: Random> Paths<R> {
    /// A path manager whose paths go up to `max_size` (the largest K5P packet the lane's
    /// slots hold), with the tunnel's own ranges `tunnel` (§7.1); a hub's if `hub` (§1: it
    /// answers probes, takes lists on every session and validates, and sends no list and
    /// no report).
    pub fn new(max_size: usize, tunnel: Vec<Prefix>, hub: bool, rng: R) -> Self {
        Paths {
            pm: PathManager::new(Config {
                hub,
                max_size,
                tunnel,
            }),
            rng,
            actions: Vec::new(),
            scratch: vec![0u8; max_size.max(wire::PROBE_WIRE_MIN)],
            peers: Vec::new(),
            deadline: None,
            dirty: true,
            stats: PathStats::default(),
            #[cfg(feature = "dev-static-peers")]
            rec: None,
            relays: Vec::new(),
            next_relay: RELAY_ID_BASE,
        }
    }

    /// The hub's figure for the set of `peer` at `hub` changed (`RELAY_SIZE`, relay §5):
    /// each of its relayed paths is never larger than `size`, and its own probes go up to
    /// it (a peer uses the smaller of the two).
    pub fn relay_size(
        &mut self,
        peer: [u8; 16],
        hub: [u8; 16],
        size: usize,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        let ids: Vec<RelayId> = self
            .relays
            .iter()
            .filter(|r| r.peer == peer && r.hub == hub)
            .map(|r| r.id)
            .collect();
        for relay in ids {
            self.handle(Input::RelaySize { peer, relay, size }, now_ms, sealer, out);
        }
        self.check_targets(now_ms, out);
    }

    /// The set of `peer` at `hub` was granted again with the same `set_no` (relay §3,
    /// draft 27; EN19): each of its relayed paths in Probing starts its probing schedule
    /// again from its first request, now; Validated and Suspect ones are not touched.
    pub fn relay_repeated(
        &mut self,
        peer: [u8; 16],
        hub: [u8; 16],
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        let ids: Vec<RelayId> = self
            .relays
            .iter()
            .filter(|r| r.peer == peer && r.hub == hub)
            .map(|r| r.id)
            .collect();
        if self
            .pm
            .restart_relayed(&peer, |id| ids.contains(&id), now_ms)
            > 0
        {
            self.dirty = true;
            self.tick(now_ms, sealer, out);
        }
    }

    /// Every relayed path to `peer` through `hub` is closed (its path set erased, §7),
    /// each forgetting K5P's `small_path` mark for its name
    /// (`forget_mark`), and keeping its cookie.
    pub fn relay_down(
        &mut self,
        peer: [u8; 16],
        hub: [u8; 16],
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        let gone: Vec<(RelayId, SocketAddr)> = self
            .relays
            .iter()
            .filter(|r| r.peer == peer && r.hub == hub)
            .map(|r| (r.id, r.send))
            .collect();
        self.relays.retain(|r| !(r.peer == peer && r.hub == hub));
        for (relay, send) in gone {
            self.handle(Input::RelayDown { peer, relay }, now_ms, sealer, out);
            self.forget_mark(&peer, send, out);
        }
        self.check_targets(now_ms, out);
    }

    /// The relayed paths of a member's sets change in one step (relay §3 "Another
    /// `set_no`", lane by lane, EN38 and EN39): each `(peer, hub, lane)` of `down` is
    /// removed with its state, then each lane of `up` is a new path in Probing (Paths §1),
    /// of size `size` (the hub's figure, §5), named by its two ids (§5). Then where each
    /// peer's handshakes go is looked at once ([`check_targets`](Self::check_targets)).
    ///
    /// **Relay draft 20, K5P draft 86 §4.8 (EN40):** a path removed here forgets K5P's
    /// `small_path` mark for the name it sent under, in this step
    /// (`forget_mark`); the cookie for that name is kept. A new path
    /// that sends under the name handshakes already go to (a grant that repeated the
    /// lane's `send_id`) has the mark only from its own size (§5: below 1408), set in this
    /// step; a path to another name gets it when the target moves there.
    pub fn relay_change(
        &mut self,
        down: &[([u8; 16], [u8; 16], u8)],
        up: &[RelayLane],
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        for &(peer, hub, lane) in down {
            let gone: Vec<(RelayId, SocketAddr)> = self
                .relays
                .iter()
                .filter(|r| r.peer == peer && r.hub == hub && r.lane == lane)
                .map(|r| (r.id, r.send))
                .collect();
            self.relays
                .retain(|r| !(r.peer == peer && r.hub == hub && r.lane == lane));
            for (relay, send) in gone {
                self.handle(Input::RelayDown { peer, relay }, now_ms, sealer, out);
                self.forget_mark(&peer, send, out); // in the step it is removed
            }
        }
        for u in up {
            let id = RelayId(self.next_relay);
            self.next_relay = self.next_relay.wrapping_add(1).max(RELAY_ID_BASE);
            let send = relay_name(&u.send);
            self.relays.push(Relayed {
                id,
                peer: u.peer,
                hub: u.hub,
                lane: u.lane,
                send,
                recv: relay_name(&u.recv),
            });
            self.handle(
                Input::RelayUp {
                    peer: u.peer,
                    relay: id,
                    hub: u.hub,
                    lane: u.lane,
                    size: u.size,
                },
                now_ms,
                sealer,
                out,
            );
        }
        // The name handshakes go to has a new path: its mark is its own (§5), set again in
        // this step by `check_targets` (every relayed target is marked small).
        self.check_targets(now_ms, out);
    }

    /// A relayed path that sent under `send` was removed: K5P's `small_path` mark for
    /// that name is forgotten (relay draft 20 §3, K5P draft 86 §4.8), and the cookie for it
    /// kept. K5P keeps a mark for each address, a relayed path's name included (K5P
    /// §4.6, relay §5), so it is told for `send` whether or not handshakes go there now;
    /// the mark this manager last set is forgotten with it if it was `send`'s.
    fn forget_mark(&mut self, peer: &[u8; 16], send: SocketAddr, out: &mut Vec<Wire>) {
        let Some(e) = self.entry_mut(peer) else {
            return;
        };
        if e.small.is_some_and(|(_, _, a)| a == send) {
            e.small = None;
        }
        out.push(Wire::SmallPath {
            peer: *peer,
            addr: send,
            small: false,
        });
    }

    /// The hub a granted relayed path goes through; `None` for a relay id that is not a
    /// granted path (a `dev-static-peers` stand-in, or one gone). For status.
    pub fn relay_hub(&self, relay: RelayId) -> Option<[u8; 16]> {
        self.relays.iter().find(|r| r.id == relay).map(|r| r.hub)
    }

    /// The relayed paths granted, one [`RelayedRow`] each.
    pub fn relays(&self) -> Vec<RelayedRow> {
        self.relays
            .iter()
            .map(|r| (r.hub, r.peer, r.lane, r.send, r.recv))
            .collect()
    }

    /// Whether a relayed path of the set for `peer` at `hub` is in Probing (relay §3: a
    /// grant or a close was lost, or the ids are dead), and if so whether one of those has
    /// been Validated since its grant (`Some(true)`: it worked and has stopped, §3's third
    /// case) or none has (`Some(false)`). `None` if none is in Probing.
    /// Nothing is allocated: it is asked for each pair at each tick of the relay.
    pub fn relayed_probing(&self, hub: &[u8; 16], peer: &[u8; 16]) -> Option<bool> {
        let ours = |id: RelayId| {
            self.relays
                .iter()
                .any(|r| r.id == id && r.hub == *hub && r.peer == *peer)
        };
        self.pm.relayed_probing_worked(peer, ours)
    }

    /// The relayed path a packet that arrived under the name `recv` came on.
    fn relay_in(&self, recv: SocketAddr) -> Option<RelayId> {
        self.relays.iter().find(|r| r.recv == recv).map(|r| r.id)
    }

    /// What the path manager is told a packet came on: the relayed path whose name it
    /// arrived under (relay §5), or the direct path from `from` to `local`. So the path
    /// it credits, and the lease data that arrived on it is checked against, is the
    /// relayed one for a relayed packet (relay §4 peer step 5).
    fn via_of(&self, local: LocalId, from: SocketAddr) -> Via {
        if is_relay_name(&from)
            && let Some(r) = self.relay_in(from)
        {
            return Via::Relayed(r);
        }
        Via::Direct {
            local,
            remote: addr_of(from),
        }
    }

    /// The remote address of the path this machine uses toward `peer` (a hub) for `lane`:
    /// that lane's in use in the pair table, else lane 0's
    /// (`k5net_path::PathManager::remote_toward`).
    pub fn remote_toward(&self, peer: &[u8; 16], lane: u8) -> Option<SocketAddr> {
        self.pm.remote_toward(peer, lane).map(socket_of)
    }

    /// Starts (`true`) or stops recording the path manager's trace for the paths
    /// checker's monitor ([`crate::pathtrace`]). A trace starts with what the manager was
    /// given before: its local addresses, and each static peer and its stand-in relayed
    /// path. Development only.
    #[cfg(feature = "dev-static-peers")]
    pub fn record(&mut self, on: bool, now_ms: u64) {
        self.rec = None;
        if !on {
            return;
        }
        let mut r = Box::new(crate::pathtrace::Recorder::new());
        r.input(&Input::Locals(self.pm.locals()), now_ms);
        for e in &self.peers {
            r.input(
                &Input::PeerUp {
                    peer: e.id,
                    hub: false,
                    roster: &[],
                    hint: None,
                },
                now_ms,
            );
            r.input(
                &Input::RelayUp {
                    peer: e.id,
                    relay: e.relay,
                    hub: STANDIN_HUB,
                    lane: 0,
                    size: k5net_path::timing::SIZE_INITIAL,
                },
                now_ms,
            );
        }
        self.rec = Some(r);
    }

    /// The trace written since the last call (empty when none is recorded), and the
    /// recorder's counts of lines written and repeats left out.
    #[cfg(feature = "dev-static-peers")]
    pub fn take_trace(&mut self) -> (String, u64, u64) {
        self.rec
            .as_mut()
            .map_or_else(Default::default, |r| (r.take(), r.lines, r.repeats))
    }

    /// The path manager, for status and tests.
    pub fn manager(&self) -> &PathManager {
        &self.pm
    }

    /// The path manager's counters.
    pub fn counters(&self) -> Counters {
        self.pm.counters()
    }

    /// The adapter's counters.
    pub fn stats(&self) -> PathStats {
        self.stats
    }

    /// The machine's local addresses now: the whole set (§9).
    pub fn set_locals(
        &mut self,
        locals: &[Local],
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        self.handle(Input::Locals(locals), now_ms, sealer, out);
    }

    /// A static peer, at `candidates` (path addresses, at least one): its stand-in list,
    /// and its stand-in relayed path to the first (module documentation).
    #[cfg(feature = "dev-static-peers")]
    pub fn add_peer(
        &mut self,
        peer: [u8; 16],
        candidates: Vec<SocketAddr>,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        let relay = RelayId(self.peers.len() as u32 + 1);
        self.peers.push(PeerEntry {
            id: peer,
            candidates,
            relay,
            small: None,
            current: None,
            target: None,
            small_addrs: Vec::new(),
            init: None,
        });
        for input in [
            Input::PeerUp {
                peer,
                hub: false,
                roster: &[],
                hint: None,
            },
            Input::Lease {
                peer,
                direct: true,
                relayed: false,
            },
            Input::RelayUp {
                peer,
                relay,
                hub: STANDIN_HUB,
                lane: 0,
                size: k5net_path::timing::SIZE_INITIAL,
            },
            // No hub stands behind the stand-in, so no hub's figure bounds it (relay
            // §5): its own probes alone set its size, as before figures were kept.
            Input::RelaySize {
                peer,
                relay,
                size: usize::MAX,
            },
        ] {
            self.handle(input, now_ms, sealer, out);
        }
    }

    /// A peer, with `candidates` (path addresses) of which the first is its hint (§9):
    /// where its INIT goes. No stand-in: its paths come from its own `CAND`s (§7.1) and
    /// the RESP's address (§1), and its relayed paths are those hubs grant.
    #[cfg(not(feature = "dev-static-peers"))]
    pub fn add_peer(
        &mut self,
        peer: [u8; 16],
        candidates: Vec<SocketAddr>,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        self.peers.push(PeerEntry {
            id: peer,
            small: None,
            current: None,
            target: None,
            small_addrs: Vec::new(),
            init: None,
        });
        let hint = candidates.first().map(|a| {
            (
                k5net_path::Hint {
                    addr: addr_of(*a),
                    kind: wire::CandKind::Host,
                },
                0,
            )
        });
        for input in [
            Input::PeerUp {
                peer,
                hub: false,
                roster: &[],
                hint,
            },
            Input::Lease {
                peer,
                direct: true,
                relayed: false,
            },
        ] {
            self.handle(input, now_ms, sealer, out);
        }
    }

    /// A peer from the roster (the control plane's `Admit`): a hub with its roster
    /// addresses (§1, cause 4: the paths to try first), a member with none (its paths
    /// come from its `CAND`s and the RESP's address). No lease: the `Admit` that adds it
    /// gives it next. With the static-peer stand-ins built, a hub's first address is
    /// also its stand-in relayed path's. `hint` is the one the key store kept for it, with
    /// its age (§9), if any.
    #[allow(clippy::too_many_arguments)]
    pub fn add_roster_peer(
        &mut self,
        peer: [u8; 16],
        hub: bool,
        roster: &[SocketAddr],
        hint: Option<(k5net_path::Hint, u64)>,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        #[cfg(feature = "dev-static-peers")]
        {
            let relay = RelayId(self.peers.len() as u32 + 1);
            self.peers.push(PeerEntry {
                id: peer,
                candidates: roster.to_vec(),
                relay,
                small: None,
                current: None,
                target: None,
                small_addrs: Vec::new(),
                init: None,
            });
        }
        #[cfg(not(feature = "dev-static-peers"))]
        self.peers.push(PeerEntry {
            id: peer,
            small: None,
            current: None,
            target: None,
            small_addrs: Vec::new(),
            init: None,
        });
        let addrs: Vec<Addr> = roster.iter().map(|a| addr_of(*a)).collect();
        self.handle(
            Input::PeerUp {
                peer,
                hub,
                roster: &addrs,
                hint,
            },
            now_ms,
            sealer,
            out,
        );
    }

    fn entry(&self, peer: &[u8; 16]) -> Option<&PeerEntry> {
        self.peers.iter().find(|p| p.id == *peer)
    }

    fn entry_mut(&mut self, peer: &[u8; 16]) -> Option<&mut PeerEntry> {
        self.peers.iter_mut().find(|p| p.id == *peer)
    }

    /// Where a handshake message to the peer goes (the path manager's direct target, else
    /// its relayed path; with `dev-static-peers`, a static peer's first address), and
    /// whether that is another address than the last one given or seen: `Some((small,
    /// moved))` then, for [`Wire::TargetChanged`].
    pub fn handshake_target(
        &mut self,
        peer: &[u8; 16],
        now_ms: u64,
    ) -> (Option<SocketAddr>, Option<(bool, bool)>) {
        let to = self.target_of(peer, now_ms);
        let changed = to.and_then(|t| self.note_target(peer, t, now_ms));
        (to, changed)
    }

    /// Where a handshake message to the peer goes: its first address (K5P's INIT and CONF
    /// may go on a relayed path before it is validated, §3).
    #[cfg(feature = "dev-static-peers")]
    fn target_of(&mut self, peer: &[u8; 16], now_ms: u64) -> Option<SocketAddr> {
        let to = self
            .entry(peer)
            .and_then(|e| e.candidates.first().copied())
            .or_else(|| self.granted_target(peer, now_ms));
        if let (Some(r), Some(_)) = (self.rec.as_mut(), to) {
            r.init(peer, now_ms);
        }
        to
    }

    /// Where a handshake message to the peer goes: the path manager's direct target (a
    /// hub's roster address, or the hint, §9), else its relayed path (relay §1: handshake
    /// packets may go on one still in Probing), by the name it is sent under.
    #[cfg(not(feature = "dev-static-peers"))]
    fn target_of(&mut self, peer: &[u8; 16], now_ms: u64) -> Option<SocketAddr> {
        self.granted_target(peer, now_ms)
    }

    /// Where a handshake message to the peer would go now, as
    /// [`handshake_target`](Self::handshake_target) says, without recording anything.
    #[cfg(feature = "dev-static-peers")]
    fn target_now(&self, peer: &[u8; 16], now_ms: u64) -> Option<SocketAddr> {
        self.entry(peer)
            .and_then(|e| e.candidates.first().copied())
            .or_else(|| self.granted_now(peer, now_ms))
    }

    /// Where a handshake message to the peer would go now, without recording anything.
    #[cfg(not(feature = "dev-static-peers"))]
    fn target_now(&self, peer: &[u8; 16], now_ms: u64) -> Option<SocketAddr> {
        self.granted_now(peer, now_ms)
    }

    fn granted_now(&self, peer: &[u8; 16], now_ms: u64) -> Option<SocketAddr> {
        let (direct, relayed) = self.pm.init_target_now(peer, now_ms);
        self.pick_target(peer, direct, relayed.and_then(|r| self.granted(r)))
    }

    /// The one address a handshake transmission goes to, of the path manager's direct
    /// address (a hint, or a hub's roster address) and the granted relayed path (paths
    /// §9): **the relayed path, unless the direct address is that of a direct path that is
    /// Validated or Suspect in the pair table** ("an initiator sends its INIT on a relayed
    /// path"; "an initiator that has a Validated direct path to the peer … may send the
    /// INIT there too": Validated, not Suspect, which after a move is the address the peer
    /// has left); the direct address when there is no relayed path (no hub
    /// reachable: the hint is then the only way). Before, a hint less than 10 minutes old
    /// went first even with no path to it: after a member moved to another network every
    /// attempt for 10 minutes went to the address it had left, none through the hub.
    fn pick_target(
        &self,
        peer: &[u8; 16],
        direct: Option<Addr>,
        relayed: Option<SocketAddr>,
    ) -> Option<SocketAddr> {
        match (direct, relayed) {
            (Some(d), _) if self.pm.validated_direct(peer, d) => Some(socket_of(d)),
            (_, Some(r)) => Some(r),
            (d, None) => d.map(socket_of),
        }
    }

    /// Notes `to` as where handshakes with `peer` go. `Some((small, moved))` if it was
    /// not the target before: whether the new path is small, and whether handshakes went
    /// to another address before (a move) or to none (the first target). K5P is told
    /// either way, since it keeps what it learns for the address it is told of (K5P §4.6,
    /// §4.8). On a move the mark the path rules last set is then the new path's, so its
    /// refresh follows the new path; a first target sets it only if it is small: a
    /// relayed path below 1408 gets its mark so (relay §5), as a direct one gets it from
    /// the path rules (§8).
    fn note_target(
        &mut self,
        peer: &[u8; 16],
        to: SocketAddr,
        now_ms: u64,
    ) -> Option<(bool, bool)> {
        let before = self.entry(peer)?.target;
        if before == Some(to) {
            return None;
        }
        let small = self.target_small(peer, to);
        let e = self.entry_mut(peer)?;
        e.target = Some(to);
        let moved = before.is_some();
        if moved || small {
            e.small = small.then_some((true, now_ms, to));
        }
        if moved {
            self.stats.target_changes += 1;
        }
        Some((small, moved))
    }

    /// Whether the path a handshake to `peer` at `to` goes on is small (K5P §4.8): **every
    /// relayed path, whatever the size confirmed for it** (relay §5: a leg can shrink
    /// after the size was noted, and a whole INIT the hub drops as too long is never
    /// answered; the live pair lost 56 so after a member moved to a hotspot), or a direct
    /// address the path rules marked small (§8).
    fn target_small(&self, peer: &[u8; 16], to: SocketAddr) -> bool {
        if self.relays.iter().any(|r| r.peer == *peer && r.send == to) {
            return true;
        }
        self.entry(peer)
            .is_some_and(|e| e.small_addrs.contains(&to))
    }

    /// Looks again at where each peer's handshakes would go: a target that changed (a
    /// relayed path granted or closed, a hint that aged out or came) is noted at once
    /// ([`Wire::TargetChanged`]), so K5P's next attempt is made for the new address, not
    /// only the one after the first message sent there; a first target that is small is
    /// marked so. Called after the path manager's timers and the relay's changes;
    /// allocates only when a target changed.
    pub fn check_targets(&mut self, now_ms: u64, out: &mut Vec<Wire>) {
        for k in 0..self.peers.len() {
            if self.peers[k]
                .init
                .is_some_and(|i| i.ends_at.is_some_and(|t| now_ms >= t))
            {
                self.peers[k].init = None;
                let peer = self.peers[k].id;
                self.pm.end_init(&peer);
            }
        }
        for k in 0..self.peers.len() {
            let peer = self.peers[k].id;
            let Some(to) = self.target_now(&peer, now_ms) else {
                continue;
            };
            if let Some((small, moved)) = self.note_target(&peer, to, now_ms) {
                out.push(Wire::TargetChanged {
                    peer,
                    to,
                    small,
                    moved,
                });
            }
        }
        // A target that is small (every relayed one, relay §5) has its mark set again if it
        // is not this target's (a new path under its name was granted, another address's
        // mark took its place, or it lapsed), so K5P never builds a whole INIT for a
        // relayed path.
        for k in 0..self.peers.len() {
            let (peer, Some(to)) = (self.peers[k].id, self.peers[k].target) else {
                continue;
            };
            let marked = self.peers[k].small.is_some_and(|(s, _, a)| s && a == to);
            if marked || !self.target_small(&peer, to) {
                continue;
            }
            self.peers[k].small = Some((true, now_ms, to));
            out.push(Wire::SmallPath {
                peer,
                addr: to,
                small: true,
            });
        }
    }

    /// A datagram of handshake `index` with `peer` that begins a transmission went (an
    /// INIT, a cookie request, or an INIT's first fragment). Paths §9, draft 27: when a
    /// handshake starts its relayed paths are ranked, and the ranking is kept for its
    /// resends; another index is another attempt, ranked anew. Nothing here moves a
    /// handshake: only [`resend_due`](Self::resend_due) does, before the resend is built.
    pub fn handshake_sent(&mut self, peer: &[u8; 16], index: u32) {
        let Some(k) = self.peers.iter().position(|p| p.id == *peer) else {
            return;
        };
        if self.peers[k].init.is_some_and(|i| i.index == index) {
            return;
        }
        self.pm.handshake_started(peer, index);
        // With a hub, a request is owed on each of its paths now (paths §6, draft 29).
        self.dirty = true;
        self.peers[k].init = Some(InitRun {
            index,
            resends: 0,
            ends_at: None,
        });
    }

    /// K5P's §9.1 timer sends the resend of the handshake with `peer` at the next tick
    /// (`Endpoint::handshake_resends_due`): paths §9, draft 27, it goes on the next
    /// relayed path of the handshake's ranking. The handshake moves there now, so that
    /// K5P builds the resend for that path, by its own cookie and `small_path` mark;
    /// returns the new target to tell K5P of (`handshake_target_changed`), if it moved,
    /// with whether it is small and whether it is a move. After the second resend, the
    /// last, the handshake is given up `GIVE_UP_MS - RESEND_2_MS` later (K5P §9.1), and the
    /// next attempt ranks anew. A datagram not from a due resend is never moved: it goes
    /// where the transmission it belongs to went.
    pub fn resend_due(&mut self, peer: &[u8; 16], now_ms: u64) -> Option<(SocketAddr, bool, bool)> {
        let k = self.peers.iter().position(|p| p.id == *peer)?;
        if let Some(i) = self.peers[k].init.as_mut() {
            i.resends += 1;
            if i.resends >= 2 {
                i.ends_at = Some(now_ms + k5p::initiator::GIVE_UP_MS - k5p::initiator::RESEND_2_MS);
            }
        }
        self.pm.next_init_turn(peer);
        let to = self.target_now(peer, now_ms)?;
        self.note_target(peer, to, now_ms)
            .map(|(small, moved)| (to, small, moved))
    }

    /// The path manager's handshake target ([`Paths::pick_target`]): a granted relayed
    /// path, unless the direct address has a live direct path; the direct address when no
    /// relayed path is granted.
    fn granted_target(&mut self, peer: &[u8; 16], now_ms: u64) -> Option<SocketAddr> {
        let t = self.pm.init_targets(peer, now_ms);
        let relayed = t.relayed.and_then(|r| self.granted(r));
        self.pick_target(peer, t.direct.first().map(|(_, a)| *a), relayed)
    }

    /// The name a granted relayed path is sent under.
    fn granted(&self, relay: RelayId) -> Option<SocketAddr> {
        self.relays.iter().find(|r| r.id == relay).map(|r| r.send)
    }

    #[cfg(feature = "dev-static-peers")]
    fn relay_target(&self, relay: RelayId) -> Option<SocketAddr> {
        self.granted(relay).or_else(|| {
            self.peers
                .iter()
                .find(|p| p.relay == relay)
                .and_then(|p| p.candidates.first().copied())
        })
    }

    /// Where a relayed path goes: the name it is sent under (the data loop wraps it).
    #[cfg(not(feature = "dev-static-peers"))]
    fn relay_target(&self, relay: RelayId) -> Option<SocketAddr> {
        self.granted(relay)
    }

    /// A session with the peer became Established. On a normal session the stand-in list
    /// is taken (module documentation): a path to each address exists, in Probing, until
    /// a probe validates it.
    #[allow(clippy::too_many_arguments)]
    pub fn session_up(
        &mut self,
        peer: [u8; 16],
        session: u32,
        kind: SessionKind,
        lanes: u8,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        self.handle(
            Input::SessionUp {
                peer,
                session,
                kind,
                lanes,
            },
            now_ms,
            sealer,
            out,
        );
        // Paths §9: the handshake is done; the next one ranks anew.
        if kind.is_normal()
            && let Some(e) = self.entry_mut(&peer)
        {
            e.init = None;
        }
        #[cfg(feature = "dev-static-peers")]
        self.take_standin_list(peer, session, kind, lanes, now_ms, sealer, out);
    }

    /// Paths §1 cause 3: the initiator accepted a RESP from `from` on `local` for
    /// `session`, which is Established ([`Input::RespFrom`]; the path manager ignores it
    /// unless the INIT was sent there).
    #[allow(clippy::too_many_arguments)]
    pub fn resp_from(
        &mut self,
        peer: [u8; 16],
        session: u32,
        local: LocalId,
        from: SocketAddr,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        self.handle(
            Input::RespFrom {
                peer,
                session,
                local,
                from: addr_of(from),
            },
            now_ms,
            sealer,
            out,
        );
    }

    /// On a normal session, the static peer's addresses are taken as its candidate list
    /// (module documentation).
    #[cfg(feature = "dev-static-peers")]
    #[allow(clippy::too_many_arguments)]
    fn take_standin_list(
        &mut self,
        peer: [u8; 16],
        session: u32,
        kind: SessionKind,
        lanes: u8,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        let Some(e) = self.entry(&peer) else {
            return;
        };
        if !kind.is_normal() {
            return;
        }
        // Lane `l` of a static peer listens at its first port plus `l` (the convention of
        // the static file: lane sockets on consecutive ports).
        let records: Vec<Record> = e
            .candidates
            .iter()
            .flat_map(|a| {
                (0..lanes.max(1)).map(move |l| Record {
                    kind: wire::CandKind::Host.byte(),
                    lane: l,
                    addr: addr_of(SocketAddr::new(a.ip(), a.port().wrapping_add(u16::from(l)))),
                })
            })
            .take(k5net_path::PAIR_DIRECT_MAX)
            .collect();
        let body = Cand {
            generation: 1,
            records,
        }
        .to_bytes()
        .expect("at most 32 records");
        let before = out.len();
        self.handle(
            Input::Control {
                peer,
                session,
                ctype: wire::CTYPE_CAND,
                body: &body,
            },
            now_ms,
            sealer,
            out,
        );
        // That stand-in list needs no acknowledgement: nothing was received.
        let mut k = before;
        while k < out.len() {
            if matches!(&out[k], Wire::Control { ctype, .. } if *ctype == wire::CTYPE_CAND_ACK) {
                out.remove(k);
            } else {
                k += 1;
            }
        }
    }

    /// A control-only session became normal (K5P draft 69, `Event::Promoted`): its
    /// limited table taken into the pair table, and a normal session's becoming
    /// Established for §7.1's list (paths drafts 19 and 21).
    pub fn session_promoted(
        &mut self,
        peer: [u8; 16],
        session: u32,
        lanes: u8,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        self.handle(
            Input::SessionPromoted {
                peer,
                session,
                lanes,
            },
            now_ms,
            sealer,
            out,
        );
    }

    /// A session's keys were erased.
    pub fn session_down(
        &mut self,
        peer: [u8; 16],
        session: u32,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        self.handle(Input::SessionDown { peer, session }, now_ms, sealer, out);
    }

    /// The control plane's leases for `peer`: data on direct paths, on relayed paths.
    pub fn lease(
        &mut self,
        peer: [u8; 16],
        direct: bool,
        relayed: bool,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        self.handle(
            Input::Lease {
                peer,
                direct,
                relayed,
            },
            now_ms,
            sealer,
            out,
        );
    }

    /// Whether an IP packet from `peer` that arrived at `local` from `from` may be
    /// delivered: the lease of that kind of path holds (`PathManager::data_in`). `from` is
    /// a relayed source's name for a packet that came in an envelope (relay §5): it then
    /// arrived on that relayed path and the relayed lease decides; otherwise direct
    /// (paths §5, PN55: every packet that did not come in an envelope, whether or not the
    /// table holds a path for `from`).
    pub fn data_in(&self, peer: &[u8; 16], local: LocalId, from: SocketAddr) -> bool {
        self.pm.data_in(peer, &self.via_of(local, from))
    }

    /// Whether `name` is the name a relayed path the table holds is received under (relay
    /// §5): an envelope's inner packet is given to k5-p only if it is (the daemon's
    /// fail-closed guard), so a name the table does not hold is never taken for a direct
    /// path's address by `via_of`.
    pub fn holds_relayed(&self, name: SocketAddr) -> bool {
        is_relay_name(&name) && self.relay_in(name).is_some()
    }

    /// A hub's source check (Relay §4 step 3): `from` (a path address) is the remote
    /// address of a Validated or Suspect direct path of `peer`'s pair table, any lane.
    pub fn validated_source(&self, peer: &[u8; 16], from: SocketAddr) -> bool {
        self.pm.validated_source(peer, addr_of(from))
    }

    /// The size a hub has confirmed on its path toward `peer` (Relay §5), `None` if it
    /// has no Validated or Suspect path to it.
    pub fn confirmed_size(&self, peer: &[u8; 16]) -> Option<usize> {
        self.pm.confirmed_size(peer)
    }

    /// Where a hub sends a datagram it forwards to `peer` on `lane` (Relay §4 step 6),
    /// and during failover the second path it also goes on; "don't fragment" clear when
    /// `fragment` (longer than the path's confirmed size). `None` if the hub has no
    /// Validated or Suspect path to `peer`.
    pub fn forward_route(
        &mut self,
        peer: &[u8; 16],
        lane: u8,
        fragment: bool,
        now_ms: u64,
    ) -> Option<(Out, Option<Out>)> {
        let r = self.pm.forward_route(peer, lane, now_ms)?;
        let df = if fragment { Df::Clear } else { Df::Set };
        let of = |s: &k5net_path::Send| {
            let Via::Direct { remote, .. } = s.via else {
                // A hub's paths to its members are direct.
                return None;
            };
            Some(Out {
                to: socket_of(remote),
                df,
                path: s.path,
                relayed: false,
                socket_lane: s.socket_lane,
            })
        };
        let primary = of(&r.primary)?;
        Some((primary, r.duplicate.as_ref().and_then(of)))
    }

    /// The leases of `peer` (direct, relayed).
    pub fn leases(&self, peer: &[u8; 16]) -> (bool, bool) {
        self.pm.leases(peer)
    }

    /// The control plane's `admit(peer)`: no erases the peer's paths.
    pub fn admit(
        &mut self,
        peer: [u8; 16],
        yes: bool,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        self.handle(Input::Admit { peer, yes }, now_ms, sealer, out);
    }

    /// A suspension against this machine itself is in force, or no longer (K5P §2): the
    /// lists it sends its hubs are a limited session's while it is (§7.1).
    pub fn suspended(
        &mut self,
        on: bool,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        self.handle(Input::Suspended(on), now_ms, sealer, out);
    }

    /// The hint the path manager holds for `peer`, and its age at `now_ms` (§9).
    pub fn hint(&self, peer: &[u8; 16], now_ms: u64) -> Option<(k5net_path::Hint, u64)> {
        self.pm.hint(peer, now_ms)
    }

    /// A peer left the roster: everything of it is erased, its hint too. Its entry here
    /// stays, with no current path, so the names given to relayed paths stay unique.
    pub fn peer_gone(
        &mut self,
        peer: [u8; 16],
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        if let Some(e) = self.entry_mut(&peer) {
            e.current = None;
        }
        self.handle(Input::PeerGone { peer }, now_ms, sealer, out);
    }

    /// A packet K5P authenticated, at local address `local` from `from` (a path address),
    /// on `session` and `lane`, `len` bytes. An IP packet, an empty packet or another
    /// layer's control frame is recorded without allocating; a probe or this file's frame
    /// is acted on.
    #[allow(clippy::too_many_arguments)]
    pub fn received(
        &mut self,
        peer: [u8; 16],
        local: LocalId,
        from: SocketAddr,
        session: u32,
        lane: u8,
        len: usize,
        what: Received<'_>,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        let via = self.via_of(local, from);
        let carried = match what {
            Received::Probe(plaintext) => {
                self.stats.probes_received += 1;
                self.handle(
                    Input::Probe {
                        peer,
                        session,
                        lane,
                        via,
                        len,
                        plaintext,
                    },
                    now_ms,
                    sealer,
                    out,
                );
                return;
            }
            Received::Ip => Carried::Ip,
            Received::Control | Received::Paths(..) => Carried::Control,
            Received::Empty => Carried::Empty,
        };
        #[cfg(feature = "dev-static-peers")]
        if let Some(r) = self.rec.as_mut() {
            r.packet(&peer, session, &via, now_ms);
        }
        if self
            .pm
            .packet(peer, session, lane, via, len, carried, now_ms)
        {
            self.dirty = true;
        }
        let Received::Paths(ctype, body) = what else {
            return;
        };
        self.frame(peer, session, ctype, body, now_ms, sealer, out);
    }

    /// `n` IP packets that authenticated on one path at once, `bytes` in all: what `n`
    /// calls of [`received`](Self::received) with `Received::Ip` record (the path alive,
    /// the session's traffic, the counts for the reports), in one
    /// (`PathManager::packets`). The data loop records a batch's packets of one path so.
    #[allow(clippy::too_many_arguments)]
    pub fn received_ip(
        &mut self,
        peer: [u8; 16],
        local: LocalId,
        from: SocketAddr,
        session: u32,
        lane: u8,
        n: u64,
        bytes: u64,
        now_ms: u64,
    ) {
        let via = self.via_of(local, from);
        #[cfg(feature = "dev-static-peers")]
        if let Some(r) = self.rec.as_mut() {
            r.packet(&peer, session, &via, now_ms);
        }
        if self
            .pm
            .packets(peer, session, lane, via, n, bytes, Carried::Ip, now_ms)
        {
            self.dirty = true;
        }
    }

    /// One of this file's control messages (`ctype` `0x30`-`0x37`) arrived whole on
    /// `session`, acted on without counting a packet: its segments were each told as they
    /// authenticated (`Output::heard`), so the last one isn't counted twice.
    #[allow(clippy::too_many_arguments)]
    pub fn frame(
        &mut self,
        peer: [u8; 16],
        session: u32,
        ctype: u8,
        body: &[u8],
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        #[cfg(feature = "dev-static-peers")]
        if ctype == wire::CTYPE_CAND {
            // The static file is the list: acknowledged, not applied.
            self.stats.cand_static += 1;
            if let Ok(c) = Cand::parse(body) {
                out.push(Wire::Control {
                    peer,
                    session,
                    ctype: wire::CTYPE_CAND_ACK,
                    body: wire::cand_ack(c.generation).to_vec(),
                });
            }
            return;
        }
        self.handle(
            Input::Control {
                peer,
                session,
                ctype,
                body,
            },
            now_ms,
            sealer,
            out,
        );
    }

    fn out_of(&self, s: &k5net_path::Send, len: usize) -> Option<Out> {
        let (to, relayed) = match s.via {
            Via::Direct { remote, .. } => (socket_of(remote), false),
            Via::Relayed(r) => (self.relay_target(r)?, true),
        };
        Some(Out {
            to,
            df: df_of(s.df(len)),
            path: s.path,
            relayed,
            socket_lane: s.socket_lane,
        })
    }

    /// Where an IP packet on `lane` whose transport packet is `len` bytes goes now (a lane
    /// with no Validated path of its own goes on lane 0's, from lane 0's socket: §5), and
    /// with what
    /// "don't fragment"; the second is a duplicate during failover (§5). `Err` if no
    /// Validated path may carry it. The call counts as traffic even when refused (§6: it
    /// is what starts the probing at a pair's first contact). Allocates nothing unless the
    /// path manager has something to send.
    #[allow(clippy::too_many_arguments)]
    pub fn route_ip(
        &mut self,
        peer: &[u8; 16],
        lane: u8,
        len: usize,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) -> Result<(Out, Option<Out>), Refused> {
        let had = self.pm.traffic(peer, now_ms);
        let r = self
            .pm
            .send_data(peer, lane, len, now_ms, &mut self.rng, &mut self.actions);
        #[cfg(feature = "dev-static-peers")]
        if let Some(rec) = self.rec.as_mut() {
            rec.ipout(peer, &r, now_ms);
        }
        if !had || !self.actions.is_empty() {
            self.dirty = true;
            self.drain(now_ms, sealer, out);
        }
        let r = r?;
        let primary = self.out_of(&r.primary, len).ok_or(Refused::Unknown)?;
        let dup = r.duplicate.as_ref().and_then(|d| self.out_of(d, len));
        if let Some(e) = self.entry_mut(peer)
            && e.current != Some(primary.path)
        {
            e.current = Some(primary.path);
            self.stats.path_changes += 1;
        }
        Ok((primary, dup))
    }

    /// Where a control frame or an empty packet of `session` goes now, and during
    /// failover the second path it also goes on (§5). A direct path silent for 30 seconds
    /// gets a request first and goes Suspect (§4, d9); the request is among what this
    /// puts in `out`. `None` if no path of that session's table may carry it: the path
    /// manager is told a frame waits (§3), which starts its probing, and the caller keeps
    /// the frame waiting for a path, at most `HOLD_MS`, and then drops it. Nothing sends
    /// a dropped frame again but its sender's own rule (see
    /// [`PathStats::control_no_path`]): most control frames are sent once.
    pub fn route_control(
        &mut self,
        peer: &[u8; 16],
        session: u32,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) -> Option<(Out, Option<Out>)> {
        match self.route_ready(peer, session, now_ms, sealer, out) {
            Some(o) => Some(o),
            None => {
                self.stats.control_no_path += 1;
                self.handle(
                    Input::ControlWaiting {
                        peer: *peer,
                        session,
                    },
                    now_ms,
                    sealer,
                    out,
                );
                None
            }
        }
    }

    /// Where a control frame of `session` would go now, as
    /// [`route_control`](Self::route_control), without telling the path manager anything
    /// when nowhere (for a frame that already waits).
    pub fn route_ready(
        &mut self,
        peer: &[u8; 16],
        session: u32,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) -> Option<(Out, Option<Out>)> {
        let r = self.pm.send_control(
            peer,
            session,
            Sending::Control,
            now_ms,
            &mut self.rng,
            &mut self.actions,
        );
        if !self.actions.is_empty() {
            self.dirty = true;
            self.drain(now_ms, sealer, out);
        }
        let r = r.ok()?;
        #[cfg(feature = "dev-static-peers")]
        if let Some(rec) = self.rec.as_mut() {
            rec.control(peer, session, &r, now_ms);
        }
        let primary = self
            .out_of(&r.primary, 0)
            .map(|o| Out { df: Df::Set, ..o })?;
        let dup = r
            .duplicate
            .as_ref()
            .and_then(|d| self.out_of(d, 0))
            .map(|o| Out { df: Df::Set, ..o });
        Some((primary, dup))
    }

    /// K5P's `small_path` mark for the peer as the path manager last set it, if it did.
    pub fn small_path(&self, peer: &[u8; 16]) -> Option<bool> {
        self.entry(peer).and_then(|e| e.small.map(|(s, _, _)| s))
    }

    /// The path data to the peer last went on.
    pub fn current(&self, peer: &[u8; 16]) -> Option<PathId> {
        self.entry(peer).and_then(|e| e.current)
    }

    /// The largest inner packet the path in use carries (§8): what the loop's "too big"
    /// rule uses. `None` with no path in use.
    pub fn inner_max(&self, peer: &[u8; 16]) -> Option<usize> {
        self.pm.inner_max(peer, 0)
    }

    /// The same for K5P lane `lane`: the size of that lane's path in use (lane 0's while
    /// it has none). Lanes' paths can confirm different sizes (§8: each path its own).
    pub fn inner_max_on(&self, peer: &[u8; 16], lane: u8) -> Option<usize> {
        self.pm.inner_max(peer, lane)
    }

    /// The earliest instant something is due. Kept between calls, and asked of the path
    /// manager again only after something that may have moved it earlier.
    pub fn next_deadline(&mut self, now_ms: u64) -> Option<u64> {
        if self.dirty {
            self.deadline = self.pm.next_deadline(now_ms);
            self.dirty = false;
        }
        let refresh = self
            .peers
            .iter()
            .filter_map(|e| match e.small {
                Some((true, at, _)) => Some(at + SMALL_PATH_REFRESH_MS),
                _ => None,
            })
            .min();
        let refresh = match (
            refresh,
            self.peers
                .iter()
                .filter_map(|e| e.init.and_then(|i| i.ends_at))
                .min(),
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        match (self.deadline, refresh) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Runs what is due.
    pub fn tick(&mut self, now_ms: u64, sealer: &mut dyn ProbeSealer, out: &mut Vec<Wire>) {
        #[cfg(feature = "dev-static-peers")]
        if let Some(r) = self.rec.as_mut() {
            r.tick(now_ms);
        }
        self.pm.tick(now_ms, &mut self.rng, &mut self.actions);
        self.dirty = true;
        self.drain(now_ms, sealer, out);
        self.check_targets(now_ms, out);
        for e in &mut self.peers {
            if let Some((true, at, addr)) = e.small
                && now_ms >= at + SMALL_PATH_REFRESH_MS
            {
                e.small = Some((true, now_ms, addr));
                self.stats.small_path_refreshed += 1;
                out.push(Wire::SmallPath {
                    peer: e.id,
                    addr,
                    small: true,
                });
            }
        }
    }

    fn handle(
        &mut self,
        input: Input<'_>,
        now_ms: u64,
        sealer: &mut dyn ProbeSealer,
        out: &mut Vec<Wire>,
    ) {
        #[cfg(feature = "dev-static-peers")]
        if let Some(r) = self.rec.as_mut() {
            r.input(&input, now_ms);
        }
        self.pm
            .handle(input, now_ms, &mut self.rng, &mut self.actions);
        self.dirty = true;
        self.drain(now_ms, sealer, out);
    }

    fn drain(&mut self, now_ms: u64, sealer: &mut dyn ProbeSealer, out: &mut Vec<Wire>) {
        let mut actions = std::mem::take(&mut self.actions);
        for a in actions.drain(..) {
            match a {
                Action::SendProbe {
                    peer,
                    session,
                    lane,
                    via,
                    socket_lane,
                    df,
                    probe,
                } => {
                    let to = match via {
                        Via::Direct { remote, .. } => Some(socket_of(remote)),
                        Via::Relayed(r) => self.relay_target(r),
                    };
                    let Some(to) = to else { continue };
                    let Some(n) = probe.encode(&mut self.scratch) else {
                        continue;
                    };
                    match sealer.seal_probe(&peer, session, lane, &self.scratch[..n], now_ms) {
                        Some(bytes) => {
                            #[cfg(feature = "dev-static-peers")]
                            if let Some(r) = self.rec.as_mut() {
                                r.probe_out(&peer, session, &via, &probe, now_ms);
                            }
                            self.stats.probes_sent += 1;
                            out.push(Wire::Datagram {
                                peer,
                                session,
                                lane: socket_lane,
                                to,
                                df: df_of(df),
                                bytes,
                            });
                        }
                        None => self.stats.probes_unsealed += 1,
                    }
                }
                Action::SendControl {
                    peer,
                    session,
                    ctype,
                    body,
                } => {
                    #[cfg(feature = "dev-static-peers")]
                    if let Some(r) = self.rec.as_mut() {
                        r.control_out(&peer, session, ctype, &body);
                    }
                    out.push(Wire::Control {
                        peer,
                        session,
                        ctype,
                        body,
                    });
                }
                Action::SmallPath { peer, small, addr } => {
                    let a = socket_of(addr);
                    if let Some(e) = self.entry_mut(&peer) {
                        e.small = Some((small, now_ms, a));
                        e.small_addrs.retain(|x| *x != a);
                        if small {
                            e.small_addrs.push(a);
                        }
                    }
                    out.push(Wire::SmallPath {
                        peer,
                        addr: a,
                        small,
                    });
                }
                Action::Delivery {
                    peer,
                    path,
                    rx_packets,
                    rx_rate,
                    srtt_us,
                } => out.push(Wire::Delivery {
                    peer,
                    path,
                    rx_packets,
                    rx_rate,
                    srtt_us,
                }),
                Action::LaneRecord {
                    peer,
                    session,
                    lane,
                    settled,
                    count,
                } => out.push(Wire::LaneRecord {
                    peer,
                    session,
                    lane,
                    settled,
                    count,
                }),
                // The key store is the daemon's (`Wire::Hint`, job 72: paths §9).
                Action::WriteHint { peer, hint } => {
                    #[cfg(feature = "dev-static-peers")]
                    if let Some(r) = self.rec.as_mut() {
                        r.hint(&peer, Some(&hint.addr), now_ms);
                    }
                    out.push(Wire::Hint {
                        peer,
                        hint: Some(hint),
                    });
                }
                Action::EraseHint { peer } => {
                    #[cfg(feature = "dev-static-peers")]
                    if let Some(r) = self.rec.as_mut() {
                        r.hint(&peer, None, now_ms);
                    }
                    out.push(Wire::Hint { peer, hint: None });
                }
            }
        }
        self.actions = actions;
    }
}

/// Reads a probe's plaintext, for the loop's counters: whether it parses.
pub fn is_probe(plaintext: &[u8]) -> bool {
    Probe::parse(plaintext).is_ok()
}
