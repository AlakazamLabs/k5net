//! The data loop (Linux and macOS): TUN to K5P to UDP, and back, with the path manager
//! choosing where every packet goes, on one lane or several.
//!
//! **Lanes**. A [`Dataplane`] is one lane: its TUN queue, its sockets (one per
//! address family, on its own port), its batches and its senders, run by one thread.
//! Lane 0 is made by [`Dataplane::new`]; more by [`Dataplane::add_lane`], up to
//! [`Settings::lanes`] (8 at most), each on a thread of its own and, on Linux, a queue of
//! the same `IFF_MULTI_QUEUE` TUN (the kernel keeps a flow on one queue, so a flow's
//! packets stay on one lane, in order). The lanes share what K5P and the path rules keep
//! per machine (the endpoint's sessions, the path manager, the peers' hold queues),
//! behind one lock that a lane takes once for each batch it opens and once for each batch
//! it routes, never per packet.
//!
//! **The cipher runs outside that lock** (`k5p::handle`). Each lane seals
//! through its own sending handle of the peer's session (`TxLane`) and opens through its
//! own receiving handles (`RxLane`), each guard taken once a batch: under the shared lock
//! a batch is only routed (and, coming in, recorded by the path manager, once for each
//! run of one path's packets); the sealing of its packets runs after the lock is let go,
//! and the opening and the checks of what was opened (the inner source, RFC 6040) before
//! it is taken, on the lane's thread, so lanes seal and open at once. What a handle does not
//! seal or open goes through the endpoint under the lock, as before: a probe, a control
//! frame, an empty packet, a packet of a session that carries no data, a packet the path
//! manager copies to a second path (failover), and whatever a handle gives back (its
//! session replaced or erased, or its lane at the last phase of K5P §7: the endpoint then
//! seals, holds or refuses it, and starts the handshake it needs). A lane asks the
//! endpoint for new handles when a session of the peer is Established or erased, and drops
//! one that answers `Gone`. The endpoint's timers run at least every [`TICK_MS`] while
//! handles are in use (handle contract 1).
//!
//! **Elephant splitting** ([`Settings::helpers`], [`elephant`]): a lane
//! with helper threads that finds one flow filling its batches, batch after batch, has
//! the helpers seal most of each batch from blocks of counters, beside its own thread.
//!
//! **Lanes per peer**. A pair's lanes are agreed from the
//! two machines' own lane counts ([`Settings::lanes`]): each offers and agrees to its own
//! count in every handshake, so a session agrees the smaller, whatever path the handshake
//! was made over, and the count changes only when a machine's configuration does. A
//! session's lanes are what it agreed (`Event::Established`).
//! A packet read on lane `l` is sealed on K5P lane `l` when the session agreed that many
//! lanes, else on lane `l mod n`, and sent where the path manager routes that
//! lane: from the lane's own socket on its own Validated path, or from lane 0's socket on
//! lane 0's path when the lane has none of its own (`spec/k5p-paths-v1.md` §5). Each lane
//! validates its own paths with its own probes. A lane quiet for a minute gives back most
//! of its packet buffers, and takes them again at its next packet.
//!
//! One thread runs one lane. Each pass ([`Dataplane::poll`]):
//!
//! 1. **Timers.** When the protocol's next deadline has come, [`Endpoint::tick`] runs: the
//!    handshake's resends, keepalives, `REKEY_AFTER`, `REJECT_AFTER`, the erasure of a
//!    previous key, the pair-key exchange. When the path manager's has come, it runs:
//!    probes, measurement, keepalives through NATs, reports, `CAND` resends, MTU probes.
//!    Whichever lane comes first runs them; what they send goes out of the lane whose
//!    socket the path names (each lane's outbox, sent at the end of its pass; a lane that
//!    fills another's wakes it).
//! 2. **Network events** (the lane that watches them, lane 0). The event socket
//!    ([`Dataplane::watch_network`]) is read: an address or link that changed becomes the
//!    path manager's `Locals` event (`spec/k5p-paths-v1.md` §9), and a read that lost
//!    messages reads every link and address again (`Monitor::resync`). The tunnel's own
//!    interface is filtered out.
//! 3. **In.** One batch of datagrams from each of the lane's sockets (UDP GRO, or
//!    `recvmmsg`); each goes to [`Endpoint::datagram_in_place`], which runs the
//!    handshake, the gate and the key update and opens transport packets where they lie.
//!    Every packet that authenticated is told to the path manager with the address it
//!    came from (§4: it marks the path alive; §7.3: it is counted for the reports);
//!    probes and the path manager's frames are acted on. An IP packet is checked against
//!    the peer's inner addresses, its ECN field set from the outer header by RFC 6040,
//!    and the batch coalesced and written to the lane's TUN queue.
//! 4. **Out.** One batch read from the lane's TUN queue (TSO and USO super-packets
//!    split). Each inner packet goes to its peer's sender on this lane
//!    (`k5-net-traffic`): latency flows ahead of bulk, round robin among themselves, small
//!    bulk queues, the pacer only on evidence. The trains it gives are routed by the path
//!    manager ([`Paths::route_ip`]: only a Validated path, §3; a duplicate on the next path
//!    while the path in use is Suspect, §5), sealed in place in that order, and sent with
//!    UDP GSO in that order (`TxBatch::set_order`), each with its path's "don't fragment"
//!    (§8) and its inner ECN field in the outer header. A packet with no session, or no
//!    Validated path, yet is held (at most 32 for 2 seconds, `spec/k5p-v1.md` §8.5) while
//!    the handshake and the first probes run, and sent when they end: by the lane that
//!    read it, before anything that lane reads after it (`Hold`).
//!
//!    With [`Settings::drain`] the read goes on while packets wait: the batch keeps what
//!    is queued or not yet sent ([`TxBatch::retain`]) and reads into the free slots
//!    behind it, so the backlog sits in the senders' queues (latency first, stale bulk
//!    dropped from the head, at most half the slots sealed a pass while the TUN has a backlog, only latency while the
//!    socket is full) rather than in the kernel's queue in front of the TUN.
//!
//!    **A full socket** (a send left packets unsent) is waited on for writing
//!    (`POLLOUT`): the pass that finds it full again is not busy, so the loop sleeps in
//!    poll(2) until the socket takes more, rather than trying again at once (perf round
//!    2: 643k to 1.4M passes and a whole core under a 2 Gb/s bottleneck).
//!
//! **The clock** is the caller's: every call takes `now_ms`, a monotonic count of
//! milliseconds, and k5-p reads no clock. [`Dataplane::run`] reads one; tests hand over
//! their own.
//!
//! **Allocation.** The loop's own buffers are all made with its lane (and its helper
//! threads, which then allocate nothing a batch: `k5net_io::lend`). k5-p seals and
//! opens each packet in the loop's buffer, through a handle or the endpoint; the path manager records each packet in and
//! routes each packet out without allocating, and its deadline is kept between passes;
//! the senders' queues are fixed rings; the outboxes keep their storage. So in steady
//! state a pass allocates nothing at all, on every lane (`tests/dataplane_alloc.rs`).
//! What still allocates is off the steady path: a handshake, a timer that fires, a probe
//! or a control frame, a network event, a packet sent on its own (held, a fragment, a
//! failover duplicate), and a quiet lane taking its buffers back.

use std::collections::HashMap;
use std::io::{self, IoSlice};
use std::net::UdpSocket;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Deref;
use std::os::fd::{AsFd, BorrowedFd};
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

// The platform seam: the sockets, poll(2), the event socket and routes of each, behind
// one interface. On macOS the TUN is a utun (`k5net_io::macos::Utun`), packet at a time:
// give it `Utun::gro()` here.
use k5net_io::lend::Helpers;
#[cfg(target_os = "linux")]
use k5net_io::linux::{Buffers, Monitor, Udp, UdpOptions, UdpStats, prefix_lengths, wait_ready};
#[cfg(target_os = "macos")]
use k5net_io::macos::{Buffers, Monitor, Udp, UdpOptions, UdpStats, prefix_lengths, wait_ready};
use k5net_io::route::{Change, Changes, LinkKind, Prefix, Snapshot};
use k5net_io::{
    Coalescer, Df, GroConfig, Layout, PacketSink, PacketSource, RxBatch, TxBatch, ip, write_packets,
};
use k5net_path::wire::{CTYPE_REPORT, LaneRecord, REPORT_LANES_MAX};
use k5net_path::{IfaceKind, Local, LocalId, PathId, SessionKind};
use k5net_relay::frames::Frame as RelayFrame;
use k5net_relay::hub::{HubView, Ticket};
use k5net_relay::member::{Change as RelayChange, MemberView};
use k5net_traffic::{Decap, EcnCounts, Interval, Pick, Traffic, Verdict, decapsulate, outer_tos};
use k5p::endpoint::{
    Config, ControlOut, Datagram, Endpoint, Entropy, Event, Identity, IpOut, Member, Output,
    Refused, To,
};
use k5p::exchange::{KeyStore, StoredKey};
use k5p::gate::RealGate;
use k5p::handle::{Opened, RxLane, TxLane};
use k5p::responder::Source;
use k5p::session::{Kind, Slot};
use k5p::wire::{Class, PacketType, Suites, Transport};
use k5p_crypto::{Choice, KEM_EK_LEN, Selected, Zeroizing};

use crate::Peer;
use crate::elephant::{self, Outcome, Run, Watch};
use crate::inner::{self, RateLimit, TooBig};
use crate::keyfile::{NodeKey, PairKeys};
use crate::lanerec::{self, Clocks, Ledgers, Mark};
use crate::paths::{self, PathStats, Paths, ProbeSealer, Received, Wire};
use crate::policy::engine::{Engine as PolicyEngine, Verdict as PolicyVerdict};
use crate::policy::form::Dir as PolicyDir;
use crate::random::OsRandom;
use crate::trace::{Queue, TraceRing};

/// The most packets held for a peer while its handshake runs (`spec/k5p-v1.md` §8.5).
pub const HOLD_PACKETS: usize = 32;
/// How long a held packet waits.
pub const HOLD_MS: u64 = 2_000;

/// A peer's lease bits (`PeerState::leases`): data may come in on direct paths.
const LEASE_DIRECT: u8 = 1;
/// Data may come in on relayed paths.
const LEASE_RELAYED: u8 = 2;
/// The K5P header before an inner packet in its slot, and the tag after it.
const HEAD: usize = 16;
/// `HEAD`'s `ctype` (control §4.1).
const HEAD_CTYPE: u8 = 0x10;
const TAG: usize = 16;
/// The room at the start of each slot for a relay envelope's header (relay §1: 10 bytes),
/// written in front of a sealed packet (`TxBatch::set_prefix`), so relayed data is sent
/// from the batch as direct data is. A cache line, added to the slot: the K5P packet keeps
/// its alignment, and what a slot holds of an inner packet is what it was.
const ENVELOPE_ROOM: usize = 64;
/// The most fragments one inner packet is cut into: 65535 bytes in 1280-byte fragments.
const MAX_FRAGMENTS: usize = 64;
/// The event socket is read at most this often when nothing woke the loop for it.
const NET_READ_MS: u64 = 10;
/// The most receive batches a socket gives one pass of the loop, which reads each socket
/// until it is empty, up to this.
pub const RECV_ROUNDS: usize = 8;
/// The most control frames kept waiting for a path (§3).
const CTL_WAIT_MAX: usize = 16;
/// Lane `l`'s IPv4 and IPv6 sockets' own addresses have local ids `1 + 2l` and `2 + 2l`
/// (`Core::socket_id`); interface addresses of a socket bound to the unspecified address
/// start at `IFACE_ID_BASE`.
const IFACE_ID_BASE: u16 = 64;
/// The most lanes a pair may use.
pub const MAX_LANES: u8 = 8;
/// A lane with no traffic for this long gives back most of its buffers.
pub const LANE_QUIET_MS: u64 = 60_000;
/// How long a lane leaves its TUN alone after a read of it failed with an error other
/// than would-block ([`Stats::tun_read_failed`]): it is neither read nor waited on
/// meanwhile, so a device that stays readable and gives no packet (a utun whose read
/// side has ended, macOS 26) can't make the loop spin; then it is read again.
pub const TUN_REST_MS: u64 = 1_000;
/// How many failed reads of the TUN in a row (a read of 0 bytes, its read side ended, or
/// any other error but would-block), each followed by its rest, make the lane ask for a
/// fresh device (`PacketSource::reopen`): 3, so about 3 s.
pub const TUN_REOPEN_AFTER: u32 = 3;
/// The least time between two reopens of a lane's TUN.
pub const TUN_REOPEN_MIN_MS: u64 = 30_000;
/// While a lane handle is in use, the endpoint's timer call runs at least this often
/// (`k5p::handle`, contract 1): the timers of K5P §5 and the failed-tag limit of §7 are
/// decided there from what the handles did.
pub const TICK_MS: u64 = 100;

/// How often the join entries are swept for one whose last session is gone
/// (`Core::sweep_join_entries`).
pub const JOIN_SWEEP_MS: u64 = 1_000;
/// The receiving handles a lane keeps (one per session and K5P lane it hears on); a new
/// one past this replaces the oldest.
const RX_HANDLES: usize = 32;
/// A lane counts as sending, for the share of the send buffer ([`SendShare`]), until it
/// has read nothing from its TUN for this long.
pub const SHARE_IDLE_MS: u64 = 200;
/// How often a lane looks at how many lanes send, and sets its sockets' send buffers to
/// its share if that changed.
const SHARE_CHECK_MS: u64 = 50;
/// The smallest send buffer (as the kernel counts it) a lane's share goes down to.
pub const SHARE_FLOOR: usize = 32 << 10;
/// The fewest slots a lane's share of the bound on its queues goes down to
/// ([`Settings::bulk_share`]).
pub const BULK_SHARE_FLOOR: usize = 64;
/// A standing want for a peer (K5P §9.1, draft 41) is withdrawn when nothing has been
/// held for it this long: the loop has nothing for it any more.
pub const WANT_IDLE_MS: u64 = 60_000;
/// After a sending handle answers `Gone` with no session event since, the lane seals
/// through the endpoint for this long before it asks for a handle again.
const TX_HANDLE_RETRY_MS: u64 = 1_000;

/// The pair keys `key` holds for `peer` (read from its file), as K5P's store: each one a
/// key read from disk (`StoredKey::loaded`: no age, so the first session refreshes it,
/// K5P §8.4). Empty for a peer with none: its first session is restricted (§8.5).
pub fn stored_of<P: k5p_crypto::Provider>(p: &P, key: &NodeKey, peer: &[u8; 16]) -> KeyStore {
    let Some(k) = key.pair(peer) else {
        return KeyStore::default();
    };
    let loaded = |s: &Zeroizing<[u8; 32]>| StoredKey::loaded(p, Zeroizing::new(**s));
    KeyStore::new(
        k.current.as_ref().map(loaded),
        k.previous.as_ref().map(loaded),
    )
}

/// Where a new entry's paths start (`Core::add_entry`).
enum Candidates {
    /// A static peer's addresses: each must have a socket of its family.
    Static(Vec<SocketAddr>),
    /// A roster peer's: a hub's addresses, or none.
    Roster {
        /// It is a hub.
        hub: bool,
        /// Its addresses.
        addrs: Vec<SocketAddr>,
        /// The hint the key store kept for it, with its age (paths §9).
        hint: Option<(k5net_path::Hint, u64)>,
    },
}

/// A hub's roster addresses as socket addresses (an all-zero one is none).
fn hub_addrs(h: Option<&crate::node::HubAddr>) -> Vec<SocketAddr> {
    let Some(h) = h else {
        return Vec::new();
    };
    let mut v = Vec::new();
    if h.addr4 != [0; 4] {
        v.push(SocketAddr::from((h.addr4, h.port4)));
    }
    if h.addr6 != [0; 16] {
        v.push(SocketAddr::from((h.addr6, h.port6)));
    }
    v
}

/// The slot size of a lane whose largest path size is `ceiling`: 2 KB for an ordinary
/// path, else the ceiling rounded up to a whole KB (a jumbo LAN path).
pub fn slot_for(ceiling: usize) -> usize {
    ceiling.next_multiple_of(1024).max(2048)
}

/// Whether this CPU has hardware AES and carry-less multiplication (control §3.3): AES-NI
/// and PCLMULQDQ on x86-64, the AES and PMULL instructions on ARMv8. A machine with them
/// lists suite 1 (AES-256-GCM) beside suite 2 in its record
/// ([`crate::node::suites_written`]). Measured on the benchmark node (a Coffee Lake Xeon,
/// `bench/cipher`): 636 ns to seal 1408 bytes with suite 1 against 1950 ns with suite 2,
/// and the cipher is most of a loop's CPU.
#[cfg(target_arch = "x86_64")]
pub fn hardware_aes() -> bool {
    std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("pclmulqdq")
}

/// See the x86-64 one.
#[cfg(target_arch = "aarch64")]
pub fn hardware_aes() -> bool {
    std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull")
}

/// A peer's list, from its record's `suites` byte (K5P §4.1). A state holds 1, 2 or 3
/// only (control §3.3); anything else is read as suite 2 alone, which every machine
/// lists, so a byte misread costs speed, never a handshake.
fn record_suites(record: &crate::node::PeerRecord) -> Suites {
    suites_of(record.suites)
}

/// A record's `suites` byte as a list (see [`record_suites`]).
fn suites_of(byte: u8) -> Suites {
    Suites::from_byte(byte).unwrap_or(Suites::TWO)
}

/// See the x86-64 one: no other CPU is taken to have it.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn hardware_aes() -> bool {
    false
}

/// How a lane is set up.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The network's id.
    pub network_id: [u8; 32],
    /// The suites this machine lists at start (K5P §4.1): its own record's, which is what
    /// it writes ([`crate::node::suites_written`]). The suite of each INIT follows from
    /// this list and the peer's record's.
    pub suites: Suites,
    /// The cipher provider every lane seals and opens with, and why it was chosen:
    /// [`Selected::at_start_up`] by default (the CPU's choice; in a build with
    /// k5-p-crypto's test cfg, the provider it forces); tests may name another.
    pub provider: Choice,
    /// This machine is a hub (the configuration's role): its identity says so in every
    /// handshake, and a suspended member keeps a control-only door here (K5P §2).
    pub hub: bool,
    /// A hub's limits (relay §6: "the numbers are configuration"): path sets per peer and
    /// in all, and each set's byte bucket per direction (default 100 Mbit/s, 2 MB deep).
    pub relay: k5net_relay::hub::Config,
    /// A hub forwards every datagram by a copy through the lanes' outboxes, one send a
    /// datagram, as before job 31, rather than from the receive batch where it lies in
    /// GSO runs. Off by default; for measuring the one against the other from one build.
    pub hub_forward_copy: bool,
    /// The largest K5P packet a path may be confirmed to carry, for every peer, when the
    /// peers come from the roster rather than a static file (the lane's slots are sized
    /// from it at `new`); `None`: the largest static peer's `path_size`.
    pub path_ceiling: Option<usize>,
    /// Slots for outgoing packets.
    pub tx_slots: usize,
    /// Bytes of receive buffer.
    pub rx_bytes: usize,
    /// The most packets in one GSO send (1 to 128; on macOS, in one `sendmsg_x`, 1 to
    /// 64).
    pub max_segments: usize,
    /// What may be coalesced on the way to the TUN: what it accepted.
    pub gro: GroConfig,
    /// GSO and GRO on the sockets (Linux), or `sendmsg_x` and `recvmsg_x` (macOS), if
    /// the kernel has them.
    pub udp: UdpOptions,
    /// The TUN's MTU: the largest inner packet the TUN hands over. It must fit a lane's
    /// slot; [`Dataplane::new`] refuses a larger one rather than drop such packets
    /// unseen.
    pub tun_mtu: usize,
    /// The mesh's prefixes: routed through the tunnel by [`Dataplane::install_routes`],
    /// and the tunnel's own ranges for the path manager (§7.1: never a candidate).
    pub mesh: Vec<Prefix>,
    /// The senders' settings (`k5-net-traffic`).
    pub traffic: k5net_traffic::Config,
    /// Each socket's kernel send buffer, if not the system's default. A small one (a few
    /// trains) keeps packets waiting in the senders' queues, where the latency queue
    /// goes first, rather than in the socket's, first in, first out. Off by
    /// default.
    pub send_buffer: Option<usize>,
    /// Each socket's kernel receive buffer, if not the system's default: room for a burst
    /// while the loop is busy (beyond `net.core.rmem_max` only with `CAP_NET_ADMIN`).
    pub recv_buffer: Option<usize>,
    /// Linux, with no `send_buffer`: the lanes that send share one socket's default send
    /// buffer between them ([`SendShare`]), so that with `n` lanes sending no more is
    /// queued below the loop, in all, than with one. On by default.
    pub send_share: bool,
    /// With more than one lane and the TUN drained: the lanes that send share one lane's
    /// bound on what waits in their queues ([`SendShare`]), so that with `n` lanes sending
    /// into one bottleneck a packet waits no longer, behind its lane's backlog, than with
    /// one. On by default.
    pub bulk_share: bool,
    /// The lanes this machine offers and agrees to in every handshake, and runs:
    /// 1 to 8. One by default. A pair's sessions agree the smaller of the two
    /// machines' counts, whatever path a handshake is made over (a count that
    /// followed the path moved a lane's flows at a renewal). Each lane is one more NAT
    /// mapping, so a machine behind a NAT keeps one.
    pub lanes: u8,
    /// How [`Dataplane::run`] waits between passes with nothing to do.
    pub wait: Wait,
    /// Keep the TUN's queue drained into the lane's own: read into the free
    /// slots at every pass, even while packets wait to be sealed or the socket is full;
    /// latency first; while the read finds more than the slots hold, seal at most half
    /// of them a pass, so the reader stays ahead; while the socket is full, seal only
    /// latency packets; and when a read finds every slot taken, drop bulk from the
    /// head until a quarter of them are free. So the backlog sits in the lane's queue,
    /// where latency packets overtake it and stale bulk leaves from the head
    /// (`traffic.bulk_stale_ns`), not in the kernel's first-in first-out queue in front
    /// of the TUN, which nothing can overtake. Off in `Settings::new` (the daemon's
    /// configuration turns it on by default on Linux: `tun-drain`).
    pub drain: bool,
    /// Helper threads each lane has for elephant splitting
    /// ([`elephant`]): 0 to 3. When one flow fills a lane's batches, the
    /// helpers seal most of each batch from blocks of counters beside the lane's own
    /// thread. 0 by default (no helper threads at all).
    pub helpers: u8,
}

/// How [`Dataplane::run`] waits between passes with nothing to do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wait {
    /// macOS: wait in a kqueue made once for the loop's descriptors, rather than
    /// poll(2), which registers and removes a kernel event per descriptor at each call.
    /// Ignored on Linux.
    pub kqueue: bool,
    /// Before waiting, pass again for up to this many microseconds while nothing comes
    /// (0: wait at once).
    pub spin_us: u32,
    /// macOS: run the loop's thread in QoS class user-interactive. Ignored on Linux.
    pub interactive: bool,
}

impl Settings {
    /// The defaults for a lane: 512 slots out and 1 MB in, GSO trains of up
    /// to 128; `gro` from the device itself (`Tun::gro`, `Utun::gro`:); no
    /// mesh prefix; the suite and the provider of for this CPU
    /// ([`crate::node::suites_written`], [`Selected::at_start_up`]).
    pub fn new(network_id: [u8; 32], gro: GroConfig) -> Settings {
        Settings {
            network_id,
            suites: Suites::from_byte(crate::node::suites_written()).unwrap_or(Suites::TWO),
            provider: Selected::at_start_up(),
            hub: false,
            relay: k5net_relay::hub::Config::default(),
            hub_forward_copy: false,
            path_ceiling: None,
            tx_slots: 512,
            rx_bytes: 1 << 20,
            max_segments: 128,
            gro,
            udp: UdpOptions::default(),
            tun_mtu: 1500,
            mesh: Vec::new(),
            traffic: k5net_traffic::Config::default(),
            send_buffer: None,
            recv_buffer: Some(RECV_BUFFER),
            send_share: true,
            bulk_share: true,
            lanes: 1,
            wait: Wait::default(),
            drain: false,
            helpers: 0,
        }
    }
}

/// The receive buffer a lane socket asks for by default: 4 MiB.
pub const RECV_BUFFER: usize = 4 << 20;

/// Counters of a lane, or of the part its lanes share, since it was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Inner packets read from the TUN (after splitting).
    pub tun_packets: u64,
    /// Inner packets sealed into the outgoing batch.
    pub sealed: u64,
    /// IP packets K5P delivered that passed the checks here.
    pub opened: u64,
    /// Inner packets written to the TUN.
    pub written: u64,
    /// Inner packets whose TUN write failed.
    pub write_failed: u64,
    /// Inner packets to an address no peer has.
    pub no_route: u64,
    /// Reads of the TUN that failed with an error other than would-block (a read of 0
    /// bytes among them: the device's read side has ended). Each leaves the TUN alone
    /// for [`TUN_REST_MS`]: nothing this machine sends is read meanwhile.
    pub tun_read_failed: u64,
    /// Failed reads of the TUN in a row now (0 once a read succeeds or finds nothing):
    /// while above 0, nothing this machine sends goes out. A gauge, not a count.
    pub tun_failing: u64,
    /// Times the TUN was replaced by a fresh one after its read side ended
    /// ([`TUN_REOPEN_AFTER`]).
    pub tun_reopens: u64,
    /// Packets held while a handshake ran, or until a path was Validated.
    pub held: u64,
    /// Of those, held because no Validated path could carry them yet (§3).
    pub held_for_path: u64,
    /// Held packets dropped: the queue was full, or they waited too long.
    pub hold_dropped: u64,
    /// Of those held, held behind earlier packets of their lane that were held for the
    /// same peer, so as not to overtake them.
    pub held_behind: u64,
    /// Held packets sealed and sent once their peer had a session and a path.
    pub held_flushed: u64,
    /// Of those dropped from the hold, those the path their lane would go on refused as
    /// too big when they could go (each lane's path has a size of its own, §8).
    pub held_too_big: u64,
    /// Packets K5P refused to seal for another reason than "no session".
    pub refused: u64,
    /// "Too big" ICMP messages written to the TUN.
    pub icmp_sent: u64,
    /// "Too big" ICMP messages not sent: over the rate limit.
    pub icmp_limited: u64,
    /// Too-big packets dropped with no ICMP owed.
    pub too_big_dropped: u64,
    /// IPv4 fragments made from too-big packets without "don't fragment".
    pub fragments: u64,
    /// Opened plaintexts that held no whole IP packet, or outgoing packets with no IP
    /// header.
    pub bad_inner: u64,
    /// Opened packets whose source is not one of the peer's inner addresses.
    pub bad_source: u64,
    /// Opened IP packets that arrived on a kind of path whose lease is out (control §6.3
    /// rule 5): dropped after they authenticated, not delivered.
    pub data_no_lease: u64,
    /// Datagrams whose source address begins `FF` (a multicast address, never a source,
    /// and the first byte of every relayed source's name: K5P §4, draft 46; relay §5),
    /// dropped as they came off the socket, before k5-p or the path layer saw them.
    pub ff_source: u64,
    /// Receive batches whose handling under the shared lock panicked. The panic is caught
    /// where the lock is held, the rest of that batch is dropped, and the loop goes on;
    /// each one is a bug, and its line in the log says so.
    pub rx_panics: u64,
    /// TUN-side passes (packets read from the TUN, classified, queued and sealed under
    /// the shared lock) whose handling panicked: caught where the lock is held, as
    /// `rx_panics`. The lane's batch and what its queues held are dropped;
    /// each one is a bug, and its line in the log says so.
    pub tx_panics: u64,
    /// Timer passes (the endpoint's and the paths' timers, and the housekeeping) whose
    /// handling panicked: caught where the lock is held, as `rx_panics` (the receive-path
    /// review's N2). What that pass had left to do waits for the next one; each one is a
    /// bug, and its line in the log says so.
    pub timer_panics: u64,
    /// Control messages for layers that don't exist yet, dropped.
    pub control_ignored: u64,
    /// Path probes received (handed to the path manager).
    pub probes_in: u64,
    /// Path probes sent.
    pub probes_out: u64,
    /// Packets sent a second time on the next path while the path in use was Suspect
    /// (§5).
    pub duplicated: u64,
    /// Times K5P was told a peer's handshake target moved to another address
    /// (`Endpoint::handshake_target_changed`; a relayed path in place of a direct one, or
    /// back, or another address).
    pub target_changes: u64,
    /// IP packets sealed for a relayed path and sent in an envelope to its hub (relay §1),
    /// from the batch: the envelope's header written in the slot in front of the packet.
    pub relayed_out: u64,
    /// Handshake and other single datagrams that could not be sent: the sum of the three
    /// kinds below.
    pub send_failed: u64,
    /// Of `send_failed`: handshake messages (an INIT, its fragments, a cookie request)
    /// with no address to go to.
    pub send_failed_handshake: u64,
    /// Of `send_failed`: control frames the endpoint would not seal (no session may
    /// carry them), or that waited for a path of their session's table and were pushed
    /// out of the wait or waited [`HOLD_MS`] (§3).
    pub send_failed_control: u64,
    /// Of `send_failed`: datagrams of a lane's outbox (handshake messages, replies, control
    /// frames, probes, held packets) that its socket did not take.
    pub send_failed_outbox: u64,
    /// The endpoint's handshake messages handed to the loop to send, by type (K5P §4):
    /// INIT, RESP, CONF, cookie request, cookie reply, and INIT or RESP fragments. Counted
    /// when the endpoint makes them, before they are routed, so a message that then had
    /// nowhere to go is counted here and in `send_failed_handshake`.
    pub out_init: u64,
    /// See `out_init`.
    pub out_resp: u64,
    /// See `out_init`.
    pub out_conf: u64,
    /// See `out_init`.
    pub out_cookie_request: u64,
    /// See `out_init`.
    pub out_cookie_reply: u64,
    /// See `out_init`.
    pub out_fragments: u64,
    /// Standing wants the loop gave the endpoint (`Endpoint::connect`, K5P §9.1 draft 41):
    /// one when a peer with no session first has a packet held and no want stands.
    pub wants_given: u64,
    /// Standing wants withdrawn: nothing held for that peer for [`WANT_IDLE_MS`].
    pub wants_withdrawn: u64,
    /// Sessions that became Established.
    pub established: u64,
    /// Control-only sessions made normal when the lease returned (K5P draft 69): no
    /// handshake, none counted in `established`.
    pub promoted: u64,
    /// Inner UDP packets read from the TUN (which lanes a UDP flow is read on, among TCP).
    pub inner_udp: u64,
    /// Inner packets that went through the latency queue.
    pub latency: u64,
    /// Inner packets that went through the bulk queue.
    pub bulk: u64,
    /// Inner packets the senders refused or dropped (a full queue, stale bulk, a
    /// latency flow over its cap).
    pub traffic_dropped: u64,
    /// Trains the pacer cut short.
    pub paced: u64,
    /// Opened packets dropped by RFC 6040 (Not-ECT inside, CE outside).
    pub ecn_dropped: u64,
    /// Opened packets whose ECN field became CE from the outer header.
    pub ecn_marked: u64,
    /// Control frames that waited for a path of their session's table (§3).
    pub control_waited: u64,
    /// Hubs given a standing want again after their last session was erased (a member).
    pub hub_redials: u64,
    /// Network-change reads that held a change.
    pub net_changes: u64,
    /// Full re-reads of the interfaces after lost events.
    pub net_resyncs: u64,
    /// Times the local address set given to the path manager changed.
    pub locals_changed: u64,
    /// Writes to the TUN (a coalesced super-packet is one).
    pub tun_writes: u64,
    /// Passes of the loop ([`Dataplane::poll`]).
    pub passes: u64,
    /// Times the lane gave back its buffers after a quiet minute.
    pub lanes_quiet: u64,
    /// The endpoint's timer calls (`Endpoint::tick`): at its own deadlines, and at least
    /// every [`TICK_MS`] while a lane handle is in use.
    pub ticks: u64,
    /// Packets sealed through the lane's sending handle (`k5p::handle::TxLane`), outside
    /// the shared lock; the rest of `sealed` went through the endpoint.
    pub handle_sealed: u64,
    /// IP packets opened through the lane's receiving handles (`k5p::handle::RxLane`),
    /// outside the shared lock.
    pub handle_opened: u64,
    /// Packets a sending handle gave back (its session was replaced or erased, or its lane
    /// reached its last phase), then sealed or refused by the endpoint under the lock.
    pub handle_handed_back: u64,
    /// Batches a lane split over its helpers (elephant splitting).
    pub split_batches: u64,
    /// Packets helpers sealed from blocks of counters.
    pub helper_sealed: u64,
    /// Blocks of counters reserved for helpers.
    pub blocks: u64,
    /// The most blocks of one lane out at once (at most 4, `k5p::handle` rule 6).
    pub blocks_max_out: u64,
    /// Counters of blocks left unused (a block refused part way): never used again, and
    /// counted as sent by k5-p.
    pub burned: u64,
    /// Waits for something to do ([`Dataplane::run`]'s poll(2) or kevent calls).
    pub waits: u64,
    /// Of those, waits with a socket full: for it to take more (`POLLOUT`), and for the
    /// TUN only while the batch had room to read into.
    pub blocked_waits: u64,
    /// Of the waits, those whose deadline had already come (a timeout of 0): they return
    /// at once, so many of them mean the loop spins on a deadline it does not act on.
    pub zero_waits: u64,
    /// Waits that ended and found nothing to do, after which the wake socket was read
    /// whatever its flag said: many of them mean something wakes the loop for nothing.
    pub idle_wakes: u64,
    /// Sends stopped by `ENOBUFS`, after which the loop waited a millisecond rather than
    /// for the socket to be writable.
    pub no_buffers: u64,
    /// Latency packets the senders dropped or refused: pushed out of a full latency queue,
    /// or over their flow's cap (part of `traffic_dropped`).
    pub latency_dropped: u64,
    /// Bulk packets dropped from the head as stale (part of `traffic_dropped`).
    pub stale_dropped: u64,
    /// Bulk packets dropped from the head by the drained reader's bound, or pushed out of
    /// a full bulk queue (part of `traffic_dropped`).
    pub head_dropped: u64,
    /// Lane records this machine put in its `REPORT`s (§7.3, draft 10).
    pub lane_records_sent: u64,
    /// The far side's lane records taken: as a starting point, an interval, or an
    /// interval of no loss.
    pub lane_records_taken: u64,
    /// Of those, intervals given to the pacers.
    pub lane_intervals: u64,
    /// Of those taken, intervals that gave no loss: the path in use changed inside
    /// them, or what was sent is no longer known.
    pub lane_intervals_no_loss: u64,
    /// Lane records ignored as stale: a `settled` below the last one taken.
    pub lane_records_stale: u64,
    /// Lane records ignored: a `settled` at or above the next counter this machine would
    /// put on the wire on that lane (or a lane it never sent on).
    pub lane_records_ahead: u64,
    /// Lane records ignored: a `count` that grew by more than was put on the wire.
    pub lane_records_more: u64,
    /// Times a lane set its sockets' send buffers to its share ([`SendShare`]).
    pub send_shares: u64,
    /// The most lanes the send buffer was shared among.
    pub send_share_max: u64,
    /// The most lanes the bound on the queues was shared among ([`Settings::bulk_share`]).
    pub bulk_share_max: u64,
    /// Bulk packets dropped from the head to keep a lane within its share of that bound
    /// (part of `head_dropped`).
    pub share_dropped: u64,
    /// Inner packets read from the TUN that the access rules refused before sealing
    /// (`spec/k5net-policy-v1.md` §3, the sender's check).
    pub policy_out_dropped: u64,
    /// Inner packets opened from a session that the access rules refused before the TUN
    /// (§3, the receiver's check).
    pub policy_in_dropped: u64,
    /// ICMP "administratively prohibited" answers (§3.2): to the local sender of a
    /// refused packet (written to the TUN), and to the peer of one refused coming in
    /// (sealed to it).
    pub policy_icmp_local: u64,
    /// See `policy_icmp_local`.
    pub policy_icmp_peer: u64,
    /// Answers not sent: over 10 a second for the peer, or none owed (§3.2).
    pub policy_icmp_limited: u64,
}

/// What a hub's status shows of its relay (relay §4 and §6, "counted for status"):
/// [`Observer::relay_hub_view`].
#[derive(Clone, Debug)]
pub struct RelayHubView {
    /// The hub's settings (relay §6: `relay-rate`, `relay-depth`, `relay-sets-per-peer`,
    /// `relay-sets`, `link-rate`).
    pub config: k5net_relay::hub::Config,
    /// The hub's own counters: malformed envelopes, unknown ids, frames dropped, opens
    /// refused by code, sets made and deleted.
    pub counters: k5net_relay::hub::Counters,
    /// Every live set with its counters: forwarded, bytes, and the drops of steps 3 to 6
    /// (step 3's are the failed source checks).
    pub sets: Vec<k5net_relay::hub::SetView>,
    /// The data loop's own relay counts (copies, discards at the flush).
    pub loop_counts: crate::relay::RelayCounts,
}

/// The length of each table the loop keeps, at one instant ([`Dataplane::table_sizes`]):
/// what a soak test watches for growth. The first part is the machine's (shared by its
/// lanes), the second the lane's own. Each is bounded by a rule of the loop or of the
/// protocol, so none should grow with time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tables {
    /// Peers.
    pub peers: usize,
    /// Packets held for peers (at most [`HOLD_PACKETS`] each).
    pub held: usize,
    /// Inner addresses routed.
    pub routes: usize,
    /// The path manager's outputs not yet acted on.
    pub wires: usize,
    /// Control frames waiting for a path (at most 16).
    pub ctl_wait: usize,
    /// Datagrams in the lanes' outboxes.
    pub outbox: usize,
    /// Delivery reports waiting for the lanes' senders.
    pub deliveries: usize,
    /// The ledgers of what was put on the wire, by session and lane (lane records).
    pub ledgers: usize,
    /// The receiving lanes' mark clocks, by session and lane.
    pub clocks: usize,
    /// Local addresses.
    pub locals: usize,
    /// The endpoint's peers, and its indexes in use (sessions and handshakes).
    pub ep_peers: usize,
    /// See `ep_peers`.
    pub ep_indexes: usize,
    /// This lane's peers.
    pub lane_peers: usize,
    /// This lane's datagrams taken from the outbox and not yet sent.
    pub sendq: usize,
    /// This lane's marks not yet given to the ledgers.
    pub sent_marks: usize,
    /// This lane's receiving handles (at most 32), and the (session, lane) it asks for.
    pub rx_handles: usize,
    /// See `rx_handles`.
    pub rx_want: usize,
    /// This lane's packet buffers in bytes ([`Dataplane::pool_bytes`]).
    pub pool_bytes: usize,
    /// The access rules' flow table (at most 8,192 entries a peer, 65,536 in all,
    /// `spec/k5net-policy-v1.md` §4.1) and fragment table (at most 256 a peer, §4.3).
    pub policy_flows: usize,
    /// See `policy_flows`.
    pub policy_frags: usize,
}

/// Where a lane's time went, in nanoseconds, while timing is on
/// ([`Dataplane::set_timing`]). Every field is 0 with timing off. Each is a clock read
/// before and after the stage: per pass for the batch stages, per packet for routing,
/// sealing, opening and delivering (about 20 ns a read, a few per cent of a packet).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stages {
    /// Protocol and path-manager timers.
    pub timers_ns: u64,
    /// Reading from the TUN (`TxBatch` timing).
    pub tun_read_ns: u64,
    /// Parsing and splitting super-packets into the slots (`TxBatch` timing).
    pub split_ns: u64,
    /// Finding each inner packet's peer and queueing it in its sender.
    pub classify_ns: u64,
    /// The path manager's choice of path for each packet (`Paths::route_ip`).
    pub route_ns: u64,
    /// Sealing each packet in place.
    pub seal_ns: u64,
    /// The rest of the senders' trains: picking, committing, ordering.
    pub train_ns: u64,
    /// Sending the batch on the sockets.
    pub send_ns: u64,
    /// Receiving a batch from the sockets.
    pub recv_ns: u64,
    /// Opening each datagram in place (`Endpoint::datagram_in_place`).
    pub open_ns: u64,
    /// The path manager's record of each packet, the inner checks and RFC 6040.
    pub deliver_ns: u64,
    /// Acting on what the endpoint asked other than an opened packet.
    pub output_ns: u64,
    /// Coalescing and writing to the TUN.
    pub write_ns: u64,
    /// The access rules' check of each packet read from the TUN (`spec/k5net-policy-v1.md`
    /// §3, the sender's check), per packet.
    pub policy_ns: u64,
    /// The receiver's check of each packet a lane's handle opened, per packet (part of
    /// `deliver_ns`; a packet the endpoint opened is checked in `deliver_ns` alone).
    pub policy_in_ns: u64,
    /// Waiting for the lock the lanes share, in the data path (receiving, routing a batch,
    /// a handle's give-backs); the timers' wait is in `timers_ns`. Several lanes at once
    /// queue on it: what is left of the loop that does not run in parallel.
    pub lock_ns: u64,
    /// The receiving side, for the open-side helpers decision (job 21). Part of
    /// `open_ns`: waiting for a receiving handle's lane lock (`RxLane::lock`), which only
    /// the endpoint's timers and marks contend for.
    pub rx_lane_wait_ns: u64,
    /// Part of `open_ns`: inside `RxGuard::open_in_place`, the AEAD and the replay window,
    /// under that lane's lock: what open-side helpers would move off the lane's thread.
    pub rx_aead_ns: u64,
    /// Part of `open_ns`: the lane lock held, from its taking to its release (the AEAD,
    /// and the inner checks the lane makes while it holds the guard).
    pub rx_lane_hold_ns: u64,
    /// The lock the lanes share held while receiving: the path manager's record of what
    /// the handles opened, everything opened through the endpoint, and its output (in
    /// part `open_ns`, `deliver_ns`, `output_ns`).
    pub rx_core_hold_ns: u64,
}

/// A clock read when timing is on.
fn tick(on: bool) -> Option<Instant> {
    on.then(Instant::now)
}

/// Adds the time since `t` to `field`.
fn lap(t: Option<Instant>, field: &mut u64) {
    if let Some(t) = t {
        *field += t.elapsed().as_nanos() as u64;
    }
}

/// Packets waiting for a peer's session or path, padded as K5P wants them: at most
/// [`HOLD_PACKETS`] for the peer, each kept with the lane that read it. Each lane's
/// packets keep their order, and the whole stays oldest first (so the oldest waits
/// longest), but a lane's packets leave on their own: one lane that has no path does not
/// keep another's (`Dataplane::seal_slot`, `Core::flush_lane`).
struct Hold {
    buf: Box<[u8]>,
    slot: usize,
    /// By storage slot: the packet's length, when it was held, the lane that read it.
    len: [usize; HOLD_PACKETS],
    at: [u64; HOLD_PACKETS],
    lane: [u8; HOLD_PACKETS],
    /// The storage slots of what is held, oldest first (`order[..n]`).
    order: [u8; HOLD_PACKETS],
    n: usize,
    /// Bit `s`: storage slot `s` is free.
    free: u32,
    /// Bit `l`: lane `l` (modulo 8) has a packet here.
    lanes: u8,
}

impl Hold {
    fn new(slot: usize) -> Hold {
        Hold {
            buf: vec![0u8; slot * HOLD_PACKETS].into_boxed_slice(),
            slot,
            len: [0; HOLD_PACKETS],
            at: [0; HOLD_PACKETS],
            lane: [0; HOLD_PACKETS],
            order: [0; HOLD_PACKETS],
            n: 0,
            free: u32::MAX,
            lanes: 0,
        }
    }

    /// Holds `padded`, read by `lane`, behind everything held. False if the hold is full
    /// or the packet is longer than a slot.
    fn push(&mut self, padded: &[u8], now_ms: u64, lane: u8) -> bool {
        if self.n == HOLD_PACKETS || padded.len() > self.slot {
            return false;
        }
        let k = self.free.trailing_zeros() as usize;
        self.free &= !(1 << k);
        self.buf[k * self.slot..k * self.slot + padded.len()].copy_from_slice(padded);
        self.len[k] = padded.len();
        self.at[k] = now_ms;
        self.lane[k] = lane;
        self.order[self.n] = k as u8;
        self.n += 1;
        self.lanes |= 1 << (lane % 8);
        true
    }

    /// Whether lane `lane` has a packet held.
    fn holds(&self, lane: u8) -> bool {
        self.lanes & (1 << (lane % 8)) != 0
    }

    /// The position (in age order) of lane `lane`'s oldest packet.
    fn first_of(&self, lane: u8) -> Option<usize> {
        if !self.holds(lane) {
            return None;
        }
        (0..self.n).find(|&p| self.lane[usize::from(self.order[p])] == lane)
    }

    /// The packet at position `pos`.
    fn packet(&self, pos: usize) -> &[u8] {
        let k = usize::from(self.order[pos]);
        &self.buf[k * self.slot..k * self.slot + self.len[k]]
    }

    /// Lets go of the packet at position `pos`; the rest keep their order.
    fn remove(&mut self, pos: usize) {
        if pos >= self.n {
            return;
        }
        let k = usize::from(self.order[pos]);
        self.free |= 1 << k;
        self.order.copy_within(pos + 1..self.n, pos);
        self.n -= 1;
        self.lanes = 0;
        for p in 0..self.n {
            self.lanes |= 1 << (self.lane[usize::from(self.order[p])] % 8);
        }
    }

    /// Drops what has waited `HOLD_MS`; returns how many.
    fn expire(&mut self, now_ms: u64) -> u64 {
        let mut dropped = 0;
        while self.n > 0 && now_ms.saturating_sub(self.at[usize::from(self.order[0])]) >= HOLD_MS {
            self.remove(0);
            dropped += 1;
        }
        dropped
    }

    fn deadline(&self) -> Option<u64> {
        (self.n > 0).then(|| self.at[usize::from(self.order[0])] + HOLD_MS)
    }
}

/// What the loop knows of a peer, shared by its lanes.
struct PeerState {
    id: [u8; 16],
    inner: Vec<IpAddr>,
    /// Its leases as the path manager last had them (bit 0 direct, bit 1 relayed), for
    /// the lanes' check of what their handles open, without the lock.
    leases: Arc<std::sync::atomic::AtomicU8>,
    hold: Hold,
    icmp: RateLimit,
    /// The access rules' "administratively prohibited" answers about this peer's packets,
    /// at most 10 a second (`spec/k5net-policy-v1.md` §3.2).
    refuse_icmp: RateLimit,
    /// The lanes data to it is sealed on: what its current normal session agreed
    /// (`Event::Established`'s `lanes`).
    lanes: u8,
    /// Moves on with each of its sessions that is Established or erased: a lane's handles
    /// of an older epoch are asked for again (`k5p::handle`, contract 5).
    epoch: u64,
    /// What has been sealed to it and opened from it, for status and metrics.
    counts: PeerCounts,
    /// When the loop last had something for it with nowhere to go yet (a packet held, or
    /// one a full hold refused), or asked for a session with it: its standing want is
    /// withdrawn [`WANT_IDLE_MS`] after (K5P §9.1, draft 41).
    wanted_at: Option<u64>,
    /// The slot's stamp: [`Core::slot_gen`] when the slot was last given a peer or
    /// freed. A lane whose copy has another makes its copy again.
    stamp: u64,
    /// A free slot: no peer's, listed by no view, and the next peer added takes it.
    freed: bool,
    /// The handshake transmissions to it, for the log ([`Core::note_attempt`]): the kind
    /// of path the last logged one went on, when the last one went, when the last line
    /// was written, and how many went since that line.
    hs: Attempts,
}

/// What the log keeps of a peer's handshake transmissions ([`Core::note_attempt`]).
#[derive(Clone, Copy, Default)]
struct Attempts {
    via: Option<&'static str>,
    last: Option<u64>,
    logged: u64,
    since_line: u32,
    /// One went while the peer had no session: its next session is said
    /// (`handshake-done`).
    sessionless: bool,
}

/// While a peer has no session, a `handshake-attempt` line at most this often (and at
/// once when the kind of path its handshakes go on changes).
const ATTEMPT_LOG_MS: u64 = 60_000;

/// A peer's counters in the data loop, since it was added: what [`Observer::peers`]
/// gives.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerCounts {
    /// IP packets sealed to it in the batch (not handshakes, probes or control).
    pub tx_packets: u64,
    /// Their K5P bytes.
    pub tx_bytes: u64,
    /// IP packets from it that authenticated and passed the inner checks.
    pub rx_packets: u64,
    /// Their K5P bytes.
    pub rx_bytes: u64,
    /// Sessions established with it.
    pub handshakes: u64,
    /// When the last one was, on the loop's clock.
    pub last_handshake_ms: Option<u64>,
    /// The key phase of each K5P lane (by lane byte, 0 to 7) of the last data packet
    /// sealed to it, and of the last one opened from it (K5P §6, modulo 256): bit `l` of
    /// `seen_out` / `seen_in` says lane `l` has one.
    pub phase_out: [u8; 8],
    /// See `phase_out`.
    pub phase_in: [u8; 8],
    /// Lanes with a `phase_out`.
    pub seen_out: u8,
    /// Lanes with a `phase_in`.
    pub seen_in: u8,
    /// Key updates seen on the way out: a lane's phase moved (K5P §7).
    pub key_updates_out: u64,
    /// Key updates seen on the way in.
    pub key_updates_in: u64,
}

impl PeerCounts {
    /// Notes the lane and phase bytes of a transport packet's header (bytes 2 and 3):
    /// a lane whose phase moved counts one key update.
    fn note_phase(&mut self, out: bool, head: &[u8]) {
        let (Some(&lane), Some(&phase)) = (head.get(2), head.get(3)) else {
            return;
        };
        let l = usize::from(lane & 7);
        let bit = 1u8 << l;
        let (phases, seen, updates) = if out {
            (
                &mut self.phase_out,
                &mut self.seen_out,
                &mut self.key_updates_out,
            )
        } else {
            (
                &mut self.phase_in,
                &mut self.seen_in,
                &mut self.key_updates_in,
            )
        };
        if *seen & bit != 0 && phases[l] != phase {
            *updates += 1;
        }
        phases[l] = phase;
        *seen |= bit;
    }

    /// Lane 0's key phase on the way out, if a packet has gone.
    pub fn phase(&self) -> Option<u8> {
        (self.seen_out & 1 != 0).then_some(self.phase_out[0])
    }
}

/// A peer's sender on one lane: the flows whose packets that lane's TUN queue reads.
struct LanePeer {
    /// The peer's `peer_id`.
    id: [u8; 16],
    /// The generation of the shared part's slot this copy was made from
    /// ([`PeerState::stamp`]).
    stamp: u64,
    /// Its inner addresses (a copy of the shared part's), for the checks of what the
    /// lane's handles open.
    inner: Vec<IpAddr>,
    /// Its leases, shared with the shared part's (`PeerState::leases`).
    leases: Arc<std::sync::atomic::AtomicU8>,
    traffic: Traffic,
    /// The path data last went on, for the pacer (a new path starts over).
    path: Option<PathId>,
    /// The sender's drop counters at the last look, for the lane's own by kind.
    seen: k5net_traffic::Stats,
    /// The sending handle this lane seals through (`k5p::handle`): of K5P lane `tx_lane`
    /// of the session current at the peer's epoch `tx_epoch`.
    tx: Option<TxLane>,
    tx_lane: u8,
    tx_epoch: u64,
    /// After a handle answered `Gone`: not asked for again before this instant, unless
    /// the epoch moves.
    tx_retry_at: u64,
    /// Whether this lane carries an elephant for the peer (elephant splitting).
    watch: Watch,
    /// What was sealed through the handle since the shared counters were last told.
    pend: Pend,
    /// The most packets this pass's train could have had (for [`Watch`]: a full batch).
    train_cap: usize,
}

/// A peer's counters sealed and opened through handles, kept by the lane until it next
/// takes the shared lock (each pass and each batch does): packets, bytes, and each K5P
/// lane's last header, each way.
#[derive(Clone, Copy, Default)]
struct Pend {
    tx_packets: u64,
    tx_bytes: u64,
    heads: [[u8; 4]; 8],
    seen: u8,
    rx_packets: u64,
    rx_bytes: u64,
    rx_heads: [[u8; 4]; 8],
    rx_seen: u8,
}

/// A packet routed under the shared lock, to seal through its lane's handle after the
/// lock is let go: where it goes, and how.
#[derive(Clone, Copy)]
struct Deferred {
    slot: u32,
    peer: u32,
    lane: u8,
    path: PathId,
    to: SocketAddr,
    df: Df,
    tos: u8,
    via: u8,
    queue: Queue,
    wire_len: u32,
    /// From the bulk queue (only bulk is split over helpers).
    bulk: bool,
    /// On a relayed path: the `send_id` its envelope carries (relay §1), and `to` is the
    /// hub's address.
    envelope: Option<PathId8>,
}

/// A relay path id (`k5net_relay::envelope::PathId`), by its own name here: `PathId` is
/// the path manager's.
type PathId8 = k5net_relay::envelope::PathId;

impl Deferred {
    const EMPTY: Deferred = Deferred {
        slot: 0,
        peer: 0,
        lane: 0,
        path: PathId(0),
        to: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        df: Df::Set,
        tos: 0,
        via: 0,
        queue: Queue::Bulk,
        wire_len: 0,
        bulk: false,
        envelope: None,
    };
}

/// What a run of opened IP packets shares, for one record of the path manager.
#[derive(Clone, Copy, PartialEq, Eq)]
struct RunKey {
    peer: [u8; 16],
    session: u32,
    lane: u8,
    from: SocketAddr,
    local: LocalId,
}

/// What a lane's receiving handles did with a datagram of the batch, before the shared
/// lock is taken for the rest.
#[derive(Clone, Copy)]
enum RxDone {
    /// Not opened: the endpoint's (`datagram_in_place`).
    Endpoint,
    /// An IP packet opened where it lies, of `bytes` on the wire. `checked`: the lane
    /// already checked it and took its ECN field (`Some(true)`: marked for the TUN;
    /// `Some(false)`: refused by a check, counted), so only the path manager's record is
    /// left for the lock; `None`: all of that is left ([`Core::deliver`]).
    Ip {
        peer: [u8; 16],
        session: u32,
        lane: u8,
        start: u32,
        end: u32,
        bytes: u32,
        checked: Option<bool>,
    },
    /// Dropped by the handle (counted by k5-p).
    Dropped,
}

/// What the receiving handles' checks counted since the shared counters were last told
/// (each batch's lock): the shared part's counters of opened packets, and RFC 6040's.
#[derive(Clone, Copy, Default)]
struct RxPend {
    opened: u64,
    bad_inner: u64,
    bad_source: u64,
    data_no_lease: u64,
    ff_source: u64,
    ecn_dropped: u64,
    ecn_marked: u64,
    ecn: EcnCounts,
}

/// True if `from`'s address, as 16 bytes (IPv4 as `::ffff:a.b.c.d`), begins `FF`: an IPv6
/// multicast address (RFC 4291 §2.7). No IPv4 address does, as 16 bytes.
pub fn ff_source(from: SocketAddr) -> bool {
    match from.ip() {
        IpAddr::V6(a) => a.octets()[0] == 0xFF,
        IpAddr::V4(_) => false,
    }
}

/// Which layer of the daemon acts on a control frame, by its `ctype` (K5P §8.1's
/// ranges; the specifications that own each range).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameOwner {
    /// `0x01`-`0x06`, `PK1` to `PK_PING` (K5P §8.2): k5-p's own, never handed up.
    PairKey,
    /// `0x30`-`0x37`: the path manager's (`spec/k5p-paths-v1.md` §7).
    Paths,
    /// `0x38`-`0x3C`: the relay's (`spec/k5p-relay-v1.md` §3).
    Relay,
    /// Every other: the control plane's (`spec/k5p-control-v1.md` §8.1, `0x10` to `0x2C`
    /// with `INVITE_END`), handed to the node, which reads each by its row.
    Node,
}

/// Which layer acts on a control frame of this `ctype` ([`FrameOwner`]). The daemon keeps
/// no list of the control plane's frames: every `ctype` that is not K5P's, the path
/// manager's or the relay's goes to the node, `INVITE_END` (`0x2C`) as any other. Which
/// frames a session may carry at all is k5-p's table (`k5p::ctypes`), applied before a
/// frame is handed up.
pub fn frame_owner(ctype: u8) -> FrameOwner {
    if (0x01..=0x06).contains(&ctype) {
        FrameOwner::PairKey
    } else if RelayFrame::is_relay(ctype) {
        FrameOwner::Relay
    } else if (0x30..=0x37).contains(&ctype) {
        FrameOwner::Paths
    } else {
        FrameOwner::Node
    }
}

/// What [`check_inner`] found of an opened IP packet.
enum Inner {
    /// Its length, and whether its ECN field became CE from the outer header.
    Pass(usize, bool),
    /// It holds no whole IP packet.
    NotIp,
    /// Its source is not one of the peer's inner addresses.
    BadSource,
    /// RFC 6040: Not-ECT inside, CE outside.
    EcnDrop,
}

/// The checks of an IP packet K5P opened (`plaintext`, with its padding): a whole IP
/// packet, from one of the peer's inner addresses (`inner`); then its ECN field from the
/// outer header's (`tos`, RFC 6040), counted in `ecn`.
fn check_inner(tos: u8, plaintext: &mut [u8], inner: &[IpAddr], ecn: &mut EcnCounts) -> Inner {
    let Some(plen) = ip::packet_len(plaintext) else {
        return Inner::NotIp;
    };
    if !ip_addr(&plaintext[..plen], false).is_some_and(|a| inner.contains(&a)) {
        return Inner::BadSource;
    }
    let ce_before = ecn.cells.iter().map(|r| r[3]).sum::<u64>();
    if decapsulate(tos, &mut plaintext[..plen], ecn) == Decap::Drop {
        return Inner::EcnDrop;
    }
    let ce = ecn.cells.iter().map(|r| r[3]).sum::<u64>();
    let marked =
        ce > ce_before && plaintext[1] & 3 == 3 || (plaintext[0] >> 4 == 6 && ce > ce_before);
    Inner::Pass(plen, marked)
}

/// Seals the path manager's probes through the endpoint (`Endpoint::seal_probe`).
struct EpSealer<'a> {
    p: &'a Selected,
    ep: &'a mut Endpoint<RealGate>,
    out: &'a mut Output,
    /// Set when a probe is sealed: the endpoint's deadline may have moved.
    dirty: &'a mut bool,
}

impl ProbeSealer for EpSealer<'_> {
    fn seal_probe(
        &mut self,
        peer: &[u8; 16],
        session: u32,
        lane: u8,
        plaintext: &[u8],
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        self.out.clear();
        *self.dirty = true;
        self.ep
            .seal_probe(self.p, peer, session, lane, plaintext, now_ms, self.out)
            .ok()?;
        self.out.send.pop().map(|d| d.bytes)
    }
}

/// What the network-change events have said: the interface addresses and the links that
/// are down, and which of the sockets' own addresses are gone.
#[derive(Default)]
struct Net {
    addrs: Vec<(u32, IpAddr)>,
    down: Vec<u32>,
    gone: Vec<IpAddr>,
    /// Each interface address's prefix length (`getifaddrs`, read again at each change,
    /// ).
    prefixes: Vec<(IpAddr, u8)>,
    /// Each interface's kind of link, as the event socket's link messages and full reads
    /// say (`Monitor::link_kind`, Paths §7.1): an interface it names nothing of is normal.
    kinds: Vec<(u32, LinkKind)>,
}

impl Net {
    /// The path manager's kind for an address of interface `index` (Paths §7.1): other
    /// tunnels' and point-to-point interfaces' addresses are never host candidates, and a
    /// tunnel's or loopback's never a path's source (`Local::sends`).
    fn kind_of(&self, index: u32) -> IfaceKind {
        match self.kinds.iter().find(|(i, _)| *i == index).map(|k| k.1) {
            Some(LinkKind::PointToPoint) => IfaceKind::PointToPoint,
            Some(LinkKind::Tunnel) => IfaceKind::Tunnel,
            Some(LinkKind::Loopback) => IfaceKind::Loopback,
            Some(LinkKind::Normal) | None => IfaceKind::Normal,
        }
    }

    /// The kind of the interface address `ip` is on, if an event named it.
    fn kind_of_ip(&self, ip: IpAddr) -> IfaceKind {
        self.addrs
            .iter()
            .find(|(_, a)| *a == ip)
            .map_or(IfaceKind::Normal, |(i, _)| self.kind_of(*i))
    }

    /// The kinds `kinds` gives, each replacing what was known of its interface.
    fn set_kinds(&mut self, kinds: &[(u32, LinkKind)]) {
        for (index, kind) in kinds {
            match self.kinds.iter_mut().find(|(i, _)| i == index) {
                Some(k) => k.1 = *kind,
                None => self.kinds.push((*index, *kind)),
            }
        }
    }
}

/// What [`Core::seal_one`] or [`Core::seal_held`] did.
enum OneOffResult {
    /// Sealed and sent.
    Done,
    /// No session or no Validated path yet: the caller holds it (or drops a fragment).
    Wait,
    /// Refused for another reason.
    Refused,
    /// A held packet the path now refuses as too big: dropped.
    Dropped,
}

/// One datagram for a lane's socket to send, outside the batch: a handshake message, a
/// probe, a control frame, a held packet, a failover duplicate.
struct Outgoing {
    to: SocketAddr,
    df: Df,
    bytes: Vec<u8>,
    /// The session (this machine's index) of a transport packet, to mark it put on the
    /// wire by counter once a socket takes it (lane records, §7.3).
    session: Option<u32>,
    /// Sent from the lane's copy of lane 0's socket (a lane above 0 whose packet goes on
    /// lane 0's path, §5), not its own: a held packet its own lane sends (`Core::send_from`).
    via0: bool,
    /// A datagram a hub forwards: checked again when the lane takes its outbox, and
    /// discarded if its path set is gone (relay §4 step 7).
    ticket: Option<Ticket>,
}

/// A datagram a hub forwards that waited for its link (relay §6): its bytes, where it goes
/// and how (and a second path's, while the first is Suspect), and its ticket.
struct QueuedFwd {
    bytes: Vec<u8>,
    lane: u8,
    to: SocketAddr,
    df: Df,
    second: Option<(u8, SocketAddr, Df)>,
    ticket: Ticket,
}

/// A datagram a hub's lane forwards from where it was received (relay §4 step 6, job
/// 31): its receive slot, where it goes and how, and its ticket, checked again before the
/// lane sends (step 7). It leaves the slot without a copy, in a GSO run with the
/// datagrams after it that go the same way.
#[derive(Clone, Copy)]
struct Fwd {
    slot: u32,
    to: SocketAddr,
    df: Df,
    ticket: Ticket,
}

/// The most bytes one forwarded run carries: the largest UDP payload, a GSO send's limit.
const FORWARD_RUN_BYTES: usize = 65_507;
/// The most datagrams one forwarded run carries: a GSO send's limit.
const FORWARD_RUN: usize = 128;

/// The pacing evidence for the senders' pacers (§7.3): peer `peer`'s path `path`.
#[derive(Clone, Copy)]
struct Delivery {
    peer: usize,
    path: PathId,
    what: Evidence,
    at_ms: u64,
}

/// What a [`Delivery`] carries.
#[derive(Clone, Copy)]
enum Evidence {
    /// The far side's `rx_rate` for the path.
    Rate(u32),
    /// An interval between two lane records, by counter.
    Interval(Interval),
}

/// One socket's send buffer, shared out among the lanes that send (Linux;
/// [`Settings::send_share`]).
///
/// A UDP socket's packets count against its send buffer until the device has sent them,
/// so under a bottleneck with a queue of its own (a shaper, a slow link's qdisc) each
/// socket keeps up to its buffer queued there, first in, first out, below every lane's
/// latency queue. With `n` lanes each on a socket of its own that is `n` buffers in one
/// queue, and a lane that finds its socket full waits for it to fall below half of its
/// buffer while the other lanes' packets leave too: a latency packet waited about `n`
/// times as long as with one lane (lanes package 2: 15.7 ms at the 99th percentile with 4
/// lanes and 8 streams under 2 Gbit/s, against 3.98 ms with 1 lane and 8 streams in perf
/// round 2). So each lane that sends sets its sockets' send
/// buffers to `base / n` (at least [`SHARE_FLOOR`]), `n` the lanes that read from their
/// TUN in the last [`SHARE_IDLE_MS`], and `base` the system's default as lane 0's socket
/// reported it at start: one lane sending alone has the whole default, as before. Where
/// the device sends at once (no queue below, as on a veth with no qdisc), the buffer
/// never fills and nothing changes.
///
/// **The lanes' queues are shared the same way** ([`Settings::bulk_share`]). The drained
/// reader bounds what waits in a lane's queues by its slots, so each lane keeps up to a
/// batch's worth waiting while its socket is full; under one bottleneck each of `n` lanes
/// sending gets about `1/n` of it, so a packet behind its lane's backlog waited about `n`
/// times as long as with one lane (lanes package 3, 2 Gbit/s: the echo, which is bulk by
/// the design's rule, 3.3 ms at the median with one lane sending, 5.5 with two, 7.7 with
/// three; the lane-0 bulk queue held 165 to 193 packets on average in each). So while its
/// socket is full a lane keeps at most `slots / n` waiting (at least
/// [`BULK_SHARE_FLOOR`]): bulk beyond it is dropped from the head, and at most half of it
/// is sealed in a pass. One lane sending, or a socket that takes everything (no
/// bottleneck), changes nothing.
#[derive(Debug, Default)]
pub struct SendShare {
    /// A bit for each lane that sends.
    active: std::sync::atomic::AtomicU8,
    /// The default send buffer as the kernel reports it (twice what is set); 0: off.
    base: usize,
    /// The lanes' queues are shared too.
    bulk: bool,
}

impl SendShare {
    /// The send buffer, as the kernel counts it, of each of `n` lanes sending.
    pub fn share(base: usize, n: u32) -> usize {
        (base / n.max(1) as usize).max(SHARE_FLOOR)
    }
}

/// A lane as the shared part knows it: its sockets' addresses, and where to wake it.
struct LaneInfo {
    sockets: Vec<SocketAddr>,
    wake: SocketAddr,
    /// Set with each wake, so the lane reads its wake socket only when woken.
    woken: Arc<AtomicBool>,
    /// The highest [`Core::drain_gen`] at which this lane took its outbox and then sent
    /// all it took ([`Dataplane::drained_report`]).
    sent_gen: u64,
}

/// The part of the loop its lanes share, behind one lock: the protocol's state, the path
/// manager, the peers' hold queues and inner addresses, the local addresses, and what
/// each lane's sockets are to send outside their batches. A lane takes the lock once to
/// open what it received and once to seal what it read (K5P's
/// endpoint seals and opens only through `&mut self`).
struct Core<E: Entropy> {
    p: Selected,
    ep: Endpoint<RealGate>,
    entropy: E,
    layout: Layout,
    /// The peers by slot. A slot stays at its index while a lane may look at it; a peer
    /// gone from the id map leaves its slot dead until k5-p holds nothing of it, and then
    /// free, for the next peer added (`slot_gone`): the table grows with the most peers
    /// held at once, not with every peer ever held.
    peers: Vec<PeerState>,
    /// Slots whose peer the id map no longer has, waiting for k5-p to hold nothing of it.
    dead_slots: Vec<usize>,
    /// Free slots, taken before the table grows.
    free_slots: Vec<usize>,
    /// Moves on each time a slot is given a peer or freed: a lane whose last look saw
    /// another walks its copies ([`Dataplane::sync_peers_with`]).
    slot_gen: u64,
    by_id: HashMap<[u8; 16], usize>,
    routes: HashMap<IpAddr, usize>,
    out: Output,
    probe_out: Output,
    paths: Paths<OsRandom>,
    wires: Vec<Wire>,
    /// Control frames waiting for a path of their session's table: (when, peer,
    /// session, the sealed packet).
    ctl_wait: Vec<(u64, [u8; 16], u32, Vec<u8>)>,
    /// When each session this loop holds became Established, by its index: for the
    /// debug lines of [`Core::wait_report`] (a session's age when its frames waited).
    session_started: HashMap<u32, u64>,
    /// When a control frame of each session first found a path of its table (Validated
    /// or Suspect, §3), by its index: the same lines' "validated after".
    session_ready: HashMap<u32, u64>,
    /// The relayed path a RESP (or RESP fragment) from each peer came through, and when:
    /// the CONF K5P makes for it in that same instant goes back on it (paths §9, draft 26:
    /// with INITs on more than one relayed path, the one whose INIT was answered).
    resp_via: HashMap<[u8; 16], (SocketAddr, u64)>,
    /// The path manager's count of relayed paths that went back to Probing, as last seen
    /// (relay §3: the re-open runs in the step it changes).
    relayed_restarts_seen: u64,
    /// A member's hubs, each with whether it held a normal session with that hub that
    /// counts (K5P §8.4) when last looked at (relay §3's second case, relay draft 27).
    hub_counted: Vec<([u8; 16], bool)>,
    /// A session with a hub was erased at a member: every admitted hub with no session
    /// left in any slot is connected again at the next pass (Control §4.1: a machine
    /// always has sessions with hubs; Paths §6: the hub session is what a quiet machine
    /// keeps open).
    hub_redial: bool,
    /// A received datagram whose first byte is this panics under the lock (a test's
    /// stand-in for a bug, `Dataplane::panic_on_datagram`). Development only.
    #[cfg(feature = "dev-static-peers")]
    panic_on: Option<u8>,
    /// An inner packet read from the TUN whose last byte is this panics under the lock
    /// (`Dataplane::panic_on_inner`). Development only.
    #[cfg(feature = "dev-static-peers")]
    panic_on_inner: Option<u8>,
    /// The timer pass panics under the lock (`Dataplane::panic_on_timers`). Development
    /// only.
    #[cfg(feature = "dev-static-peers")]
    panic_on_timers: bool,
    ecn: EcnCounts,
    net: Net,
    locals: Vec<Local>,
    /// Socket addresses as the path manager sees them (tests on loopback): `(real,
    /// path)`; empty, every address is itself.
    map: Vec<(SocketAddr, SocketAddr)>,
    traffic_cfg: k5net_traffic::Config,
    mesh: Vec<Prefix>,
    scratch: Box<[u8]>,
    frags: Box<[u8]>,
    frag_at: [(usize, usize); MAX_FRAGMENTS],
    warnings: Vec<String>,
    stats: Stats,
    /// Each lane, by number.
    lanes: Vec<LaneInfo>,
    /// What each lane's sockets are to send, by lane.
    outbox: Vec<Vec<Outgoing>>,
    /// The far side's delivery reports, for each lane's pacers, by lane.
    deliveries: Vec<Vec<Delivery>>,
    /// What every lane put on the wire, by session, lane and counter, and the far side's
    /// lane records taken (§7.3, draft 10; [`lanerec`]). Also each lane's, without this
    /// lock.
    ledgers: Arc<Mutex<Ledgers>>,
    /// The receiving lanes' samples, for this machine's lane records.
    clocks: Clocks,
    /// When the ledgers and the marks' clocks next forget what is idle.
    next_expire: u64,
    /// Sends the wake of a lane whose outbox another lane filled.
    waker: UdpSocket,
    /// This machine's own lane count (Settings::lanes): what it offers and agrees to in
    /// every handshake, the endpoint's `Config::lanes`.
    max_lanes: u8,
    settings: Settings,
    /// `k5net trace`'s ring (off unless a trace runs).
    trace: Arc<TraceRing>,
    /// The share of the send buffer among the lanes that send.
    send_share: Arc<SendShare>,
    /// When the endpoint's timer call last ran, and whether a lane handle was used since
    /// (it then runs again within [`TICK_MS`], `k5p::handle` contract 1).
    last_tick: u64,
    handles_live: bool,
    /// The endpoint's next deadline as last asked (`Endpoint::next_deadline` reads every
    /// receiving lane's state under that lane's lock, so it waits for any lane in the
    /// middle of a batch: asked every pass, it held the shared lock that long, and the
    /// other lanes queued behind it). Asked again when the endpoint was called since
    /// (`ep_dirty`), and at least every `TICK_MS` (what the handles change is acted on
    /// within one tick, handle contract 1).
    ep_deadline: Option<u64>,
    ep_dirty: bool,
    ep_asked: u64,
    /// The peers whose stored pair keys changed (`Event::KeysChanged`) since they were last
    /// taken ([`Dataplane::take_changed_keys`]), and a flag a lane reads without the lock.
    keys_changed: Vec<[u8; 16]>,
    /// The last `HEAD` (control §4.1) this machine's node sent, for a hub's last one on a
    /// door it erases (control §7).
    last_head: Option<Vec<u8>>,
    /// Hints to keep in the key store, or erase (`None`), since they were last taken
    /// (`Wire::Hint`, paths §9): the latest for each peer. Flagged by `keys_dirty`.
    hints_changed: Vec<([u8; 16], Option<k5net_path::Hint>)>,
    keys_dirty: Arc<AtomicBool>,
    /// The drain before an exit ([`Observer::drain_unsent`]): raised while one waits,
    /// read by the lanes without the lock after each send of their outbox.
    drain_asked: Arc<AtomicBool>,
    /// Each drain's number: a lane reports a batch it took at this number or later.
    drain_gen: u64,
    /// Told when a lane has sent a batch it took while a drain waits.
    drained: Arc<std::sync::Condvar>,
    /// When the loop next looks for standing wants to withdraw: the earliest
    /// `wanted_at + WANT_IDLE_MS` of the peers, as last computed (`u64::MAX`: none).
    want_due: u64,
    /// The control plane's inbox (`crate::node::run`), if one is attached: each session
    /// that comes up or is erased, and each control frame that is not the path manager's,
    /// is pushed there.
    node: Option<Arc<crate::node::run::Inbox>>,
    /// The control plane said `Ready`: hubs admitted after it are connected at once.
    node_ready: bool,
    /// The peers the control plane admitted as hubs.
    node_hubs: std::collections::HashSet<[u8; 16]>,
    /// The joiner at control §9.2 step 8: the hub of its join line, tried as a member
    /// (`TryAsMember`, interface v2.14) before any `Ready`, until its `Forget` or its
    /// `Admit` by the roster. Redialled as an admitted hub is after `Ready`.
    trying: std::collections::HashSet<[u8; 16]>,
    /// At a hub: the invites' principals (`invite_id ‖ 0x00 × 8`) this loop holds an entry
    /// for while a join session with one is up (control §9.2: the hub sends `J_NONCE`,
    /// `J_DONE` and the log on it). No `Admit` names a principal, so the entry is made
    /// when the session comes and goes with it: when its LAST session is gone, by any
    /// end (an orderly erase, `REJECT_AFTER`, a previous join session's own end, draft
    /// 64), seen at each `Erased` and by a sweep once a second. At the joiner: its own
    /// principal once its join is over (`join_over`), dropped the same way.
    join_entries: std::collections::HashSet<[u8; 16]>,
    /// At a joiner: the principal of its latest join (`JoinThrough`), which its hub's
    /// list is given for at `J_NONCE` (interface v2.16's `JoinHub`).
    join_principal: Option<[u8; 16]>,
    /// When the join entries are next swept for one with no session left.
    join_sweep_at: u64,
    /// At a hub: invites the control plane said are over (`InviteOver`) while a join
    /// session with their principal was up. Interface v2.6: `InviteOver` does not end the
    /// join session (`J_DONE` or `J_REFUSED` and the joiner's catch-up travel on it after
    /// the invite is over), and k5-p's only way to end an invite (`remove_join`) erases its
    /// sessions; so the invite is removed from k5-p when the last such session ends.
    invites_ending: std::collections::HashSet<[u8; 8]>,
    /// The path size of a peer from the roster: the configuration's `path-ceiling`, which
    /// sized the slots (else the largest static peer's, and at least the floor).
    roster_path: usize,
    node_counts: NodeCounts,
    /// The alarms of wrong pair-key tags, one for each peer (K5P §8.6, draft 104): kept
    /// here, apart from the control plane's, and never saved.
    pair_key_alarms: crate::pair_key_alarm::PairKeyAlarms,
    /// Tests only ([`Observer::hold_owed_events`]): while set, [`Core::tick_now`] does
    /// not run, and the events it would take stay owed for the next call with an output.
    #[cfg(feature = "dev-owed-events")]
    owed_held: bool,
    /// The relay (`spec/k5p-relay-v1.md`, [`crate::relay`]): a hub's table, or a member's
    /// path sets, and what the control plane said for the relay's questions.
    relay: crate::relay::Relay,
    /// A hub's link (relay §6): what it forwards goes at once while the link has room,
    /// and is otherwise queued (at most 1 ms of `link-rate`) and served by sending peer in
    /// turn; `None` at a machine that is no hub.
    relay_link: Option<k5net_relay::fair::Link<QueuedFwd>>,
    /// The access rules on packets (`spec/k5net-policy-v1.md` §3, [`crate::policy`]).
    policy: PacketPolicy,
}

/// How often the access rules' tables are swept of dead entries (they are also dropped
/// when met again, or when a limit is reached).
const POLICY_SWEEP_MS: u64 = 10_000;

/// The access rules as the data loop applies them to every packet: the engine of
/// `spec/k5net-policy-v1.md` §3 (form, flow, fragment table, refusal log, counters),
/// and what it is built from.
///
/// **Before the control plane's first `Policy`** every packet is refused ("not a member":
/// the engine knows no member, this machine included), as §0's default deny says. **In a
/// build with `dev-static-peers`** (development only; a release build with it does not
/// compile) packets pass until a `Policy` is given: static peers have no rules.
struct PacketPolicy {
    engine: PolicyEngine,
    /// The control plane's last `Policy`, if it gave one. Its members carry
    /// `suspended` (interface v2.14): the one source of a suspension for the packet
    /// check and `may_talk`.
    given: Option<(Vec<crate::node::Rule>, Vec<crate::node::PolicyMember>)>,
    /// When the tables are next swept.
    sweep_at: u64,
}

impl PacketPolicy {
    fn new(me: [u8; 16], now_ms: u64) -> PacketPolicy {
        PacketPolicy {
            engine: PolicyEngine::new(me, crate::policy::flow::Limits::default()),
            given: None,
            sweep_at: now_ms + POLICY_SWEEP_MS,
        }
    }

    /// Whether packets are checked: always, but in a `dev-static-peers` build before the
    /// first `Policy`.
    fn on(&self) -> bool {
        !cfg!(feature = "dev-static-peers") || self.given.is_some()
    }

    /// The rules in force, as `Effect::Policy` gave them, its suspended members marked.
    fn rules(&self) -> crate::policy::Rules {
        match &self.given {
            Some((r, m)) => crate::policy::Rules::from_node(r, m),
            None => crate::policy::Rules::default(),
        }
    }

    /// §3 for one packet of the normal session with `peer`.
    fn check(&mut self, now_ms: u64, peer: &[u8; 16], dir: PolicyDir, pkt: &[u8]) -> PolicyVerdict {
        if !self.on() {
            return PolicyVerdict::Pass;
        }
        self.engine.check(now_ms, peer, dir, pkt)
    }
}

/// What the access rules on packets did, at one instant ([`Observer::policy_view`];
/// `spec/k5net-policy-v1.md` §6).
#[derive(Clone, Debug, Default)]
pub struct PolicyView {
    /// Whether packets are checked: always, but in a `dev-static-peers` build before the
    /// control plane's first `Policy`.
    pub on: bool,
    /// Whether the control plane has given its rules (before, every packet is refused).
    pub given: bool,
    /// The rules that apply to this machine, in words.
    pub rules: Vec<String>,
    /// Each peer's counters of what was dropped, by peer.
    pub counts: Vec<([u8; 16], crate::policy::engine::PeerCounts)>,
    /// The refusal log, oldest first (at most 256, at most 32 of one peer).
    pub refusals: Vec<crate::policy::refusal::Refusal>,
    /// Refusals recorded since the start.
    pub recorded: u64,
    /// Entries in the flow table and the fragment table.
    pub flows: usize,
    /// See `flows`.
    pub frags: usize,
}

/// What the control plane's side of the data loop counted (`Observer::node_counts`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeCounts {
    /// Control frames handed to the control plane.
    pub frames: u64,
    /// At a hub: the last `HEAD` sent on a member's door when its suspension ended
    /// (control §7, K5P draft 69), and those k5-p refused (no door session).
    pub door_last_heads: u64,
    /// See `door_last_heads`.
    pub door_last_heads_refused: u64,
    /// Control frames its inbox dropped (full).
    pub frames_dropped: u64,
    /// k5-p's pair-key alarms (`Event::Alarm`: a pair-key tag that did not verify), every
    /// one: the status shows one alarm for each peer (`Observer::pair_key_alarms`), and
    /// this counts on after an alarm is no longer shown.
    pub pair_key_alarms: u64,
    /// Peers added by an `Admit` (from the roster: their slot is the path ceiling's).
    pub admitted_new: u64,
    /// `Admit`s of a peer the data loop doesn't have that could not add it (an inner
    /// address that is another peer's, a hub with no address of a family this machine
    /// has a socket for, a path past the slots). Counted and dropped.
    pub admit_refused: u64,
    /// The node's `Handshake`s (interface v2.15), and of them those the endpoint held
    /// (one under way, or K5P §9.1's back-off).
    pub handshakes_asked: u64,
    /// See `handshakes_asked`.
    pub handshakes_held: u64,
    /// Joins started as a principal (`JoinThrough`).
    pub joins: u64,
    /// Peers admitted whose record lists no suite in common with this machine's (K5P
    /// §4.1): no INIT goes to them. Each is logged (`no-suite-in-common`).
    pub no_suite_in_common: u64,
    /// At a hub: join sessions told to the node with no `JoinFrom` (interface v2.6),
    /// because k5-p named no bound key for the invite or no datagram made the session.
    /// The node counts them too and takes no frame on them. Never seen: a fault here.
    pub join_unbound: u64,
    /// At a hub: join sessions for whose principal the loop made an entry, so that the
    /// hub's frames on the session find a path (the path manager knows only peers it has
    /// an entry for). An entry goes when its last session does.
    pub join_entries: u64,
    /// Join principals' entries dropped (their last session gone): at a hub, and the
    /// joiner's own once its join is over.
    pub join_entries_gone: u64,
    /// Slots freed: their peer gone from the id map and nothing of it left in k5-p.
    pub slots_freed: u64,
    /// At a hub: `InviteOver`s whose removal from k5-p waited for the end of a join
    /// session on the invite (interface v2.6).
    pub invites_held_open: u64,
    /// Peers forgotten.
    pub forgotten: u64,
    /// Hubs tried as a member by a joiner (`TryAsMember`, control §9.2 step 8).
    pub tries_as_member: u64,
    /// At a hub: invites ended in k5-p (`end_invite`: no new join handshake) while their
    /// join session stayed up (K5P §4.9).
    pub invites_ended_open: u64,
    /// `Admit`s whose record k5-p can't take (an ML-KEM key of another length).
    pub bad_records: u64,
}

/// A look at a part of the shared state, held under its lock while it lives: what
/// [`Dataplane::endpoint`] and [`Dataplane::path_manager`] give.
pub struct Shared<'a, X: ?Sized + 'a, E: Entropy> {
    guard: MutexGuard<'a, Core<E>>,
    view: fn(&Core<E>) -> &X,
}

impl<X: ?Sized, E: Entropy> Deref for Shared<'_, X, E> {
    type Target = X;
    fn deref(&self) -> &X {
        (self.view)(&self.guard)
    }
}

/// One lane's data loop. See the module documentation.
pub struct Dataplane<T, E: Entropy> {
    core: Arc<Mutex<Core<E>>>,
    lane: u8,
    tun: T,
    v4: Option<Udp>,
    v6: Option<Udp>,
    /// Lane 0's sockets, for a lane above 0: a packet whose path is lane 0's goes from
    /// there (§5).
    via0: (Option<Udp>, Option<Udp>),
    wake: UdpSocket,
    woken: Arc<AtomicBool>,
    monitor: Option<Monitor>,
    next_net_read: u64,
    layout: Layout,
    tx: TxBatch,
    rx: RxBatch,
    gro: Coalescer,
    peers: Vec<LanePeer>,
    picks: Box<[Pick]>,
    order: Box<[u32]>,
    pace_wake: Option<u64>,
    /// What the lane's sockets are to send now, taken from the shared outbox.
    sendq: Vec<Outgoing>,
    /// A hub's datagrams to forward from this lane's receive batch, where they lie
    /// ([`Fwd`]); room for a whole batch, made once (none with `hub_forward_copy`, or at
    /// a member: everything then goes by the outbox).
    fwd: Vec<Fwd>,
    /// The shared ledgers of what was put on the wire (lane records, §7.3).
    ledgers: Arc<Mutex<Ledgers>>,
    /// Each batch slot's sealed packet, until a socket takes it or it is dropped.
    marks: Box<[Option<Mark>]>,
    /// Packets a socket took since the ledgers were last told.
    sent_marks: Vec<Mark>,
    tx_slots: usize,
    rx_bytes: usize,
    max_segments: usize,
    wait: Wait,
    drain: bool,
    /// The drained reader's send order, by kind: latency this pass, then bulk.
    order_lat: Box<[u32]>,
    order_bulk: Box<[u32]>,
    order_old: Box<[u32]>,
    /// When the lane last read or received something, and whether its pools are given
    /// back.
    last_active: u64,
    quiet: bool,
    stats: Stats,
    timing: bool,
    stages: Stages,
    /// The shared trace ring, looked at without the lock.
    trace: Arc<TraceRing>,
    /// The clock at the last pass, for what is traced outside one.
    last_now: u64,
    /// Until when the TUN is left alone after a failed read ([`TUN_REST_MS`]).
    tun_rest_until: u64,
    /// Failed reads of the TUN in a row ([`TUN_REOPEN_AFTER`]).
    tun_failed_reads: u32,
    /// The earliest the TUN may be reopened again ([`TUN_REOPEN_MIN_MS`]).
    tun_reopen_at: u64,
    /// What the last failed read of the TUN said.
    tun_last_error: String,
    /// The sockets the last send found full, a bit each: lane socket v4 (1) and v6 (2),
    /// lane 0's v4 (4) and v6 (8). The loop waits for them to take more (`POLLOUT`)
    /// rather than try again at once.
    blocked: u8,
    /// Of those, the ones whose send was stopped by `ENOBUFS`: poll(2) may say they are
    /// writable at once (macOS; `k5net_io::macos::udp`), so the loop waits a millisecond
    /// for them instead ([`write_wait`]).
    no_buffers: u8,
    /// The cipher provider, for sealing and opening through handles without the lock.
    p: Selected,
    /// The lane's helper threads for elephant splitting, if it has any.
    helpers: Option<Helpers>,
    /// The packets routed this pass to seal through a handle once the lock is let go,
    /// in the order they were picked (`ndeferred` of them).
    deferred: Box<[Deferred]>,
    ndeferred: usize,
    /// One run's slots, wire lengths and outcomes (sealing through a handle).
    run_slots: Box<[u32]>,
    run_lens: Box<[u32]>,
    outcomes: Box<[Outcome]>,
    /// Indexes into `deferred` of the packets a handle gave back, for the endpoint.
    handed_back: Box<[u32]>,
    nhanded_back: usize,
    /// The receiving handles this lane opens with (at most [`RX_HANDLES`]), and the next
    /// one to replace when it is full.
    rx_handles: Vec<RxLane>,
    rx_next: usize,
    /// What the receiving handles did with each datagram of the batch.
    rx_done: Box<[RxDone]>,
    /// The (session, K5P lane) of IP packets the endpoint opened in the last batch, for
    /// handles to ask for.
    rx_want: Vec<(u32, u8)>,
    /// What the checks of the packets the handles opened counted, for the shared part.
    rx_pend: RxPend,
    /// The share of the send buffer ([`SendShare`]): the shared bits, when this lane last
    /// read from its TUN, the lanes its sockets are set for, and when it looks next.
    send_share: Arc<SendShare>,
    share_last: u64,
    share_n: u32,
    share_next: u64,
    /// The lanes sending, as this lane last looked, for the share of the bound on its
    /// queues (1 with the share off).
    bulk_n: u32,
    /// The lane's peer the last packet a handle opened was from (a batch's are mostly
    /// one peer's).
    rx_peer: usize,
    /// The shared part's [`Core::slot_gen`] when this lane last made its copies.
    slot_gen: u64,
    /// Set by the shared part when a peer's stored pair keys changed: looked at without
    /// the lock ([`Dataplane::take_changed_keys`]).
    keys_dirty: Arc<AtomicBool>,
    /// [`Core::drain_asked`], looked at without the lock after each send of the outbox.
    drain_asked: Arc<AtomicBool>,
    /// [`Core::drain_gen`] when this lane last took its outbox.
    taken_gen: u64,
}

/// How the loop waits for the sockets the last send found full (`blocked`, a bit each),
/// of which `no_buffers` were stopped by `ENOBUFS`: the sockets to wait on for writing
/// (`POLLOUT`), and the deadline, if any. A socket stopped by `ENOBUFS` is not waited on
/// for writing, because poll(2) may say it is writable while its interface's queue is
/// still full and the loop would spin; it is tried again in a millisecond.
fn write_wait(blocked: u8, no_buffers: u8, now_ms: u64) -> (u8, Option<u64>) {
    let nb = blocked & no_buffers;
    (blocked & !nb, (nb != 0).then_some(now_ms + 1))
}

/// Refuses a TUN MTU above what a lane's slot holds: the TUN
/// would hand over packets the batch can't take, and they would be dropped unseen.
pub fn check_tun_mtu(tun_mtu: usize, layout: &Layout) -> io::Result<()> {
    if tun_mtu > layout.max_inner() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the TUN's MTU ({tun_mtu}) is larger than a lane's slot holds ({} bytes of inner \
                 packet in a {}-byte slot): lower the MTU, or give a peer a path size that makes \
                 the slots larger",
                layout.max_inner(),
                layout.slot()
            ),
        ));
    }
    Ok(())
}

/// `addr` as K5P's [`Source`]: IPv4 as an IPv4-mapped IPv6 address.
pub fn source_of(addr: SocketAddr) -> Source {
    let ip = match addr.ip() {
        IpAddr::V4(a) => a.to_ipv6_mapped(),
        IpAddr::V6(a) => a,
    };
    Source {
        addr: ip.octets(),
        port: addr.port(),
    }
}

/// K5P's [`Source`] as a socket address.
pub fn addr_of(s: &Source) -> SocketAddr {
    let ip = Ipv6Addr::from(s.addr);
    match ip.to_ipv4_mapped() {
        Some(v4) => SocketAddr::new(IpAddr::V4(v4), s.port),
        None => SocketAddr::new(IpAddr::V6(ip), s.port),
    }
}

/// Whether an inner packet is UDP (IPv4 protocol 17, or IPv6 next header 17).
fn is_udp(p: &[u8]) -> bool {
    match p.first().map(|b| b >> 4) {
        Some(4) => p.get(9) == Some(&17),
        Some(6) => p.get(6) == Some(&17),
        _ => false,
    }
}

/// The source (`dst = false`) or destination address of an IP packet.
fn ip_addr(pkt: &[u8], dst: bool) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => {
            let at = if dst { 16 } else { 12 };
            let a: [u8; 4] = pkt[at..at + 4].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(a)))
        }
        6 if pkt.len() >= 40 => {
            let at = if dst { 24 } else { 8 };
            let a: [u8; 16] = pkt[at..at + 16].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

fn session_kind(k: Kind) -> SessionKind {
    match k {
        Kind::Normal => SessionKind::Normal,
        Kind::Restricted => SessionKind::Restricted,
        Kind::ControlOnly => SessionKind::ControlOnly,
        Kind::Join => SessionKind::Join,
    }
}

/// An interface address that may carry paths (§7.1): not loopback, not link-local.
fn usable_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => !a.is_loopback() && !a.is_link_local() && !a.is_unspecified(),
        IpAddr::V6(a) => {
            !a.is_loopback() && !a.is_unspecified() && (a.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// Routes `p` through interface `index`: the platform's form (on macOS the utun's link
/// address as the gateway, `RouteForm::Link`).
#[cfg(target_os = "linux")]
fn add_route(p: &Prefix, index: u32) -> Result<(), k5net_io::RouteError> {
    k5net_io::linux::route::add_route(p, index)
}

#[cfg(target_os = "macos")]
fn add_route(p: &Prefix, index: u32) -> Result<(), k5net_io::RouteError> {
    crate::daemon::add_route(p, index)
}

/// The warning a socket's set-up left, if any, as one line.
#[cfg(target_os = "macos")]
fn setup_warning(u: &Udp, _asked: UdpOptions) -> Option<String> {
    u.setup_warning().map(|w| w.to_string())
}

#[cfg(target_os = "linux")]
fn setup_warning(u: &Udp, asked: UdpOptions) -> Option<String> {
    let lost: Vec<&str> = [
        (asked.gso && !u.gso(), "UDP GSO"),
        (asked.gro && !u.gro(), "UDP GRO"),
    ]
    .into_iter()
    .filter_map(|(missing, what)| missing.then_some(what))
    .collect();
    (!lost.is_empty()).then(|| {
        format!(
            "the socket on {} has no {}: sendmmsg/recvmmsg instead (correct, slower)",
            u.local_addr(),
            lost.join(" or ")
        )
    })
}

/// What a hub's relay asks (relay §3 to §7), read from the shared state: the control
/// plane's admissions and rules, k5-p's sessions, and the path manager's pair tables.
struct HubSide<'a> {
    known: &'a HashMap<[u8; 16], crate::relay::Known>,
    policy: &'a crate::relay::Policy,
    ep: &'a Endpoint<RealGate>,
    by_id: &'a HashMap<[u8; 16], usize>,
    peers: &'a [PeerState],
    paths: &'a Paths<OsRandom>,
}

/// True if `session` (this machine's index), or with `None` any session, is a normal
/// session with `peer`: its current one or a previous one still alive (relay §3).
fn normal_session(ep: &Endpoint<RealGate>, peer: &[u8; 16], session: Option<u32>) -> bool {
    Slot::ALL.iter().any(|s| {
        matches!(ep.session(peer, *s), Some((i, Kind::Normal)) if session.is_none_or(|x| x == i))
    })
}

impl HubView for HubSide<'_> {
    fn admitted_member(&self, peer: &[u8; 16]) -> bool {
        crate::relay::admitted_member(self.known, peer)
    }

    fn may_talk(&self, a: &[u8; 16], b: &[u8; 16]) -> bool {
        self.policy.may_talk(a, b)
    }

    /// The lanes its current normal session agreed (`Event::Established`), when it has a
    /// normal session.
    fn normal_lanes(&self, peer: &[u8; 16]) -> Option<u8> {
        if !normal_session(self.ep, peer, None) {
            return None;
        }
        Some(
            self.by_id
                .get(peer)
                .map_or(1, |&k| self.peers[k].lanes.max(1)),
        )
    }

    fn any_session(&self, peer: &[u8; 16]) -> bool {
        Slot::ALL
            .iter()
            .any(|s| self.ep.session(peer, *s).is_some())
    }

    fn confirmed_size(&self, peer: &[u8; 16]) -> u16 {
        self.paths
            .confirmed_size(peer)
            .map_or(k5net_relay::size::FLOOR, |s| {
                u16::try_from(s).unwrap_or(u16::MAX)
            })
    }
}

/// What a member's relay asks (relay §3): may it hold a relayed path to a peer.
struct MemberSide<'a> {
    me: [u8; 16],
    known: &'a HashMap<[u8; 16], crate::relay::Known>,
    policy: &'a crate::relay::Policy,
    paths: &'a Paths<OsRandom>,
    /// This machine itself is suspended ([`crate::relay::Relay::suspended`]).
    suspended: bool,
}

impl MemberView for MemberSide<'_> {
    /// An admitted member (not a hub, not suspended), its relayed lease holds (Control
    /// §6.3: yes, not control-only), and the rules let the two talk; and no notice against
    /// this machine itself is in force (its own `admit` is then no for every member that
    /// is not a hub, Control §6.4; relay draft 22: it needs no relayed path then).
    fn relayed_ok(&self, peer: &[u8; 16]) -> bool {
        !self.suspended
            && crate::relay::admitted_member(self.known, peer)
            && self.paths.leases(peer).1
            && crate::relay::may_hold(self.known, self.policy, &self.me, peer)
    }

    /// This machine's own `admit` for `peer` is not no (Control §6.4; relay draft 16: a
    /// mark is forgotten when it becomes no, whatever caused it). Read from what the
    /// control plane said of the working state, not from the peers the data loop holds:
    /// `peer` is a member in the last `Policy` (the working state's members, the
    /// carried-removal list left out: a removal, a key replacement, a re-root that leaves
    /// it out), not suspended there nor by its last `Admit` (a notice against it), and no
    /// notice against this machine itself is in force (`Effect::Suspended`).
    ///
    /// **Not the rules, and not a lease:** the node also says `Forget` of a peer the rules
    /// give no session (policy §2's table, `k5-node`'s `no_session_by_policy`), and that
    /// peer is still admitted here, since a change of the rules forgets no mark. Its
    /// relayed lease then reaches the data loop only with the `Admit` that comes back with
    /// the rules, which the node gives before the `Policy` (`Node::refresh`): in that step
    /// the rules still forbid the pair, so the marks go and no open is sent, as in the
    /// step the lease returned (EN35 d).
    fn admitted(&self, peer: &[u8; 16]) -> bool {
        !self.suspended
            && self.policy.member(peer).is_some_and(|m| !m.suspended)
            && !self.known.get(peer).is_some_and(|k| k.hub || k.suspended)
    }

    /// The relayed lease for `peer` holds, as the path manager was last told it
    /// (`Admit`'s `data.relayed`); out for a peer the data loop does not hold.
    fn relayed_lease(&self, peer: &[u8; 16]) -> bool {
        self.paths.leases(peer).1
    }

    /// `relayed_ok` fails because the relayed lease alone is out (relay draft 14: a grant
    /// closed for that reason only is marked, and opened when the lease holds again).
    fn lease_out_only(&self, peer: &[u8; 16]) -> bool {
        self.admitted(peer)
            && crate::relay::admitted_member(self.known, peer)
            && !self.paths.leases(peer).1
            && crate::relay::may_hold(self.known, self.policy, &self.me, peer)
    }
}

impl<E: Entropy> Core<E> {
    fn virt(&self, real: SocketAddr) -> SocketAddr {
        self.map
            .iter()
            .find(|(r, _)| *r == real)
            .map_or(real, |(_, v)| *v)
    }

    fn real(&self, virt: SocketAddr) -> SocketAddr {
        self.map
            .iter()
            .find(|(_, v)| *v == virt)
            .map_or(virt, |(r, _)| *r)
    }

    fn sealer(&mut self) -> (EpSealer<'_>, &mut Paths<OsRandom>, &mut Vec<Wire>) {
        (
            EpSealer {
                p: &self.p,
                ep: &mut self.ep,
                out: &mut self.probe_out,
                dirty: &mut self.ep_dirty,
            },
            &mut self.paths,
            &mut self.wires,
        )
    }

    fn add_peer(&mut self, peer: Peer, keys: KeyStore, now_ms: u64) -> io::Result<()> {
        let candidates: Vec<SocketAddr> = std::iter::once(peer.endpoint)
            .chain(peer.also.iter().copied())
            .collect();
        // A static peer has no record: it is taken to list what this machine lists.
        let member =
            Member::new(peer.id, peer.static_key, peer.kem_key.clone()).suites(self.ep.suites());
        self.add_entry(
            Some((member, keys)),
            peer.id,
            peer.inner,
            peer.path_size,
            Candidates::Static(candidates),
            now_ms,
        )
    }

    /// A peer's entry in the data loop, the path manager and (unless `member` is `None`:
    /// a join principal k5-p already holds) the endpoint. A static peer's candidates
    /// must each have a socket of their family; a roster peer's are its hub addresses,
    /// those of a family this machine has no socket for left out.
    fn add_entry(
        &mut self,
        member: Option<(Member, KeyStore)>,
        id: [u8; 16],
        inner_addrs: Vec<IpAddr>,
        path_size: usize,
        candidates: Candidates,
        now_ms: u64,
    ) -> io::Result<()> {
        if inner::inner_max(path_size) > self.layout.max_inner() || self.by_id.contains_key(&id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a peer whose path doesn't fit the lane's slots, or a peer added twice",
            ));
        }
        if inner_addrs.iter().any(|a| self.routes.contains_key(a)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an inner address that is another peer's",
            ));
        }
        let has_family = |c: &Self, a: SocketAddr| {
            let real = c.real(a);
            c.lanes[0]
                .sockets
                .iter()
                .any(|s| s.is_ipv6() == real.is_ipv6())
        };
        let mut kept_hint = None;
        let (candidates, hub) = match candidates {
            Candidates::Static(v) => {
                for c in &v {
                    if !has_family(self, *c) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "no socket of the family of one of the peer's addresses",
                        ));
                    }
                }
                (v, None)
            }
            Candidates::Roster { hub, addrs, hint } => {
                kept_hint = hint;
                let v: Vec<SocketAddr> =
                    addrs.into_iter().filter(|a| has_family(self, *a)).collect();
                if hub && v.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "a hub with no address of a family this machine has a socket for",
                    ));
                }
                (v, Some(hub))
            }
        };
        // A free slot first (a dead one is freed once k5-p holds nothing of its peer).
        let k = self.free_slots.pop().unwrap_or(self.peers.len());
        if let Some((m, keys)) = member {
            // The endpoint acts at the latest instant it was given (K5P draft 69).
            self.ep.clock(now_ms);
            self.ep.set_member(m, keys);
        }
        // K5P §4.8: on a path not confirmed to carry a whole INIT, the handshake goes as
        // fragments. The static `path` says so at first; the path manager decides from
        // its probes after that, and the adapter sets a mark that stands again before
        // K5P drops it. K5P keeps the mark for each address: it is set for each
        // of the peer's addresses here, of which handshakes go to the first the path
        // manager names.
        for c in &candidates {
            self.ep
                .set_small_path(&id, &source_of(*c), inner::small_path(path_size), now_ms);
        }
        for a in &inner_addrs {
            self.routes.insert(*a, k);
        }
        self.by_id.insert(id, k);
        self.slot_gen += 1;
        let state = PeerState {
            id,
            inner: inner_addrs,
            leases: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            hold: Hold::new(self.layout.slot()),
            icmp: RateLimit::new(now_ms),
            refuse_icmp: RateLimit::new(now_ms),
            lanes: 1,
            epoch: 0,
            counts: PeerCounts::default(),
            wanted_at: None,
            stamp: self.slot_gen,
            freed: false,
            hs: Attempts::default(),
        };
        if k == self.peers.len() {
            self.peers.push(state);
        } else {
            self.peers[k] = state;
        }
        // The lanes offered and agreed to: this machine's own count, the endpoint's
        // `Config::lanes` (no `set_lanes`: it never depends on the path).
        self.ep_dirty = true;
        let (mut sealer, paths, wires) = self.sealer();
        match hub {
            None => paths.add_peer(id, candidates, now_ms, &mut sealer, wires),
            Some(hub) => {
                paths.add_roster_peer(id, hub, &candidates, kept_hint, now_ms, &mut sealer, wires)
            }
        }
        self.take_wires(now_ms);
        self.sync_leases(k);
        Ok(())
    }

    /// A peer the roster names and the data loop doesn't have yet, added for an `Admit`:
    /// its inner addresses are the record's (zeros: none), its path the ceiling's, its
    /// pair keys `keys` (from the key file). False, counted, if it can't be.
    fn node_add(
        &mut self,
        peer: &[u8; 16],
        record: &crate::node::PeerRecord,
        kem: Box<[u8; KEM_EK_LEN]>,
        keys: KeyStore,
        hint: Option<(k5net_path::Hint, u64)>,
        now_ms: u64,
    ) -> bool {
        let mut inner_addrs = Vec::new();
        if record.v4 != [0; 4] {
            inner_addrs.push(IpAddr::from(record.v4));
        }
        if record.v6 != [0; 16] {
            inner_addrs.push(IpAddr::from(record.v6));
        }
        let addrs = hub_addrs(record.hub_addr.as_ref());
        // A hub at one of this machine's own addresses (a member or the signer on the
        // hub's host): what it sends the hub comes from the hub's own address, and a
        // path request from there is never answered (paths §2), so no path to the hub is
        // ever validated. Said, not refused: the operator moves it to a host of its own.
        if record.hub && !self.i_am_hub() {
            for a in &addrs {
                let ip = paths::addr_of(*a).ip;
                if self.locals.iter().any(|l| l.addr.ip == ip) {
                    crate::log::warn(
                        "hub-on-own-address",
                        &[
                            ("hub", &crate::hex::encode(peer)),
                            ("addr", &a.to_string()),
                            (
                                "why",
                                &"the hub's address is one of this machine's own: a path \
                                  request from it is never answered (paths §2), so this \
                                  machine never reaches the hub. A member or the signer \
                                  needs an IP address of its own, not the hub's host"
                                    .to_string(),
                            ),
                        ],
                    );
                }
            }
        }
        let m = Member::new(*peer, record.static_key, kem)
            .hub(record.hub)
            .suites(record_suites(record));
        let r = self.add_entry(
            Some((m, keys)),
            *peer,
            inner_addrs,
            self.roster_path,
            Candidates::Roster {
                hub: record.hub,
                addrs,
                hint,
            },
            now_ms,
        );
        match r {
            Ok(()) => {
                self.node_counts.admitted_new += 1;
                true
            }
            Err(e) => {
                self.node_counts.admit_refused += 1;
                crate::log::debug(
                    "admit-refused",
                    &[("peer", &crate::hex::encode(peer)), ("why", &e.to_string())],
                );
                false
            }
        }
    }

    /// `JoinThrough`, at the joiner: k5-p holds the invite's principal with the hub's
    /// key, the data loop an entry for it at the hub's addresses, and a handshake starts.
    fn node_join(
        &mut self,
        hub_static: &[u8; 32],
        hub_addr: &crate::node::HubAddr,
        invite_id: &[u8; 8],
        join_psk: &k5p::keys::Secret,
        now_ms: u64,
    ) {
        let principal = self
            .ep
            .join_through(*hub_static, *invite_id, join_psk.clone());
        self.join_principal = Some(principal);
        self.ep_dirty = true;
        if !self.by_id.contains_key(&principal) {
            let r = self.add_entry(
                None,
                principal,
                Vec::new(),
                self.roster_path,
                Candidates::Roster {
                    hub: true,
                    addrs: hub_addrs(Some(hub_addr)),
                    hint: None,
                },
                now_ms,
            );
            if r.is_err() {
                self.node_counts.admit_refused += 1;
                return;
            }
        }
        self.node_counts.joins += 1;
        let _ = self.connect(&principal, now_ms);
    }

    /// Network changes (see [`Dataplane::network_changed`]); `snap`, a fresh read of every
    /// link and address after `changes` lost some.
    fn network_changed(
        &mut self,
        changes: &Changes,
        snap: Option<Snapshot>,
        kinds: &[(u32, LinkKind)],
        now_ms: u64,
    ) {
        if changes.is_empty() {
            return;
        }
        self.stats.net_changes += 1;
        if let Some(snap) = snap {
            self.stats.net_resyncs += 1;
            self.net.kinds = snap.kinds;
            self.net.addrs = snap.addrs;
            self.net.down = snap
                .links
                .iter()
                .filter(|(_, up)| !up)
                .map(|(i, _)| *i)
                .collect();
            let bound: Vec<IpAddr> = self.bound().map(|a| a.ip()).collect();
            self.net.gone = bound
                .into_iter()
                .filter(|ip| !self.net.addrs.iter().any(|(_, a)| a == ip))
                .collect();
        }
        for c in changes.as_slice() {
            match *c {
                Change::Address {
                    index,
                    addr,
                    present,
                } => {
                    self.net.addrs.retain(|x| *x != (index, addr));
                    self.net.gone.retain(|g| *g != addr);
                    if present {
                        self.net.addrs.push((index, addr));
                    } else if self.bound().any(|b| b.ip() == addr) {
                        self.net.gone.push(addr);
                    }
                }
                Change::Link { index, up } => {
                    self.net.down.retain(|i| *i != index);
                    if !up {
                        self.net.down.push(index);
                    }
                }
                Change::DefaultRoute => {}
            }
        }
        self.net.set_kinds(kinds);
        if let Ok(p) = prefix_lengths() {
            self.net.prefixes = p;
        }
        self.refresh_locals(now_ms);
    }

    /// The prefix length of local address `ip` in the 16-byte form (an IPv4 one is 96
    /// plus its length), from the interfaces; a host prefix if it isn't known.
    fn prefix_of(&self, ip: IpAddr) -> u8 {
        let ip = match ip {
            IpAddr::V4(a) if a.is_unspecified() => return 128,
            IpAddr::V6(a) => a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4),
            v4 => v4,
        };
        self.net
            .prefixes
            .iter()
            .find(|(a, _)| *a == ip)
            .map_or(128, |(a, l)| if a.is_ipv4() { 96 + l } else { *l })
    }

    /// Every lane's sockets' own addresses that are not the unspecified address.
    fn bound(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.lanes
            .iter()
            .flat_map(|l| l.sockets.iter().copied())
            .filter(|a| !a.ip().is_unspecified())
    }

    /// The local id of lane `lane`'s socket of one family's own address.
    fn socket_id(lane: u8, v6: bool) -> LocalId {
        LocalId(1 + 2 * u16::from(lane) + u16::from(v6))
    }

    /// The local addresses for the path manager (§9), lane by lane: each socket's own
    /// address, unless an event said it is gone; for a socket bound to the unspecified
    /// address, each usable interface address of its family on a link that is up, with
    /// the socket's port. Each has its interface's prefix length, so that the
    /// private-range rule (paths §7.1) knows the machine's own prefixes; an address the
    /// interfaces don't list is a host prefix.
    fn compute_locals(&self) -> Vec<Local> {
        let mut out = Vec::new();
        let mut next_id = IFACE_ID_BASE;
        for (lane, info) in self.lanes.iter().enumerate() {
            let lane = lane as u8;
            for real in &info.sockets {
                if !real.ip().is_unspecified() {
                    if !self.net.gone.contains(&real.ip()) {
                        let v = self.virt(*real);
                        out.push(Local {
                            id: Self::socket_id(lane, real.is_ipv6()),
                            lane,
                            addr: paths::addr_of(v),
                            // A test's address map stands for another address: a host
                            // prefix for that one.
                            prefix: if v == *real {
                                self.prefix_of(real.ip())
                            } else {
                                128
                            },
                            kind: self.net.kind_of_ip(real.ip()),
                        });
                    }
                    continue;
                }
                for (index, ip) in &self.net.addrs {
                    if ip.is_ipv6() != real.is_ipv6()
                        || !usable_ip(ip)
                        || self.net.down.contains(index)
                    {
                        continue;
                    }
                    let a = SocketAddr::new(*ip, real.port());
                    out.push(Local {
                        id: LocalId(next_id),
                        lane,
                        addr: paths::addr_of(a),
                        prefix: self.prefix_of(*ip),
                        kind: self.net.kind_of(*index),
                    });
                    next_id += 1;
                }
            }
        }
        out
    }

    fn refresh_locals(&mut self, now_ms: u64) {
        let locals = self.compute_locals();
        if locals == self.locals {
            return;
        }
        self.stats.locals_changed += 1;
        self.locals = locals;
        let locals = std::mem::take(&mut self.locals);
        let (mut sealer, paths, wires) = self.sealer();
        paths.set_locals(&locals, now_ms, &mut sealer, wires);
        self.locals = locals;
        self.take_wires(now_ms);
    }

    /// The local id a datagram from `real` arrived at on lane `lane`: that lane's socket
    /// address of its family; or, for a socket bound to the unspecified address, the
    /// lane's interface address the kernel says it arrived at (`arrived`: `IP_PKTINFO`,
    /// ), and if it didn't say, the lane's first interface address of the family.
    fn local_for(&self, real: SocketAddr, lane: u8, arrived: Option<IpAddr>) -> LocalId {
        let id = Self::socket_id(lane, real.is_ipv6());
        if self.locals.iter().any(|l| l.id == id) {
            return id;
        }
        let same_family = |l: &&Local| l.lane == lane && socket_v6(l) == real.is_ipv6();
        if let Some(ip) = arrived {
            let want = paths::addr_of(SocketAddr::new(ip, 0)).ip;
            if let Some(l) = self
                .locals
                .iter()
                .filter(same_family)
                .find(|l| l.addr.ip == want)
            {
                return l.id;
            }
        }
        self.locals.iter().find(same_family).map_or(id, |l| l.id)
    }

    /// An envelope (first byte `0x08`) lane `lane` received from `from` (a path address)
    /// into its receive slot `slot`: relay §4 steps 1 to 6
    /// ([`k5net_relay::hub::Hub::forward`]). When the hub's path to the receiver goes from
    /// this lane's own socket and is not Suspect, the datagram is left where it lies, in
    /// `fwd` (while it has room), and the lane sends it from there after the lock is let
    /// go, in a GSO run with the others that go the same way, its ticket checked again
    /// first (step 7; job 31). Otherwise the same bytes are copied into the outbox of the
    /// lane whose socket that path names (and its copy's, while that path is Suspect),
    /// with the ticket the lane checks again when it takes its outbox.
    fn relay_in(
        &mut self,
        lane: u8,
        slot: usize,
        datagram: &[u8],
        from: SocketAddr,
        fwd: &mut Vec<Fwd>,
        now_ms: u64,
    ) {
        let Some(hub) = self.relay.hub.as_mut() else {
            return;
        };
        let paths = &self.paths;
        let r = hub.forward(
            datagram,
            now_ms,
            &mut |a| paths.validated_source(a, from),
            &mut |b| {
                paths
                    .confirmed_size(b)
                    .map(|s| u16::try_from(s).unwrap_or(u16::MAX))
            },
        );
        let Ok(f) = r else {
            self.relay.counts.forward_dropped += 1;
            return;
        };
        let largest = hub.largest_forwarded();
        let Some((o, second)) = self.paths.forward_route(&f.to, f.lane, f.fragment, now_ms) else {
            self.relay.counts.forward_dropped += 1;
            return;
        };
        let to = self.real(o.to);
        // Relay §6: the link. While it has room and nothing waits, the datagram goes at
        // once (below); otherwise it waits in the fair queue for its sender's turn. The
        // queue and the link's bucket are never shorter than one datagram of the largest
        // size the hub forwards now (§6, draft 23).
        let len = datagram.len() as u64;
        if let Some(link) = self.relay_link.as_mut() {
            link.fit(largest);
        }
        if let Some(link) = self.relay_link.as_mut()
            && !link.now(len, now_ms)
        {
            let second = second.map(|o2| (o2.socket_lane, self.real(o2.to), o2.df));
            let item = QueuedFwd {
                bytes: datagram.to_vec(),
                lane: o.socket_lane,
                to,
                df: o.df,
                second,
                ticket: f.ticket,
            };
            let link = self.relay_link.as_mut().expect("the link");
            let dropped = link.queue(f.from, item, len);
            self.relay.counts.link_queued += 1;
            self.relay.counts.link_dropped += dropped.len() as u64;
            self.relay_arm(now_ms);
            return;
        }
        // The lane whose socket sends it (`send_forwarded`'s rule).
        let by = if usize::from(o.socket_lane) < self.outbox.len() {
            o.socket_lane
        } else {
            0
        };
        let own = by == lane;
        if second.is_none() && own && fwd.len() < fwd.capacity() {
            fwd.push(Fwd {
                slot: slot as u32,
                to,
                df: o.df,
                ticket: f.ticket,
            });
        } else {
            if let Some(o2) = second {
                let to = self.real(o2.to);
                self.send_forwarded(o2.socket_lane, datagram.to_vec(), to, o2.df, f.ticket);
            }
            self.send_forwarded(o.socket_lane, datagram.to_vec(), to, o.df, f.ticket);
            self.relay.counts.forward_copied += 1;
        }
        self.relay.counts.forwarded += 1;
        if f.fragment {
            self.relay.counts.forwarded_df_clear += 1;
        }
        self.relay_arm(now_ms);
    }

    /// An envelope a member's lane received from `from` (a path address) into receive slot
    /// `i` (relay §4, a peer's steps): (1) `from` is on a Validated or Suspect path of the
    /// machine's session with a hub; (2) its `path_id` is a `recv_id` that hub granted,
    /// which names the other peer, the lane and the source's name (§5); (3) the inner
    /// packet goes to k5-p's relayed entry under that name, opened where it lies; (4) k5-p
    /// itself takes only the principal the set names (it is given that peer, and drops
    /// any other's packet before opening, answering or acting on it, counted in its
    /// `relay_wrong_principal`), so everything it hands
    /// up is that peer's, which a debug build asserts; (5) what passes
    /// is recorded on that relayed path, and an IP packet is delivered only if the relayed
    /// lease holds (`Paths::data_in` by the name). Replies go back by the name, in an
    /// envelope under this machine's `send_id` ([`wrap_relayed`](Self::wrap_relayed)).
    #[allow(clippy::too_many_arguments)]
    fn relay_member_in(
        &mut self,
        rx: &mut RxBatch,
        i: usize,
        lane: u8,
        local: LocalId,
        from: SocketAddr,
        out: &mut Output,
        now_ms: u64,
    ) {
        use k5net_relay::envelope::{HEADER, parse_at_peer};
        let Ok(e) = parse_at_peer(rx.datagram(i)) else {
            self.relay.counts.member_malformed += 1;
            return;
        };
        // What the relayed path carried is the inner K5P packet: a relayed path's sizes are
        // K5P packets' (relay §5: "the datagram on each leg is 10 bytes more"). So a size
        // probe's answer names the size it was sent at (Paths §8), and the bytes the path
        // is credited with are the sender's. (With the envelope counted, every raise was
        // answered 10 bytes long and never matched:.)
        let len = rx.datagram(i).len() - HEADER;
        let path_id = e.path_id;
        let paths = &self.paths;
        let Some(hub) = self
            .node_hubs
            .iter()
            .copied()
            .find(|h| paths.validated_source(h, from))
        else {
            self.relay.counts.member_not_hub += 1;
            return;
        };
        let Some((named, _, name)) = self.relay.member.inbound(&hub, &path_id) else {
            self.relay.counts.member_unknown_id += 1;
            return;
        };
        let rname = paths::relay_name(&name);
        // Fail-closed: the name must be one of the path table's relayed paths. A name it
        // does not hold would be taken by `Paths::via_of` for a direct packet from that
        // address, and the direct lease would judge it (PN55's rule, misapplied): so it is
        // dropped here, before k5-p sees it, and counted.
        if !self.paths.holds_relayed(rname) {
            self.relay.counts.member_no_path += 1;
            return;
        }
        // Paths §9: a RESP's relayed path is where the CONF goes.
        let inner = &rx.datagram(i)[HEADER..];
        let resp = match PacketType::of(inner) {
            Ok(PacketType::Resp) => true,
            Ok(PacketType::Fragment) => k5p::wire::Fragment::parse(inner)
                .is_ok_and(|f| f.of() == k5p::wire::FragmentOf::Resp),
            _ => false,
        };
        if resp {
            self.resp_via.insert(named, (rname, now_ms));
        }
        out.clear();
        self.ep_dirty = true;
        let opened = self.ep.relayed_datagram_in_place(
            &self.p,
            &mut rx.datagram_mut(i)[HEADER..],
            Source {
                addr: name,
                port: 0,
            },
            &named,
            now_ms,
            &mut self.entropy,
            out,
        );
        self.relay.counts.member_in += 1;
        // Step 4 is k5-p's: nothing it hands up is another peer's.
        debug_assert!(
            out.probes.iter().all(|d| d.peer == named)
                && out.heard.iter().all(|h| h.peer == named)
                && out.control.iter().all(|c| c.peer == named)
                && opened.as_ref().is_none_or(|o| o.peer == named),
            "k5-p handed up another peer's packet from a relayed path"
        );
        if let Some(o) = opened {
            let plain = o.plaintext.start + HEADER..o.plaintext.end + HEADER;
            self.deliver(
                rx, i, o.peer, o.session, o.lane, plain, local, rname, len, now_ms,
            );
        }
        self.take_output(out, Some((lane, local, rname, len)), now_ms);
    }

    /// A datagram for `to`: unchanged, or, when `to` is the name a granted relayed path is
    /// sent under (relay §5), wrapped in an envelope under that lane's `send_id` (§1) and
    /// addressed to the hub, where this machine's path to it goes. `None` (counted) if
    /// that set or the path to the hub is gone.
    fn wrap_relayed(&mut self, bytes: Vec<u8>, to: SocketAddr) -> Option<(Vec<u8>, SocketAddr)> {
        let Some(r) = self.relay_route(to) else {
            return Some((bytes, to));
        };
        let (send_id, hub) = r?;
        self.relay.counts.wrapped += 1;
        Some((k5net_relay::envelope::wrap(send_id, &bytes), hub))
    }

    /// Where a datagram for `to` goes when `to` is the name a granted relayed path is sent
    /// under (relay §5): the `send_id` its envelope carries and the hub's address, where
    /// this machine's path to it goes. `None` if `to` is no such name; `Some(None)`
    /// (counted) if that set or the path to the hub is gone.
    #[allow(clippy::option_option)]
    fn relay_route(&mut self, to: SocketAddr) -> Option<Option<(PathId8, SocketAddr)>> {
        let IpAddr::V6(v) = to.ip() else {
            return None;
        };
        let name = v.octets();
        if name[0] != k5net_relay::name::FIRST {
            return None;
        }
        let Some((hub, _, lane, send_id)) = self.relay.member.route(&name) else {
            self.relay.counts.wrap_no_set += 1;
            return Some(None);
        };
        // The hub's socket of the relayed path's own lane, so that the hub forwards it from
        // the socket it came in on (no copy); lane 0's if that lane has no path to it.
        let Some(h) = self.paths.remote_toward(&hub, lane) else {
            self.relay.counts.wrap_no_hub_path += 1;
            return Some(None);
        };
        Some(Some((send_id, self.real(h))))
    }

    /// This machine wants peer `k` (a session, or data for it): a member asks each hub it
    /// has a normal session with for a relayed path to it, when it may hold one (relay §3:
    /// admitted, its relayed lease holds, the rules let them talk). `Member::want` sends
    /// nothing for a set it holds, a request in flight, or a wait after a refusal.
    fn relay_want(&mut self, k: usize, now_ms: u64) {
        if self.relay.hub.is_some() {
            return;
        }
        let peer = self.peers[k].id;
        let view = MemberSide {
            me: self.relay.me,
            known: &self.relay.known,
            policy: &self.relay.policy,
            paths: &self.paths,
            suspended: self.relay.suspended,
        };
        if !view.relayed_ok(&peer) {
            return;
        }
        // Relay §3: the lanes it offers in a handshake (the relay takes at most 4).
        let lanes = self.max_lanes;
        let hubs: Vec<[u8; 16]> = self
            .node_hubs
            .iter()
            .copied()
            .filter(|h| normal_session(&self.ep, h, None))
            .collect();
        let mut out = Vec::new();
        for h in hubs {
            out.extend(self.relay.member.want(&h, &peer, lanes, now_ms));
        }
        if !out.is_empty() {
            self.relay_send(out, now_ms);
            self.relay_arm(now_ms);
        }
    }

    /// A member's normal session with `hub` is Established: every peer this machine wants
    /// (it has a session with it, or something for it) and may hold a relayed path to is
    /// asked for at this hub too, where it holds no set and has no request in flight
    /// (relay §3's first case: it needs the path and has no set at that hub).
    ///
    /// [`relay_want`](Self::relay_want) asks only the hubs it has a normal session with at
    /// that moment, and runs only when data is held or a session is asked for; and
    /// [`Member::hub_session`](k5net_relay::member::Member::hub_session) opens again only
    /// pairs it once asked that hub for. So a hub whose session came up after the pair's
    /// data had found its way through another hub was never asked: the member held no set
    /// there, and when that hub restarted no relayed path of it went to Probing and no
    /// open of §3's third case came (a gate run's EN29 and EN30, where the
    /// first open after the restart came only from the other hub's crash, and one member
    /// made no new session with the restarted hub at all).
    fn relay_want_at(&mut self, hub: &[u8; 16], now_ms: u64) {
        if self.relay.hub.is_some() {
            return;
        }
        let lanes = self.max_lanes;
        let mut out = Vec::new();
        for k in 0..self.peers.len() {
            let peer = self.peers[k].id;
            if self.node_hubs.contains(&peer) || self.by_id.get(&peer) != Some(&k) {
                continue;
            }
            let wanted = self.peers[k].wanted_at.is_some()
                || Slot::ALL
                    .iter()
                    .any(|s| self.ep.session(&peer, *s).is_some());
            let view = MemberSide {
                me: self.relay.me,
                known: &self.relay.known,
                policy: &self.relay.policy,
                paths: &self.paths,
                suspended: self.relay.suspended,
            };
            if wanted && view.relayed_ok(&peer) {
                out.extend(self.relay.member.want(hub, &peer, lanes, now_ms));
            }
        }
        if !out.is_empty() {
            self.relay_send(out, now_ms);
            self.relay_arm(now_ms);
        }
    }

    /// The two names (§5) of lane `lane` of the set this member holds for `peer` at `hub`:
    /// the one it sends under (from the lane's `send_id`) and the one it receives under
    /// (from its `recv_id`).
    fn relay_names(
        &self,
        hub: &[u8; 16],
        peer: &[u8; 16],
        lane: u8,
    ) -> Option<([u8; 16], [u8; 16])> {
        let m = &self.relay.member;
        let held = m.held(hub, peer)?;
        let (_, sn) = m.outbound(&self.p, hub, peer, lane)?;
        let (_, _, rn) = m.inbound(hub, &held.ids[usize::from(lane)].recv_id)?;
        Some((sn, rn))
    }

    /// A member's relayed paths in the path manager follow the sets it holds: a path for
    /// each lane of each set, named by §5, and none for a set erased or a lane gone. Relay
    /// draft 18, §3 "Another `set_no`" (EN38), lane by lane: a lane of a new set is the
    /// old lane's path, and keeps its state, only if BOTH its names are the old ones; a
    /// lane that repeats its `send_id` with another `recv_id`, or the other way, gets a new
    /// path in Probing and its old one is removed, so no path keeps a name the set no
    /// longer receives or sends under; the set's other lanes keep theirs. A lane the set
    /// did not have before (a set of more lanes) is a new path. Relay draft 19 (EN39): each
    /// lane is judged by its own two ids against its own old path, so no path moves
    /// between lanes. Relay draft 20 (EN40): the paths removed forget K5P's `small_path`
    /// mark for their names in this step, and keep the cookie ([`Paths::relay_change`]).
    fn relay_sync_paths(&mut self, now_ms: u64) {
        if self.relay.hub.is_some() {
            return;
        }
        let have = self.paths.relays();
        let mut down: Vec<([u8; 16], [u8; 16], u8)> = Vec::new();
        for (hub, peer, lane, send, recv) in &have {
            let same = self.relay_names(hub, peer, *lane).is_some_and(|(s, r)| {
                paths::relay_name(&s) == *send && paths::relay_name(&r) == *recv
            });
            if !same && !down.contains(&(*peer, *hub, *lane)) {
                down.push((*peer, *hub, *lane));
            }
        }
        let mut up = Vec::new();
        for (hub, peer) in self.relay.member.pairs() {
            let Some(held) = self.relay.member.held(&hub, &peer) else {
                continue;
            };
            for l in 0..held.lanes {
                if have.iter().any(|r| r.0 == hub && r.1 == peer && r.2 == l)
                    && !down.contains(&(peer, hub, l))
                {
                    continue;
                }
                if let Some((send, recv)) = self.relay_names(&hub, &peer, l) {
                    up.push(paths::RelayLane {
                        peer,
                        hub,
                        lane: l,
                        size: usize::from(held.size),
                        send,
                        recv,
                    });
                }
            }
        }
        if down.is_empty() && up.is_empty() {
            return;
        }
        let (mut sealer, paths, wires) = self.sealer();
        paths.relay_change(&down, &up, now_ms, &mut sealer, wires);
        self.take_wires(now_ms);
    }

    /// What the hub's link has room for now (relay §6), by sending peer in turn, into the
    /// outboxes of the lanes whose sockets send it; checked again at the flush (§4 step
    /// 7) like any forwarded datagram.
    fn relay_link_drain(&mut self, now_ms: u64) {
        let Some(link) = self.relay_link.as_mut() else {
            return;
        };
        if link.queued() == 0 {
            return;
        }
        for q in link.ready(now_ms, |q| q.bytes.len() as u64) {
            if let Some((lane, to, df)) = q.second {
                self.send_forwarded(lane, q.bytes.clone(), to, df, q.ticket);
            }
            self.send_forwarded(q.lane, q.bytes, q.to, q.df, q.ticket);
            self.relay.counts.link_sent += 1;
            self.relay.counts.forwarded += 1;
        }
    }

    /// Puts a datagram the hub forwards in lane `lane`'s outbox, with its ticket.
    fn send_forwarded(&mut self, lane: u8, bytes: Vec<u8>, to: SocketAddr, df: Df, t: Ticket) {
        let lane = if usize::from(lane) < self.outbox.len() {
            usize::from(lane)
        } else {
            0
        };
        self.outbox[lane].push(Outgoing {
            to,
            df,
            bytes,
            session: None,
            via0: false,
            ticket: Some(t),
        });
    }

    /// A relay frame (`0x38`-`0x3C`) from `peer` on `session` (relay §3): a hub's
    /// `RELAY_OPEN` and `RELAY_CLOSE`, a member's grants, refusals, closes and sizes. What
    /// it answers goes out on each peer's current normal session.
    fn relay_frame(&mut self, peer: &[u8; 16], session: u32, ctype: u8, body: &[u8], now_ms: u64) {
        self.relay.counts.frames_in += 1;
        let Ok(f) = RelayFrame::decode(ctype, body) else {
            self.relay.counts.frames_malformed += 1;
            return;
        };
        let normal = normal_session(&self.ep, peer, Some(session));
        let (change, out) = if self.relay.hub.is_some() {
            let (hub, view) = self.hub_side();
            (
                RelayChange::None,
                hub.frame(peer, normal, &f, now_ms, &view, &mut OsRandom),
            )
        } else {
            let from_hub = normal && self.relay.known.get(peer).is_some_and(|k| k.hub);
            let Core {
                relay, paths, p, ..
            } = self;
            let crate::relay::Relay {
                member,
                known,
                policy,
                me,
                suspended,
                ..
            } = relay;
            let view = MemberSide {
                me: *me,
                known,
                policy,
                paths,
                suspended: *suspended,
            };
            // A set stored or erased is applied to the path manager by
            // `relay_sync_paths` below; a new size here.
            member.frame(&*p, peer, from_hub, &f, now_ms, &view)
        };
        self.relay_send(out, now_ms);
        self.relay_sync_paths(now_ms);
        match change {
            RelayChange::Size { hub, peer, size } => {
                // The hub's figure bounds the set's relayed paths; what each carries below
                // it is what its own probes confirm (§5: the smaller of the two).
                let (mut sealer, paths, wires) = self.sealer();
                paths.relay_size(peer, hub, usize::from(size), now_ms, &mut sealer, wires);
                self.take_wires(now_ms);
            }
            RelayChange::Repeated { hub, peer } => {
                // The same set_no again (relay draft 27, EN19): the set's paths in Probing
                // start their schedule again, so one open after a gap starts the stopped
                // paths at both peers at once.
                let (mut sealer, paths, wires) = self.sealer();
                paths.relay_repeated(peer, hub, now_ms, &mut sealer, wires);
                self.take_wires(now_ms);
            }
            _ => {}
        }
        self.relay_arm(now_ms);
    }

    /// The hub's table and what it asks of the shared state, borrowed apart.
    /// A member's relay and what it asks of this machine's state ([`MemberSide`]).
    fn member_side(&mut self) -> (&mut k5net_relay::member::Member, MemberSide<'_>) {
        let Core { relay, paths, .. } = self;
        let crate::relay::Relay {
            member,
            known,
            policy,
            me,
            suspended,
            ..
        } = relay;
        (
            member,
            MemberSide {
                me: *me,
                known,
                policy,
                paths,
                suspended: *suspended,
            },
        )
    }

    fn hub_side(&mut self) -> (&mut k5net_relay::hub::Hub, HubSide<'_>) {
        let Core {
            relay,
            ep,
            by_id,
            peers,
            paths,
            ..
        } = self;
        let crate::relay::Relay {
            hub, known, policy, ..
        } = relay;
        (
            hub.as_mut().expect("a hub's relay"),
            HubSide {
                known,
                policy,
                ep,
                by_id,
                peers: peers.as_slice(),
                paths,
            },
        )
    }

    /// The relay's frames, each on its peer's current normal session (relay §3: k5-p's
    /// `send_control` takes the current session first).
    fn relay_send(&mut self, frames: Vec<([u8; 16], RelayFrame)>, now_ms: u64) {
        for (peer, f) in frames {
            match self.node_send(&peer, f.ctype(), &f.encode(), now_ms) {
                Ok(()) => self.relay.counts.frames_out += 1,
                Err(_) => self.relay.counts.frames_refused += 1,
            }
        }
    }

    /// The working state changed (an `Admit`, a `Forget`, a `Policy`): every set is
    /// checked again in this same step, before the next datagram is handled (relay §7,
    /// RL2). At a hub a set whose peer is no longer an admitted member, or whose pair may
    /// no longer talk, dies with `RELAY_CLOSE`s. At a member every set at a hub it no
    /// longer admits is erased, and every set naming a peer for which its `admit` on a
    /// relayed path is no longer yes is erased with `RELAY_CLOSE` to its hub (§7): the
    /// peer is no longer an admitted member, the rules no longer let them talk, **or its
    /// relayed lease for the peer ran out** (relay draft 12, §3's "yes, not control-only":
    /// the control plane's `Admit` with the lease out comes here). A grant that comes while
    /// the lease is out is closed and nothing of the pair is kept (§3, `Member::frame`).
    ///
    /// **Relay draft 14:** a grant closed because the relayed lease alone was out marked
    /// its pair and hub. The `Admit` that brings the lease back comes here too: in that
    /// same step the member opens each marked pair at each marked hub it holds a normal
    /// session with and no set there (`Member::lease_back`), and a removed or suspended
    /// peer's marks are forgotten.
    fn relay_recheck(&mut self, now_ms: u64) {
        let out = if self.relay.hub.is_some() {
            let (hub, view) = self.hub_side();
            let before = hub.sets();
            let out = hub.recheck(&view);
            let gone = before - hub.sets();
            self.relay.counts.recheck_deleted += gone as u64;
            out
        } else {
            let mut out = Vec::new();
            let Core {
                relay,
                paths,
                ep,
                max_lanes,
                ..
            } = self;
            let crate::relay::Relay {
                member,
                known,
                policy,
                me,
                suspended,
                ..
            } = relay;
            let view = MemberSide {
                me: *me,
                known,
                policy,
                paths,
                suspended: *suspended,
            };
            // Relay draft 18 (EN37): a notice against this machine itself puts it behind
            // the door with every hub. Its ids for every set at every hub, its wants and
            // its marks are erased in this step (its paths by `relay_sync_paths` below),
            // and nothing is sent: no `RELAY_CLOSE`, since the door carries no relay
            // frame (§3); each hub ends the set by its own `admit` for this machine.
            member.set_behind(*suspended);
            for (hub, peer) in member.pairs() {
                if !known.get(&hub).is_some_and(|k| k.hub && !k.suspended) {
                    member.hub_gone(&hub);
                } else if !view.relayed_ok(&peer) {
                    out.extend(member.close(&hub, &peer));
                }
            }
            // Relay draft 22 (§3, the list of opens): a peer for which its own `admit` on a
            // relayed path is no longer yes is needed no more. Its wants go at every hub,
            // with any request in flight and its resends, so that nothing opens for it by
            // any case (a resend, the open after a gap, an old want when the `admit` is yes
            // again); a wait of §3 for the pair stays.
            member.forget_wants(&view);
            let ep: &Endpoint<RealGate> = ep;
            let normal = |h: &[u8; 16]| normal_session(ep, h, None);
            out.extend(member.lease_back(&view, *max_lanes, now_ms, &normal));
            out
        };
        self.relay_send(out, now_ms);
        self.relay_sync_paths(now_ms);
        self.relay_arm(now_ms);
    }

    /// The relay's timers wanted: every [`crate::relay::TICK_MS`] while a hub holds a set or
    /// a member holds or wants one.
    fn relay_arm(&mut self, now_ms: u64) {
        let busy = match &self.relay.hub {
            Some(h) => h.sets() > 0,
            None => !self.relay.member.is_idle(),
        };
        self.relay.due = if busy {
            Some(self.relay.due.unwrap_or(now_ms + crate::relay::TICK_MS))
        } else {
            None
        };
    }

    /// The relay's timers, when due: a hub's §7 rows (no session for 30 seconds, nothing
    /// forwarded for 300) and its sizes (§5); a member's resends (§3). True if they ran.
    fn relay_timers(&mut self, now_ms: u64) -> bool {
        if self.relay.due.is_none_or(|t| now_ms < t) {
            return false;
        }
        self.relay.due = None;
        let out = if self.relay.hub.is_some() {
            let (hub, view) = self.hub_side();
            hub.tick(now_ms, &view)
        } else {
            // For each set: whether a relayed path of it is in Probing, whether one of
            // those worked since the grant, and since when that has held while this
            // machine's own path to the hub is Validated (§3's third and fourth cases).
            let mut probing = std::mem::take(&mut self.relay.probing);
            let pairs = self.relay.member.pairs();
            probing.retain(|k, _| pairs.contains(k));
            let mut stuck = HashMap::new();
            for (hub, peer) in pairs {
                let hub_ok = self.paths.remote_toward(&hub, 0).is_some();
                match self.paths.relayed_probing(&hub, &peer) {
                    Some(worked) => {
                        let since = if hub_ok {
                            Some(*probing.entry((hub, peer)).or_insert(now_ms))
                        } else {
                            probing.remove(&(hub, peer));
                            None
                        };
                        stuck.insert((hub, peer), k5net_relay::member::Stuck { since, worked });
                    }
                    None => {
                        probing.remove(&(hub, peer));
                    }
                }
            }
            let (member, view) = self.member_side();
            let paths = view.paths;
            // Relay draft 22: nothing, by any case, for a peer `view` does not let it hold a
            // relayed path to.
            let out = member.tick(now_ms, &view, &|h, p| stuck.get(&(*h, *p)).copied(), &|h| {
                paths.remote_toward(h, 0).is_some()
            });
            self.relay.probing = probing;
            // Relay §3: a pair this machine wants and holds no set for at a hub it has a
            // normal session with is asked for there, each second, unless a request is in
            // flight or a refusal's wait (codes 3 and 4) has not ended: "asked again at
            // the next need, not sooner than 10 seconds later". Nothing else asks again
            // once the pair's data goes through another hub.
            let hubs: Vec<[u8; 16]> = self
                .node_hubs
                .iter()
                .copied()
                .filter(|h| normal_session(&self.ep, h, None))
                .collect();
            for h in hubs {
                self.relay_want_at(&h, now_ms);
            }
            out
        };
        self.relay_send(out, now_ms);
        self.relay_sync_paths(now_ms);
        self.relay_arm(now_ms);
        true
    }

    /// The control plane's `Policy`: the rules the relay asks `may_talk` of; every set is
    /// checked again (relay §7).
    fn node_policy(
        &mut self,
        rules: &[crate::node::Rule],
        members: &[crate::node::PolicyMember],
        now_ms: u64,
    ) {
        self.policy.given = Some((rules.to_vec(), members.to_vec()));
        self.policy_changed(now_ms);
    }

    /// The working state changed for the access rules (a `Policy`, or a peer suspended,
    /// forgotten or admitted again): the relay's `may_talk` and the packet engine take the
    /// new rules, every flow is checked again opener by opener and the entries of
    /// suspended and forgotten peers go (policy §4.2), and every relayed set is checked
    /// again (relay §7).
    fn policy_changed(&mut self, now_ms: u64) {
        let rules = self.policy.rules();
        self.relay.policy = rules.clone();
        self.policy.engine.set_rules(rules, now_ms);
        self.relay_recheck(now_ms);
    }

    /// Peer `k`'s packet `pkt` was refused by the access rules at §3.2 step 3 ("no rule"
    /// or "the peer may not talk"): at most 10 times a second for the peer, an ICMP
    /// "administratively prohibited", from the refused packet's destination to its source.
    /// Going `In`, it is sealed to the peer on lane 0 (as a fragment is: `seal_one`); going
    /// `Out`, it is written into `scratch` for the lane to hand to the local sender, and its
    /// length returned. These answers are the daemon's: they don't pass §3 on their way.
    fn policy_answer(
        &mut self,
        k: usize,
        dir: PolicyDir,
        pkt: &[u8],
        now_ms: u64,
    ) -> Option<usize> {
        if !self.peers[k].refuse_icmp.take(now_ms) {
            self.stats.policy_icmp_limited += 1;
            return None;
        }
        let Some(n) = inner::icmp_prohibited(pkt, &mut self.scratch) else {
            self.stats.policy_icmp_limited += 1;
            return None;
        };
        if dir == PolicyDir::Out {
            return Some(n);
        }
        let padded = n.next_multiple_of(16);
        self.frags[..n].copy_from_slice(&self.scratch[..n]);
        self.frags[n..padded].fill(0);
        if matches!(
            self.seal_one(k, OneOff::Fragment(0, padded), now_ms),
            OneOffResult::Done
        ) {
            self.stats.policy_icmp_peer += 1;
        }
        None
    }

    /// The receiver's check (policy §3, "in") of the IP packet `pkt` opened from `peer`:
    /// true if it may go to the TUN. A refused one is counted, and answered if §3.2 says.
    fn policy_in(&mut self, peer: &[u8; 16], pkt: &[u8], now_ms: u64) -> bool {
        match self.policy.check(now_ms, peer, PolicyDir::In, pkt) {
            PolicyVerdict::Pass => true,
            PolicyVerdict::Drop(why) => {
                self.stats.policy_in_dropped += 1;
                if why.answered()
                    && let Some(&k) = self.by_id.get(peer)
                {
                    self.policy_answer(k, PolicyDir::In, pkt, now_ms);
                }
                false
            }
        }
    }

    /// The control plane's `Send`: one control message on the peer's best session, its
    /// datagrams to lane 0's outbox (`take_wires` sends the path manager's the same way).
    fn node_send(
        &mut self,
        peer: &[u8; 16],
        ctype: u8,
        body: &[u8],
        now_ms: u64,
    ) -> Result<(), Refused> {
        let mut out = std::mem::take(&mut self.out);
        out.clear();
        self.ep_dirty = true;
        let r = self.ep.send_control(
            &self.p,
            peer,
            &ControlOut { ctype, body },
            now_ms,
            &mut self.entropy,
            &mut out,
        );
        let mut sends = std::mem::take(&mut out.send);
        for d in sends.drain(..) {
            self.send_datagram(d, 0, now_ms);
        }
        out.send = sends;
        // Anything else the call gave (an event that rode on it) is acted on.
        self.take_output(&mut out, None, now_ms);
        self.out = out;
        self.take_wires(now_ms);
        r
    }

    /// One `Endpoint::tick` at `now_ms`, its output acted on: the events a call with no
    /// output of its own left for the next (`set_member`, `set_suspended`).
    fn tick_now(&mut self, now_ms: u64) {
        self.ep_dirty = true;
        #[cfg(feature = "dev-owed-events")]
        if self.owed_held {
            return;
        }
        self.resends_due(now_ms);
        let mut out = self.ep.tick(&self.p, now_ms, &mut self.entropy);
        self.take_output(&mut out, None, now_ms);
    }

    /// A handshake transmission to `id` went to `to` (its first datagram; a resend too):
    /// counted, and said in the log (`handshake-attempt`, with the kind of path, the
    /// transmissions since the last line, and the gap since the one before, which shows
    /// K5P's back-off) when the kind of path changed since the last line, or, while the
    /// peer has no session, at most every [`ATTEMPT_LOG_MS`]. A renewal over a session
    /// that stays on the same kind of path writes nothing.
    fn note_attempt(&mut self, id: &[u8; 16], to: Option<SocketAddr>, now_ms: u64) {
        let Some(&k) = self.by_id.get(id) else {
            return;
        };
        let via = match to {
            None => "nowhere",
            Some(a) if crate::paths::is_relay_name(&a) => "relayed",
            Some(_) => "direct",
        };
        let no_session = self.ep.session(id, Slot::Current).is_none();
        let hs = &mut self.peers[k].hs;
        let gap = hs.last.map(|t| now_ms.saturating_sub(t));
        hs.last = Some(now_ms);
        hs.since_line += 1;
        hs.sessionless |= no_session;
        let due = hs.via != Some(via)
            || (no_session && now_ms.saturating_sub(hs.logged) >= ATTEMPT_LOG_MS);
        if !due {
            return;
        }
        let (count, since) = (
            hs.since_line,
            gap.map_or("-".to_string(), |g| g.to_string()),
        );
        hs.via = Some(via);
        hs.logged = now_ms;
        hs.since_line = 0;
        crate::log::info(
            "handshake-attempt",
            &[
                ("peer", &crate::hex::encode(id)),
                ("via", &via),
                ("session", &if no_session { "none" } else { "held" }),
                ("transmissions", &count),
                ("since_last_ms", &since),
            ],
        );
    }

    /// Before a tick: each handshake whose §9.1 resend the tick will send moves to the next
    /// relayed path of its ranking, and K5P is told, so that it builds the resend for that
    /// path (paths §9, draft 27; `Endpoint::handshake_resends_due`). Allocates only when a
    /// resend is due.
    fn resends_due(&mut self, now_ms: u64) {
        let due = self.ep.handshake_resends_due(now_ms);
        for peer in due {
            if let Some((to, small, moved)) = self.paths.resend_due(&peer, now_ms) {
                self.target_changed(&peer, to, small, moved, now_ms);
            }
        }
    }

    /// The control plane's `Admit` of a peer the data loop has: what k5-p admits it to
    /// (`suspended`, and the lease out when neither kind of path may carry data), and
    /// where its data may go (the path manager's leases; a suspension at a machine that
    /// is no hub erases its paths, as k5-p erases its sessions). A hub admitted after
    /// `Ready` is connected at once. A peer the data loop doesn't have is added first
    /// ([`Core::node_add`]); false if it can't be.
    #[allow(clippy::too_many_arguments)]
    fn node_admit(
        &mut self,
        peer: &[u8; 16],
        record: &crate::node::PeerRecord,
        suspended: bool,
        data: crate::node::Lease,
        keys: KeyStore,
        hint: Option<(k5net_path::Hint, u64)>,
        now_ms: u64,
    ) -> bool {
        let Ok(kem) = <Box<[u8; KEM_EK_LEN]>>::try_from(record.kem_key.clone()) else {
            self.node_counts.bad_records += 1;
            return false;
        };
        // A hub tried at step 8 is the roster's peer from its `Admit` on.
        self.trying.remove(peer);
        if !self.by_id.contains_key(peer)
            && !self.node_add(peer, record, kem.clone(), keys, hint, now_ms)
        {
            return false;
        }
        let mut m = Member::new(*peer, record.static_key, kem)
            .hub(record.hub)
            .suites(record_suites(record));
        m.suspended = suspended;
        m.lease_out = !data.direct && !data.relayed;
        // A hub at which a member's suspension ends erases the door's session (K5P §2,
        // draft 69), sending one last `HEAD` on it first (control §7): the node's latest,
        // the daemon's frame, before the endpoint hears of it.
        let door_ends = self.i_am_hub()
            && !suspended
            && self.relay.known.get(peer).is_some_and(|k| k.suspended);
        if door_ends && let Some(head) = self.last_head.clone() {
            match self.node_send(peer, HEAD_CTYPE, &head, now_ms) {
                Ok(()) => self.node_counts.door_last_heads += 1,
                Err(_) => self.node_counts.door_last_heads_refused += 1,
            }
        }
        // The endpoint acts at this instant: a lease that returns makes a control-only
        // session normal from it (K5P draft 69, `Event::Promoted`).
        self.ep.clock(now_ms);
        self.ep.set_member(m, KeyStore::default());
        self.ep_dirty = true;
        // Two records with no suite in common (K5P §4.1): no INIT goes to that peer, so
        // it is said, here and in the status.
        if self.ep.suite_with(peer) == Some(None) {
            self.node_counts.no_suite_in_common += 1;
            crate::log::warn(
                "no-suite-in-common",
                &[
                    ("peer", &crate::hex::encode(peer)),
                    ("ours", &self.ep.suites().byte()),
                    ("theirs", &record.suites),
                ],
            );
        }
        // What the change made (`Event::Promoted`, a door's `Event::Erased`) rides on the
        // endpoint's next output: taken now, at this instant, before any other call
        // (a control frame sent below would otherwise carry it off unread).
        self.tick_now(now_ms);
        if record.hub {
            self.node_hubs.insert(*peer);
        } else if self.node_hubs.remove(peer) {
            // It has left the hub list (control §8 L560, CN187): the standing want every
            // machine holds for a hub goes with it. Data held for it gives a new one.
            if self.ep.withdraw_want(peer) {
                self.stats.wants_withdrawn += 1;
                self.ep_dirty = true;
            }
        }
        let gone = suspended && !self.i_am_hub();
        let (mut sealer, paths, wires) = self.sealer();
        paths.admit(*peer, !gone, now_ms, &mut sealer, wires);
        paths.lease(*peer, data.direct, data.relayed, now_ms, &mut sealer, wires);
        self.take_wires(now_ms);
        if let Some(&k) = self.by_id.get(peer) {
            self.sync_leases(k);
        }
        if record.hub && self.node_ready && !gone {
            let _ = self.connect(peer, now_ms);
        }
        self.relay.known.insert(
            *peer,
            crate::relay::Known {
                hub: record.hub,
                suspended,
            },
        );
        // The relay's door changed (`Known`). A member's suspension reaches the packet
        // check and `may_talk` by `Policy` alone (interface v2.14): not from here.
        self.relay_recheck(now_ms);
        true
    }

    /// The joiner's `TryAsMember` (control §9.2 step 8, interface v2.14): the hub of its
    /// join line, from the record `J_NONCE` gave, made an admitted peer for handshakes
    /// with this machine's own static keys, and given a standing want: K5P §9.1's
    /// back-off paces each try (with no session, every 5 s give-up is followed by a wait
    /// of 1, 2, 4, then 8 s at most), and the want stands until a session exists (a hub's
    /// want is never withdrawn for idleness; `redial_hubs` gives it again after a
    /// session with it is erased). No lease for data (the path manager's); k5-p's lease is
    /// not out, so the session is not a control-only one. The first is restricted: the
    /// joiner holds no roster, so it is behind the hub, and takes no part in a pair-key
    /// exchange until it is level (K5P draft 105); it fetches the log on that session. The
    /// normal one follows once the join is over (the joiner level, the exchange run, then
    /// a handshake), and on a hub session it too carries control frames only. False if
    /// the record can't be taken.
    fn node_try_as_member(
        &mut self,
        hub: &[u8; 16],
        record: &crate::node::PeerRecord,
        keys: KeyStore,
        now_ms: u64,
    ) -> bool {
        let none = crate::node::Lease {
            direct: false,
            relayed: false,
        };
        if !self.node_admit(hub, record, false, none, keys, None, now_ms) {
            return false;
        }
        // Interface v2.14: its session is reported by its kind, never `ControlOnly`: first
        // `Restricted` while the joiner is behind the hub (K5P draft 105), then `Normal`
        // after the join. K5P makes every session with a peer whose lease is out
        // control-only (§2), so k5-p is told the lease is not out: a hub's session carries
        // no IP packet in any case (§6), and the path manager, which holds no lease for
        // it, gives data no path.
        if let Ok(kem) = <Box<[u8; KEM_EK_LEN]>>::try_from(record.kem_key.clone()) {
            self.ep.clock(now_ms);
            self.ep.set_member(
                Member::new(*hub, record.static_key, kem)
                    .hub(true)
                    .suites(record_suites(record)),
                KeyStore::default(),
            );
            self.ep_dirty = true;
        }
        self.trying.insert(*hub);
        self.node_counts.tries_as_member += 1;
        let _ = self.connect(hub, now_ms);
        true
    }

    /// The control plane's `Forget`: k5-p erases the peer's sessions, handshake and pair
    /// keys at once (`Endpoint::remove_member`), the path manager its paths and hint, and
    /// the data loop its routes and held packets. Its slot is freed (`slot_gone`): k5-p
    /// holds nothing of it now.
    /// The control frames still waiting for a path for `peer` (§3, at most 16 in all):
    /// how many, the oldest one's age; and of the session they wait on (the oldest's, or
    /// with none waiting the peer's current one) its age and how long after its start a
    /// frame of it first found a path ("never" if none has), each `-` where unknown.
    /// Counts and times only, for the debug lines at a `Forget` and at an exit.
    fn wait_report(&self, peer: &[u8; 16], now_ms: u64) -> (usize, String, String, String) {
        let mine: Vec<_> = self.ctl_wait.iter().filter(|w| &w.1 == peer).collect();
        let oldest = mine.iter().min_by_key(|w| w.0);
        let session = oldest
            .map(|w| w.2)
            .or_else(|| self.ep.session(peer, Slot::Current).map(|s| s.0));
        let started = session.and_then(|s| self.session_started.get(&s).copied());
        let age = started.map_or("-".to_string(), |t| now_ms.saturating_sub(t).to_string());
        let validated = match (session, started) {
            (Some(s), Some(t)) => self
                .session_ready
                .get(&s)
                .map_or("never".to_string(), |r| r.saturating_sub(t).to_string()),
            _ => "-".to_string(),
        };
        (
            mine.len(),
            oldest.map_or("-".to_string(), |w| now_ms.saturating_sub(w.0).to_string()),
            age,
            validated,
        )
    }

    /// The lines just before the process ends with the restart status (control §3.4):
    /// at debug, what the drain found and took (`d`), what still waits for a path by
    /// peer, the waits counted since the start, and each lane's outbox depth; and, if the
    /// drain's bound ran out with something unsent, a warning of what. Counts only.
    fn exit_report(&self, now_ms: u64, d: &Drained) {
        let mut peers: Vec<[u8; 16]> = self.ctl_wait.iter().map(|w| w.1).collect();
        peers.sort_unstable();
        peers.dedup();
        let waiting: Vec<String> = peers
            .iter()
            .map(|p| {
                let (n, oldest, age, validated) = self.wait_report(p, now_ms);
                format!(
                    "{}:{n}:{oldest}:{age}:{validated}",
                    crate::hex::encode(&p[..4])
                )
            })
            .collect();
        let outbox: Vec<String> = self.outbox.iter().map(|q| q.len().to_string()).collect();
        crate::log::debug(
            "exit-control-report",
            &[
                ("drained", &d.done),
                ("drain_ms", &d.took.as_millis()),
                ("outbox_before", &d.outbox_before),
                ("waiting_before", &d.waiting_before),
                ("waiting", &self.ctl_wait.len()),
                ("by_peer", &waiting.join(",")),
                ("control_waited", &self.stats.control_waited),
                ("control_no_path", &self.paths.stats().control_no_path),
                ("send_failed_control", &self.stats.send_failed_control),
                ("outbox", &outbox.join(",")),
            ],
        );
        if !d.done {
            crate::log::warn(
                "exit-unsent",
                &[
                    ("drain_ms", &d.took.as_millis()),
                    ("waiting", &self.ctl_wait.len()),
                    ("by_peer", &waiting.join(",")),
                    ("outbox", &outbox.join(",")),
                    ("lanes_behind", &d.lanes_behind),
                ],
            );
        }
    }

    fn node_forget(&mut self, peer: &[u8; 16], now_ms: u64) {
        let (waiting, oldest_ms, age, validated) = self.wait_report(peer, now_ms);
        crate::log::debug(
            "forget-control-wait",
            &[
                ("peer", &crate::hex::encode(peer)),
                ("waiting", &waiting),
                ("oldest_ms", &oldest_ms),
                ("session_age_ms", &age),
                ("validated_after_ms", &validated),
            ],
        );
        self.ep.remove_member(peer);
        // Its keys are gone from k5-p: nothing of it is left to be stored. Its hint goes
        // with it (the key file erases it at the `Forget`, paths §9).
        self.keys_changed.retain(|p| p != peer);
        self.hints_changed.retain(|(p, _)| p != peer);
        self.ep_dirty = true;
        self.node_hubs.remove(peer);
        self.trying.remove(peer);
        if let Some(k) = self.by_id.remove(peer) {
            self.routes.retain(|_, v| *v != k);
            let slot = self.layout.slot();
            let p = &mut self.peers[k];
            p.hold = Hold::new(slot);
            p.wanted_at = None;
            p.inner.clear();
            p.leases.store(0, Ordering::Release);
            self.node_counts.forgotten += 1;
            self.slot_gone(k);
        }
        let (mut sealer, paths, wires) = self.sealer();
        paths.peer_gone(*peer, now_ms, &mut sealer, wires);
        self.take_wires(now_ms);
        // Its path sets go in this same step (relay §7, RL3). Its flow and fragment
        // entries go by the `Policy` the control plane gives with the change that made it
        // forget the peer (a removal, or a suspension, interface v2.14): k5-p has erased
        // its sessions, so nothing of it is opened meanwhile.
        self.relay.known.remove(peer);
        self.relay_recheck(now_ms);
    }

    /// Whether k5-p has a session with `peer` in any slot.
    fn has_session(&self, peer: &[u8; 16]) -> bool {
        Slot::ALL
            .iter()
            .any(|s| self.ep.session(peer, *s).is_some())
    }

    /// Slot `k`'s peer is gone from the id map (a `Forget`, or a join principal's last
    /// session over): the slot is dead, and free as soon as k5-p holds nothing of the
    /// peer; until then each sweep looks again ([`free_dead_slots`](Self::free_dead_slots)).
    fn slot_gone(&mut self, k: usize) {
        self.dead_slots.push(k);
        self.free_dead_slots();
    }

    /// Frees each dead slot whose peer k5-p holds nothing of: no session, no pair key, no
    /// handshake, no state of it at all (`wants` is k5-p's word for "it has a state for
    /// this peer"). A peer added again since has another slot, and its dead one is freed
    /// too. Allocates nothing but a free slot's place in the list.
    fn free_dead_slots(&mut self) {
        let mut i = 0;
        while i < self.dead_slots.len() {
            let k = self.dead_slots[i];
            let id = self.peers[k].id;
            let elsewhere = self.by_id.get(&id).is_some_and(|&j| j != k);
            let nothing = self.ep.wants(&id).is_none()
                && self.ep.pair_keys(&id).is_none()
                && !self.has_session(&id);
            if !(elsewhere || nothing) {
                i += 1;
                continue;
            }
            self.dead_slots.swap_remove(i);
            self.slot_gen += 1;
            let p = &mut self.peers[k];
            p.id = [0; 16];
            p.inner = Vec::new();
            p.lanes = 1;
            p.epoch = 0;
            p.counts = PeerCounts::default();
            p.wanted_at = None;
            p.leases.store(0, Ordering::Release);
            p.stamp = self.slot_gen;
            p.freed = true;
            self.free_slots.push(k);
            self.node_counts.slots_freed += 1;
        }
    }

    /// A join principal's entry goes once its last session is gone, by whatever end. At
    /// the joiner, k5-p forgets the principal too (it is not dialled again).
    fn join_entry_check(&mut self, peer: &[u8; 16], now_ms: u64) {
        if !self.join_entries.contains(peer) || self.has_session(peer) {
            return;
        }
        self.join_entries.remove(peer);
        self.join_entry_gone(peer, now_ms);
        self.node_counts.join_entries_gone += 1;
        if !self.i_am_hub() {
            let mut invite_id = [0u8; 8];
            invite_id.copy_from_slice(&peer[..8]);
            self.ep.remove_join(&invite_id);
            self.ep_dirty = true;
        }
    }

    /// Every join entry with no session left goes (`join_entry_check`): what an `Erased`
    /// did not end (a session's end the loop was not told of in that order) is ended
    /// here, within [`JOIN_SWEEP_MS`]. Allocates nothing.
    fn sweep_join_entries(&mut self, now_ms: u64) {
        while let Some(peer) = self
            .join_entries
            .iter()
            .find(|p| !self.has_session(p))
            .copied()
        {
            self.join_entry_check(&peer, now_ms);
        }
    }

    /// The joiner's join is over (control §9.2 step 7, or a stop): the join session ends
    /// ("it takes its first heartbeat, ends the join session and handshakes as a
    /// member"; a heartbeat that came while it fetched the log is the node's already, and
    /// the hubs hand the newest to each member session), k5-p forgets the principal and
    /// its entry goes. The daemon tells the node each of its sessions is down.
    fn node_join_over(&mut self, principal: &[u8; 16], now_ms: u64) {
        if self.by_id.contains_key(principal) {
            self.join_entries.insert(*principal);
        }
        let mut invite_id = [0u8; 8];
        invite_id.copy_from_slice(&principal[..8]);
        self.ep.remove_join(&invite_id);
        self.ep.remove_member(principal);
        self.ep_dirty = true;
        self.join_entry_check(principal, now_ms);
    }

    /// A join principal's entry, once its last session is gone (the loop's half of
    /// `node_forget`: the principal was never k5-p's member nor the relay's or the
    /// policy's peer).
    fn join_entry_gone(&mut self, peer: &[u8; 16], now_ms: u64) {
        if let Some(k) = self.by_id.remove(peer) {
            self.routes.retain(|_, v| *v != k);
            let slot = self.layout.slot();
            let p = &mut self.peers[k];
            p.hold = Hold::new(slot);
            p.wanted_at = None;
            p.inner.clear();
            p.leases.store(0, Ordering::Release);
            self.slot_gone(k);
        }
        let (mut sealer, paths, wires) = self.sealer();
        paths.peer_gone(*peer, now_ms, &mut sealer, wires);
        self.take_wires(now_ms);
    }

    /// Peer `k`'s leases, as the path manager has them now, into the bits its lanes read.
    fn sync_leases(&self, k: usize) {
        let (d, r) = self.paths.leases(&self.peers[k].id);
        let bits = (u8::from(d) * LEASE_DIRECT) | (u8::from(r) * LEASE_RELAYED);
        self.peers[k].leases.store(bits, Ordering::Release);
    }

    fn i_am_hub(&self) -> bool {
        self.settings.hub
    }

    fn connect(&mut self, peer: &[u8; 16], now_ms: u64) -> Result<(), Refused> {
        let Some(&k) = self.by_id.get(peer) else {
            return Err(Refused::NoSuchPeer);
        };
        // A want this sets (no session) stands as one for held data does: withdrawn
        // after WANT_IDLE_MS with nothing held.
        self.note_wanted(k, now_ms);
        self.start(peer, now_ms)
    }

    /// After a session with a hub was erased: each admitted hub with no session left in
    /// any slot is given a standing want again ([`connect`](Self::connect); K5P's back-off
    /// paces the attempts), as at `Ready`. At a hub too, toward every other hub of the
    /// list (control §8 L560, draft 129, CN187: every hub holds a session with every other
    /// hub, each starting the handshake when it has none). A member's hub session lapses
    /// only at its `REJECT_AFTER` (a restricted session is never renewed by age, K5P §5)
    /// or after `DEAD_AFTER`'s attempts, and nothing else would start the next one: the
    /// relay's frames need a session to go on, and a hub never initiates (job 37: a
    /// member that lost its pair key for a hub that is the refresher was left with no
    /// session with it at all once its restricted one ended). True if one was connected.
    fn redial_hubs(&mut self, now_ms: u64) -> bool {
        if !self.node_ready && self.trying.is_empty() {
            return false;
        }
        let me = self.relay.me;
        let hubs: Vec<[u8; 16]> = self
            .node_hubs
            .iter()
            .copied()
            .filter(|h| {
                *h != me
                    && (self.node_ready || self.trying.contains(h))
                    && Slot::ALL.iter().all(|s| self.ep.session(h, *s).is_none())
                    && self.ep.wants(h) == Some(false)
            })
            .collect();
        let mut any = false;
        for h in hubs {
            self.stats.hub_redials += 1;
            any |= self.connect(&h, now_ms).is_ok();
        }
        any
    }

    /// An operator's `k5net connect <peer>` (K5P §9.1, draft 40): one attempt at once,
    /// not held by the back-off, unless a handshake with the peer is under way; it sets
    /// no standing want, and the endpoint counts it (`Endpoint::hand_given_starts`).
    fn connect_by_hand(&mut self, peer: &[u8; 16], now_ms: u64) -> Result<(), Refused> {
        if !self.by_id.contains_key(peer) {
            return Err(Refused::NoSuchPeer);
        }
        let mut out = Output::default();
        self.ep_dirty = true;
        let r = self
            .ep
            .connect_by_hand(&self.p, peer, now_ms, &mut self.entropy, &mut out);
        self.take_output(&mut out, None, now_ms);
        r
    }

    /// Test hook (relay draft 20, EN40 (c)): [`connect_by_hand`](Self::connect_by_hand),
    /// whose handshake's packets go to the relayed path named `name` (K5P's address for
    /// that path, relay §5) and not where the path rules send handshakes. K5P is told
    /// that address for this one start, so the INIT carries what K5P keeps for it (its
    /// cookie, its `small_path` mark); then it is told the address it had before again,
    /// and what the handshake sends later (resends) goes the usual way. Returns each
    /// datagram the start made for `name`, and whether it went: it goes only if a path
    /// set of this machine's sends under that name (relay §3). The path rules' choice of
    /// target is not touched. Only with the feature `dev-relay-hooks`.
    #[cfg(feature = "dev-relay-hooks")]
    fn connect_by_hand_on(
        &mut self,
        peer: &[u8; 16],
        name: &[u8; 16],
        now_ms: u64,
    ) -> Result<Vec<(Vec<u8>, bool)>, Refused> {
        if !self.by_id.contains_key(peer) {
            return Err(Refused::NoSuchPeer);
        }
        let to = paths::relay_name(name);
        let before = self.ep.handshake_target(peer);
        self.ep_dirty = true;
        self.ep.handshake_target_changed(peer, &source_of(to));
        let mut out = Output::default();
        let r = self
            .ep
            .connect_by_hand(&self.p, peer, now_ms, &mut self.entropy, &mut out);
        if let Some(b) = before {
            self.ep.handshake_target_changed(peer, &b);
        }
        let mut made = Vec::new();
        for d in std::mem::take(&mut out.send) {
            if d.to != To::Peer(*peer) || d.session.is_some() {
                out.send.push(d);
                continue;
            }
            self.count_output(&d.bytes);
            match self.relayed_or(d.bytes.clone(), to, None) {
                Some((bytes, t, session)) => {
                    self.outbox[0].push(Outgoing {
                        to: t,
                        df: Df::Set,
                        bytes,
                        session,
                        via0: false,
                        ticket: None,
                    });
                    made.push((d.bytes, true));
                }
                None => made.push((d.bytes, false)),
            }
        }
        self.take_output(&mut out, None, now_ms);
        r.map(|()| made)
    }

    /// Peer `k` has something to send now: its want's idle time starts again.
    fn note_wanted(&mut self, k: usize, now_ms: u64) {
        self.peers[k].wanted_at = Some(now_ms);
        self.want_due = self.want_due.min(now_ms + WANT_IDLE_MS);
        self.relay_want(k, now_ms);
    }

    /// A packet for peer `k` has nowhere to go yet: it is held, or a full hold refused it.
    /// The loop has something to send to the peer. With no session and no standing want,
    /// the endpoint is given one (`Endpoint::connect`, K5P §9.1 draft 41): from then on it
    /// starts each attempt itself when the back-off's wait ends, so the loop asks once,
    /// not again with every packet, and a full hold needs no asking at all. The want is
    /// withdrawn after [`WANT_IDLE_MS`] with nothing held ([`housekeeping`]).
    ///
    /// [`housekeeping`]: Self::housekeeping
    fn wants_to_send(&mut self, k: usize, now_ms: u64) {
        self.note_wanted(k, now_ms);
        let id = self.peers[k].id;
        // A member this machine holds no lease for (direct or relayed, Control §6.3) gets
        // no handshake from it: the session would be control-only (K5P §2), never carry
        // this data, and stand in the way of the normal session once the lease is back
        // (a gate run: a machine restarted with a kept hint (paths §9) reached its peer
        // before its node was re-armed). The next packet held once the lease is back asks.
        let (direct, relayed) = self.paths.leases(&id);
        if !direct && !relayed && self.relay.known.get(&id).is_some_and(|m| !m.hub) {
            return;
        }
        // As K5P sets a want only with no session alive in any slot (§9.1), the loop asks
        // only then: a restricted or previous session left alone is K5P's to replace.
        let none = Slot::ALL
            .iter()
            .all(|slot| self.ep.session(&id, *slot).is_none());
        if none && self.ep.wants(&id) == Some(false) {
            self.stats.wants_given += 1;
            // An `Output` of its own: the caller's may hold what a seal just made.
            let mut out = Output::default();
            self.ep_dirty = true;
            let _ = self
                .ep
                .connect(&self.p, &id, now_ms, &mut self.entropy, &mut out);
            self.take_output(&mut out, None, now_ms);
        }
    }

    /// Withdraws the standing want of every peer that has had nothing held for
    /// [`WANT_IDLE_MS`] (K5P §9.1, draft 41: the caller withdraws it when it no longer has
    /// anything for that peer), and works out when to look next.
    fn withdraw_idle_wants(&mut self, now_ms: u64) {
        if now_ms < self.want_due {
            return;
        }
        let mut due = u64::MAX;
        for k in 0..self.peers.len() {
            let Some(at) = self.peers[k].wanted_at else {
                continue;
            };
            if self.peers[k].hold.n > 0 || now_ms < at + WANT_IDLE_MS {
                let at = if self.peers[k].hold.n > 0 { now_ms } else { at };
                due = due.min(at + WANT_IDLE_MS);
                continue;
            }
            let id = self.peers[k].id;
            // A want for a hub stands until a session with it exists (K5P ends it
            // then), a hub's for every other hub too (CN187): with nothing held for the
            // hub it would otherwise be withdrawn while the hub is away, and nothing
            // would ask again.
            if self.node_hubs.contains(&id) {
                self.peers[k].wanted_at = None;
                continue;
            }
            self.peers[k].wanted_at = None;
            if self.ep.withdraw_want(&id) {
                self.stats.wants_withdrawn += 1;
                self.ep_dirty = true;
            }
        }
        self.want_due = due;
    }

    fn start(&mut self, peer: &[u8; 16], now_ms: u64) -> Result<(), Refused> {
        let mut out = std::mem::take(&mut self.out);
        out.clear();
        self.ep_dirty = true;
        let r = self
            .ep
            .connect(&self.p, peer, now_ms, &mut self.entropy, &mut out);
        self.take_output(&mut out, None, now_ms);
        self.out = out;
        r
    }

    fn path_ready(&self, peer: &[u8; 16], now_ms: u64) -> bool {
        self.paths.manager().paths(peer, now_ms).iter().any(|v| {
            v.table == k5net_path::Table::Pair
                && matches!(v.via, k5net_path::Via::Direct { .. })
                && v.state != k5net_path::State::Probing
        })
    }

    fn inner_max_of(&self, k: usize) -> usize {
        self.paths
            .inner_max(&self.peers[k].id)
            .unwrap_or(inner::inner_max(k5net_path::timing::SIZE_INITIAL))
            .min(self.layout.max_inner())
    }

    /// [`inner_max_of`](Self::inner_max_of) for a packet that lane thread `lane` read: the
    /// size of the path its K5P lane (`lane` modulo the session's lanes) is on. One
    /// lane's path may confirm less than lane 0's; a packet too big for it is answered or
    /// fragmented here (§8), never held, as no path of its lane would ever carry it.
    fn inner_max_for(&self, k: usize, lane: u8) -> usize {
        let n = self.peers[k].lanes.max(1);
        let kl = if lane < n { lane } else { lane % n };
        self.paths
            .inner_max_on(&self.peers[k].id, kl)
            .unwrap_or(inner::inner_max(k5net_path::timing::SIZE_INITIAL))
            .min(self.layout.max_inner())
    }

    /// The earliest instant something shared is due without any packet arriving.
    fn next_deadline(&mut self, now_ms: u64) -> Option<u64> {
        let held = self
            .peers
            .iter()
            .filter_map(|q| q.hold.deadline())
            .chain(self.ctl_wait.first().map(|w| w.0 + HOLD_MS))
            .min();
        [
            self.ep_next_deadline(now_ms),
            held,
            self.paths.next_deadline(now_ms),
            self.handles_live.then_some(self.last_tick + TICK_MS),
            (self.want_due != u64::MAX).then_some(self.want_due),
            self.relay.due,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn timers(&mut self, now_ms: u64) -> bool {
        let mut ran = false;
        if self.hub_redial {
            self.hub_redial = false;
            ran |= self.redial_hubs(now_ms);
        }
        if self.clocks.due(now_ms) {
            self.mark_lanes(now_ms);
        }
        // Each tick handles everything due; a deadline it moves into the past again (it
        // never should) is run at the next pass rather than here forever. While a lane
        // handle is in use it runs at least every TICK_MS too (handle contract 1): what
        // the handles did (`REKEY_AFTER`, keepalives, `DEAD_AFTER`, failed tags) is acted
        // on there.
        let due = self.ep_next_deadline(now_ms).is_some_and(|t| t <= now_ms);
        let beat = self.handles_live && now_ms >= self.last_tick + TICK_MS;
        if due || beat {
            self.last_tick = now_ms;
            self.handles_live = false;
            self.stats.ticks += 1;
            self.ep_dirty = true;
            self.resends_due(now_ms);
            let mut out = self.ep.tick(&self.p, now_ms, &mut self.entropy);
            self.take_output(&mut out, None, now_ms);
            ran = true;
        }
        ran |= self.relay_timers(now_ms);
        if self
            .paths
            .next_deadline(now_ms)
            .is_some_and(|t| t <= now_ms)
        {
            let (mut sealer, paths, wires) = self.sealer();
            paths.tick(now_ms, &mut sealer, wires);
            self.take_wires(now_ms);
            self.flush_ready(now_ms);
            ran = true;
        }
        // Relay §3's third and fourth cases: a relayed path that went from Suspect to
        // Probing in this tick is acted on in this step, not at the relay's next second.
        let restarts = self.paths.counters().relayed_to_probing;
        if restarts != self.relayed_restarts_seen {
            self.relayed_restarts_seen = restarts;
            if self.relay.hub.is_none() && !self.relay.member.is_idle() {
                self.relay.due = Some(now_ms);
                ran |= self.relay_timers(now_ms);
            }
        }
        ran
    }

    /// The endpoint's next deadline: asked again only when the endpoint was called since
    /// it was last asked, or `TICK_MS` have passed (see `ep_deadline`).
    fn ep_next_deadline(&mut self, now_ms: u64) -> Option<u64> {
        if self.ep_dirty || now_ms >= self.ep_asked + TICK_MS || now_ms < self.ep_asked {
            self.ep_deadline = self.ep.next_deadline();
            self.ep_dirty = false;
            self.ep_asked = now_ms;
        }
        self.ep_deadline
    }

    /// Held packets that waited too long are dropped; control frames that waited too long
    /// are forgotten.
    fn housekeeping(&mut self, now_ms: u64) {
        for k in 0..self.peers.len() {
            self.stats.hold_dropped += self.peers[k].hold.expire(now_ms);
        }
        if now_ms >= self.policy.sweep_at {
            self.policy.sweep_at = now_ms + POLICY_SWEEP_MS;
            self.policy.engine.sweep(now_ms);
        }
        self.withdraw_idle_wants(now_ms);
        if now_ms >= self.join_sweep_at {
            self.join_sweep_at = now_ms + JOIN_SWEEP_MS;
            self.sweep_join_entries(now_ms);
            self.free_dead_slots();
        }
        if now_ms >= self.next_expire {
            self.next_expire = now_ms + lanerec::IDLE_MS / 10;
            self.ledgers.lock().expect("the ledgers").expire(now_ms);
            self.clocks.expire(now_ms);
        }
        if self
            .ctl_wait
            .first()
            .is_some_and(|w| now_ms >= w.0 + HOLD_MS)
        {
            self.flush_control(now_ms);
        }
    }

    /// Opens the `n` datagrams lane `lane` received into `rx`, and marks the IP packets
    /// that pass the checks for its TUN (see [`Dataplane::poll`]). `done[i]` is what the
    /// lane's receiving handles did with datagram `i` before the lock was taken: an IP
    /// packet they opened is checked and delivered here; one they left is the endpoint's.
    /// `want` gets the (session, K5P lane) of each IP packet the endpoint opened, for the
    /// lane to ask for a handle of (at most `want`'s capacity, so nothing is allocated).
    /// At a hub, `fwd` gets each envelope it forwards from where it lies (while it has
    /// room; [`Core::relay_in`]).
    #[allow(clippy::too_many_arguments)]
    fn open_batch(
        &mut self,
        lane: u8,
        rx: &mut RxBatch,
        n: usize,
        done: &[RxDone],
        want: &mut Vec<(u32, u8)>,
        fwd: &mut Vec<Fwd>,
        now_ms: u64,
        timing: bool,
        stages: &mut Stages,
    ) {
        // One `Output` serves every datagram: an IP packet is opened where it lies and
        // puts nothing in it, so in steady state nothing is allocated here.
        let mut out = std::mem::take(&mut self.out);
        // A run of IP packets the lane's handles opened and checked, of one peer, session,
        // lane and path: recorded by the path manager at once when the run ends
        // (`Paths::received_ip`, as one record a packet would).
        let mut run: Option<RunKey> = None;
        let mut run_n = 0u64;
        let mut run_bytes = 0u64;
        // Where the last datagram came from and arrived at, and what that is as the path
        // manager sees it: a batch's datagrams mostly share it.
        let mut seen: Option<(SocketAddr, Option<IpAddr>, SocketAddr, LocalId)> = None;
        for i in 0..n {
            let real = rx.from(i);
            let arrived = rx.local(i);
            let (from, local) = match seen {
                Some((r, a, f, l)) if r == real && a == arrived => (f, l),
                _ => {
                    let f = self.virt(real);
                    let l = self.local_for(real, lane, arrived);
                    seen = Some((real, arrived, f, l));
                    (f, l)
                }
            };
            let len = rx.datagram(i).len();
            match done.get(i).copied().unwrap_or(RxDone::Endpoint) {
                RxDone::Endpoint => {}
                RxDone::Dropped => continue,
                RxDone::Ip {
                    peer,
                    session,
                    lane: l,
                    start,
                    end,
                    bytes,
                    checked,
                } => {
                    let t = tick(timing);
                    // The receiver's check (policy §3) of what the lane's handle opened
                    // and checked: refused, it is unmarked and goes to no TUN.
                    if checked == Some(true) {
                        let tp = tick(timing);
                        let pass = self.policy_in(&peer, rx.inner(i), now_ms);
                        lap(tp, &mut stages.policy_in_ns);
                        if !pass {
                            rx.clear_inner(i);
                        }
                    }
                    if checked.is_some() {
                        let key = RunKey {
                            peer,
                            session,
                            lane: l,
                            from,
                            local,
                        };
                        if run != Some(key) {
                            self.record_run(run, run_n, run_bytes, now_ms);
                            run = Some(key);
                            (run_n, run_bytes) = (0, 0);
                        }
                        run_n += 1;
                        run_bytes += u64::from(bytes);
                    } else {
                        let plain = start as usize..end as usize;
                        self.deliver(rx, i, peer, session, l, plain, local, from, len, now_ms);
                    }
                    lap(t, &mut stages.deliver_ns);
                    continue;
                }
            }
            // The path manager's records stay in the order the packets came.
            self.record_run(run.take(), run_n, run_bytes, now_ms);
            // A relay envelope is the relay's, never the endpoint's (relay §1, §4).
            if rx.datagram(i).first() == Some(&k5net_relay::envelope::TYPE) {
                if self.relay.hub.is_some() {
                    self.relay_in(lane, i, rx.datagram(i), from, fwd, now_ms);
                } else {
                    self.relay_member_in(rx, i, lane, local, from, &mut out, now_ms);
                }
                continue;
            }
            #[cfg(feature = "dev-static-peers")]
            if self.panic_on.is_some() && rx.datagram(i).first().copied() == self.panic_on {
                panic!("a received datagram made to panic under the shared lock (test hook)");
            }
            out.clear();
            let t = tick(timing);
            self.ep_dirty = true;
            // The socket it arrived on is named, so that an accepted RESP's source comes
            // back with it on `Established` (paths §1 cause 3).
            let opened = self.ep.datagram_in_place_on(
                &self.p,
                rx.datagram_mut(i),
                source_of(real),
                k5p::endpoint::Local(local.0),
                now_ms,
                &mut self.entropy,
                &mut out,
            );
            lap(t, &mut stages.open_ns);
            let t = tick(timing);
            if let Some(o) = opened {
                if want.len() < want.capacity() && !want.contains(&(o.session, o.lane)) {
                    want.push((o.session, o.lane));
                }
                let (peer, session, l) = (o.peer, o.session, o.lane);
                self.deliver(
                    rx,
                    i,
                    peer,
                    session,
                    l,
                    o.plaintext,
                    local,
                    from,
                    len,
                    now_ms,
                );
            }
            lap(t, &mut stages.deliver_ns);
            let t = tick(timing);
            self.take_output(&mut out, Some((lane, local, from, len)), now_ms);
            lap(t, &mut stages.output_ns);
        }
        self.out = out;
        let t = tick(timing);
        self.record_run(run, run_n, run_bytes, now_ms);
        lap(t, &mut stages.deliver_ns);
        // What the path manager asked while it recorded the packets the handles opened
        // (each datagram through the endpoint already did this in `take_output`).
        self.take_wires(now_ms);
        // The receiving lanes' marks, for the lane records (§7.3).
        if n > 0 && self.clocks.due(now_ms) {
            self.mark_lanes(now_ms);
        }
    }

    /// Marks every receiving lane of every peer's current normal session (K5P's
    /// `Endpoint::mark`: its highest counter, whose count the replay window freezes when it
    /// moves past it), and keeps the time of each mark ([`lanerec`], §7.3 draft 14). The
    /// lane's receiving handles (`RxLane`) have no mark of their own: the endpoint's takes
    /// the same lane lock a handle does, once a lane every
    /// [`MARK_MS`](k5net_traffic::evidence::MARK_MS).
    fn mark_lanes(&mut self, now_ms: u64) {
        self.clocks.marked_all(now_ms);
        for k in 0..self.peers.len() {
            let id = self.peers[k].id;
            let Some((session, Kind::Normal)) = self.ep.session(&id, Slot::Current) else {
                continue;
            };
            for lane in 0..MAX_LANES {
                let Some(a) = self.ep.accepted(&id, session, lane, None) else {
                    break;
                };
                let marked = self.ep.mark(&id, session, lane);
                self.clocks.marked(session, lane, marked, a.total, now_ms);
            }
        }
    }

    /// `body` (a `REPORT` the path manager made for normal session `session` of `peer`)
    /// with this machine's lane records added: for each receiving lane of that session
    /// that had something accepted in the last second, the newest of its marks that is
    /// final or was made at least 250 ms ago, and that mark's count (§7.3, draft 14).
    /// The records are of the session the report is sealed under, the current normal
    /// one; if that is not `session`, the report goes without them.
    fn add_lane_records(
        &mut self,
        peer: &[u8; 16],
        session: u32,
        body: Vec<u8>,
        now_ms: u64,
    ) -> Vec<u8> {
        if self.ep.session(peer, Slot::Current) != Some((session, Kind::Normal)) {
            return body;
        }
        let mut lanes = Vec::new();
        for lane in 0..MAX_LANES {
            let Some(marks) = self.ep.marks(peer, session, lane) else {
                break;
            };
            let Some((settled, count)) = self.clocks.settled(session, lane, &marks, now_ms) else {
                continue;
            };
            lanes.push(LaneRecord {
                lane,
                settled,
                count,
            });
            if lanes.len() == REPORT_LANES_MAX {
                break;
            }
        }
        if lanes.is_empty() {
            return body;
        }
        let n = lanes.len() as u64;
        match lanerec::with_lanes(&body, lanes) {
            Some(b) => {
                self.stats.lane_records_sent += n;
                b
            }
            None => body,
        }
    }

    /// The far side's lane record for lane `lane` of session `session` of `peer`, judged
    /// against what was put on the wire (§7.3, draft 10): an interval goes to the pacer
    /// of each lane that seals on that K5P lane for the peer, if its path in use is the
    /// one the interval was on; an ignored record is counted.
    fn take_lane_record(
        &mut self,
        peer: &[u8; 16],
        session: u32,
        lane: u8,
        settled: u64,
        count: u64,
        now_ms: u64,
    ) {
        let taken = self
            .ledgers
            .lock()
            .expect("the ledgers")
            .take(session, lane, settled, count);
        let interval = match taken.verdict {
            Verdict::First => {
                self.stats.lane_records_taken += 1;
                return;
            }
            Verdict::NoLoss => {
                self.stats.lane_records_taken += 1;
                self.stats.lane_intervals_no_loss += 1;
                return;
            }
            Verdict::Stale => {
                self.stats.lane_records_stale += 1;
                return;
            }
            Verdict::AheadOfSent => {
                self.stats.lane_records_ahead += 1;
                return;
            }
            Verdict::MoreThanSent => {
                self.stats.lane_records_more += 1;
                return;
            }
            Verdict::Interval(i) => i,
        };
        self.stats.lane_records_taken += 1;
        self.stats.lane_intervals += 1;
        let (Some(&k), Some(path)) = (self.by_id.get(peer), taken.path) else {
            return;
        };
        let n = self.peers[k].lanes.max(1);
        for (l, q) in self.deliveries.iter_mut().enumerate() {
            let l = l as u8;
            let sealed_on = if l < n { l } else { l % n };
            if sealed_on == lane {
                q.push(Delivery {
                    peer: k,
                    path: PathId(path),
                    what: Evidence::Interval(interval),
                    at_ms: now_ms,
                });
            }
        }
    }

    /// Records a run of `n` IP packets the lane's handles opened (`bytes` on the wire in
    /// all), all of one peer, session, lane and path, as authenticated (§4), whatever the
    /// lane's checks said of their content.
    fn record_run(&mut self, run: Option<RunKey>, n: u64, bytes: u64, now_ms: u64) {
        if let Some(r) = run {
            self.paths
                .received_ip(r.peer, r.local, r.from, r.session, r.lane, n, bytes, now_ms);
        }
    }

    /// Checks the IP packet K5P opened in receive slot `i`, tells the path manager it
    /// authenticated, takes its ECN field from the outer header (RFC 6040), and marks it
    /// for the TUN where it lies. One that fails a check is left unmarked: it is written
    /// nowhere, and the slot is overwritten by the next receive.
    #[allow(clippy::too_many_arguments)]
    fn deliver(
        &mut self,
        rx: &mut RxBatch,
        i: usize,
        peer: [u8; 16],
        session: u32,
        lane: u8,
        plain: std::ops::Range<usize>,
        local: LocalId,
        from: SocketAddr,
        len: usize,
        now_ms: u64,
    ) {
        let Some(&pi) = self.by_id.get(&peer) else {
            return;
        };
        let (mut sealer, paths, wires) = self.sealer();
        // Authenticated, whatever the checks below say of its content (§4).
        paths.received(
            peer,
            local,
            from,
            session,
            lane,
            len,
            Received::Ip,
            now_ms,
            &mut sealer,
            wires,
        );
        // IP on a kind of path whose lease is out here: dropped after it was recorded
        // above, and counted (paths §5, PN55, for a direct path; relay §4 step 5 for a
        // relayed one, `from` being its name).
        if !self.paths.data_in(&peer, local, from) {
            self.stats.data_no_lease += 1;
            return;
        }
        let tos = rx.tos(i);
        let start = plain.start;
        let plaintext = &mut rx.datagram_mut(i)[plain];
        let plen = match check_inner(tos, plaintext, &self.peers[pi].inner, &mut self.ecn) {
            Inner::Pass(plen, marked) => {
                self.stats.ecn_marked += u64::from(marked);
                plen
            }
            Inner::NotIp => {
                self.stats.bad_inner += 1;
                return;
            }
            Inner::BadSource => {
                self.stats.bad_source += 1;
                return;
            }
            Inner::EcnDrop => {
                self.stats.ecn_dropped += 1;
                return;
            }
        };
        // The receiver's check (policy §3): the one that protects.
        let pkt = &rx.datagram(i)[start..start + plen];
        if !self.policy_in(&peer, pkt, now_ms) {
            return;
        }
        self.stats.opened += 1;
        let c = &mut self.peers[pi].counts;
        c.rx_packets += 1;
        c.rx_bytes += len as u64;
        let head = rx.datagram(i);
        c.note_phase(false, &head[..head.len().min(4)]);
        rx.set_inner(i, start, plen);
    }

    /// Acts on what one call into the endpoint asked, other than an IP packet opened in
    /// place: datagrams to send, probes and control frames for the path manager (`from`:
    /// the lane, local address and address a datagram came from, and its length, if one
    /// did), events. Leaves `out` empty, its storage kept.
    fn take_output(
        &mut self,
        out: &mut Output,
        from: Option<(u8, LocalId, SocketAddr, usize)>,
        now_ms: u64,
    ) {
        // Relay §3's second case (relay draft 27): a packet from a hub, or a tick, may make
        // a session with that hub count again. Looked at below, after everything else.
        let hub_touched = !self.hub_counted.is_empty()
            && (from.is_none()
                || out
                    .probes
                    .iter()
                    .map(|d| &d.peer)
                    .chain(out.heard.iter().map(|h| &h.peer))
                    .chain(out.control.iter().map(|c| &c.peer))
                    .any(|p| self.hub_counted.iter().any(|(h, _)| h == p)));
        // Sessions first, so that a control frame of a session that just began finds its
        // session's table (§1).
        let mut maybe_ready = !out.probes.is_empty();
        let mut rekick: Vec<usize> = Vec::new();
        let events = std::mem::take(&mut out.events);
        for e in &events {
            match *e {
                Event::Established {
                    peer,
                    session,
                    kind,
                    lanes: agreed,
                    roster,
                    after_gap,
                    resp_from,
                } => {
                    self.stats.established += 1;
                    self.session_started.insert(session, now_ms);
                    if let Some(&k) = self.by_id.get(&peer)
                        && self.peers[k].hs.sessionless
                    {
                        let hs = self.peers[k].hs;
                        crate::log::info(
                            "handshake-done",
                            &[
                                ("peer", &crate::hex::encode(&peer)),
                                ("via", &hs.via.unwrap_or("-")),
                                ("kind", &format!("{kind:?}")),
                            ],
                        );
                        self.peers[k].hs = Attempts::default();
                    }
                    if let Some(&k) = self.by_id.get(&peer) {
                        let c = &mut self.peers[k].counts;
                        c.handshakes += 1;
                        c.last_handshake_ms = Some(now_ms);
                    }
                    maybe_ready = true;
                    if let Some(&k) = self.by_id.get(&peer) {
                        self.peers[k].epoch += 1;
                    }
                    // A normal session's lanes are what it agreed (the smaller
                    // of the two machines' own counts); every other kind is lane
                    // 0's.
                    let lanes = match (kind, self.by_id.get(&peer).copied()) {
                        (Kind::Normal, Some(k)) => {
                            let n = agreed.clamp(1, MAX_LANES);
                            self.peers[k].lanes = n;
                            n
                        }
                        _ => 1,
                    };
                    if let Some(n) = &self.node {
                        // Interface v2.6: a join session comes with the key K5P bound its
                        // invite to and the address its CONF came from (the datagram this
                        // output answers; a responder's session begins at the CONF).
                        let join = match (kind, from) {
                            (Kind::Join, Some((_, _, addr, _))) => {
                                let mut invite_id = [0u8; 8];
                                invite_id.copy_from_slice(&peer[..8]);
                                self.ep
                                    .invite_bound_to(&invite_id)
                                    .map(|key| crate::node::join_from(key, addr))
                            }
                            _ => None,
                        };
                        if matches!(kind, Kind::Join) && join.is_none() && self.i_am_hub() {
                            self.node_counts.join_unbound += 1;
                        }
                        let kind = crate::node::session_kind(kind);
                        n.session_up(peer, session, kind, roster, join);
                    }
                    // At a hub, a join session's principal is no roster peer: the loop
                    // gives it an entry with no address, as a member's, so the path
                    // manager learns the joiner's path from what authenticates on the
                    // session, and the hub's own frames (`J_NONCE`, `J_DONE`, the log)
                    // find it. A joiner made its own entry for the principal at
                    // `JoinThrough`.
                    if kind == Kind::Join && self.i_am_hub() && self.by_id.contains_key(&peer) {
                        // Its entry is there already (a second join session with it, or a
                        // previous one still kept, draft 64): it is a join entry all the
                        // same, and goes with its last session.
                        self.join_entries.insert(peer);
                    } else if kind == Kind::Join && self.i_am_hub() {
                        let r = self.add_entry(
                            None,
                            peer,
                            Vec::new(),
                            self.roster_path,
                            Candidates::Roster {
                                hub: false,
                                addrs: Vec::new(),
                                hint: None,
                            },
                            now_ms,
                        );
                        if r.is_ok() {
                            self.join_entries.insert(peer);
                            self.node_counts.join_entries += 1;
                        } else {
                            self.node_counts.admit_refused += 1;
                        }
                    }
                    // Paths §1 cause 3: for a session this machine initiated, the RESP's
                    // source and the socket it arrived on, as the path manager names them
                    // (the address map's, as every source is). Not for a RESP that came in
                    // a relay envelope: its source is the relayed path's name, and that
                    // path is the relay's.
                    let resp = resp_from.and_then(|r| {
                        let local = r.local?;
                        let real = addr_of(&r.source);
                        (!crate::paths::is_relay_name(&real))
                            .then(|| (LocalId(local.0), self.virt(real)))
                    });
                    let (mut sealer, paths, wires) = self.sealer();
                    paths.session_up(
                        peer,
                        session,
                        session_kind(kind),
                        lanes,
                        now_ms,
                        &mut sealer,
                        wires,
                    );
                    if let Some((local, from)) = resp {
                        paths.resp_from(peer, session, local, from, now_ms, &mut sealer, wires);
                    }
                    // A member's normal session with a hub after a gap or a restart: every
                    // pair it still wants there is opened again at once; never on a rekey
                    // (relay §3). k5-p says which it is (`after_gap`): no other
                    // normal session with the hub was alive and not judged dead by
                    // `DEAD_AFTER` when this one came up (K5P §8.4's "counts"). After the
                    // path manager has the session, so the open finds its table (§1) and
                    // goes at once rather than waiting for a path.
                    if kind == Kind::Normal
                        && self.relay.hub.is_none()
                        && self.relay.known.get(&peer).is_some_and(|k| k.hub)
                    {
                        // Relay draft 22: no pair of a peer for which its own `admit` on a
                        // relayed path is not yes.
                        let (member, view) = self.member_side();
                        let out = member.hub_session(&peer, !after_gap, now_ms, &view);
                        self.relay_send(out, now_ms);
                        self.relay_arm(now_ms);
                        self.relay_want_at(&peer, now_ms);
                    }
                    self.hub_counted_now(&peer, now_ms);
                }
                Event::Promoted {
                    peer,
                    session,
                    lanes: agreed,
                } => {
                    // K5P draft 69: the session made control-only by this machine's lease
                    // is normal from now, the same session (index, keys, counters, age).
                    // No handshake is counted and nothing is sent for it: its lanes are a
                    // normal session's, and for the path manager it is a normal session
                    // becoming Established (§7.1's list; its limited table taken into the
                    // pair table, paths drafts 19, 21 and 23). The node was told of the
                    // session when it came up; nothing of the node's changes. The peer's
                    // epoch is not moved here (job 72f): it moved at this session's
                    // `Established`, and since then no lane can have taken a sending
                    // handle for the peer, because the path manager refuses every IP
                    // packet for it while both leases are out (the only way a session is
                    // made control-only by the lease). So each lane's handle is of an
                    // older epoch, and is asked for again at its next packet.
                    self.stats.promoted += 1;
                    maybe_ready = true;
                    let mut lanes = 1;
                    if let Some(&k) = self.by_id.get(&peer) {
                        lanes = agreed.clamp(1, MAX_LANES);
                        self.peers[k].lanes = lanes;
                    }
                    self.ep_dirty = true;
                    let (mut sealer, paths, wires) = self.sealer();
                    paths.session_promoted(peer, session, lanes, now_ms, &mut sealer, wires);
                    self.hub_counted_now(&peer, now_ms);
                }
                Event::Erased { peer, session } => {
                    if let Some(n) = &self.node {
                        n.session_down(peer, session);
                    }
                    self.session_started.remove(&session);
                    self.session_ready.remove(&session);
                    // Its last session gone: said once, and the next handshake's path is
                    // said again (`handshake-attempt`).
                    if self.ep.session(&peer, Slot::Current).is_none()
                        && let Some(&k) = self.by_id.get(&peer)
                    {
                        self.peers[k].hs = Attempts::default();
                        crate::log::info(
                            "peer-session-lost",
                            &[
                                ("peer", &crate::hex::encode(&peer)),
                                ("session", &session),
                                (
                                    "doing",
                                    &"a new handshake starts when there is something to send, as the back-off allows",
                                ),
                            ],
                        );
                    }

                    if self.node_hubs.contains(&peer) {
                        self.hub_redial = true;
                    }
                    if let Some(&k) = self.by_id.get(&peer) {
                        self.peers[k].epoch += 1;
                        // Its last session gone with packets still held for it: nothing
                        // else asks for the next one until another packet comes (the
                        // hold's flush routes, it asks nothing), so it is asked now.
                        if self.peers[k].hold.n > 0
                            && Slot::ALL
                                .iter()
                                .all(|s| self.ep.session(&peer, *s).is_none())
                        {
                            rekick.push(k);
                        }
                    }
                    // Its lane records can't come any more (lanerec).
                    self.ledgers.lock().expect("the ledgers").forget(session);
                    self.clocks.forget(session);
                    let (mut sealer, paths, wires) = self.sealer();
                    paths.session_down(peer, session, now_ms, &mut sealer, wires);
                    // A principal's entry at a hub goes with its last session, and an
                    // invite that is over leaves k5-p then.
                    self.join_entry_check(&peer, now_ms);
                    let mut invite_id = [0u8; 8];
                    invite_id.copy_from_slice(&peer[..8]);
                    if peer[8..] == [0; 8]
                        && self.invites_ending.contains(&invite_id)
                        && !Slot::ALL
                            .iter()
                            .any(|s| self.ep.session(&peer, *s).is_some())
                    {
                        self.invites_ending.remove(&invite_id);
                        self.ep.remove_join(&invite_id);
                        self.ep_dirty = true;
                    }
                }
                Event::KeysChanged { peer } => {
                    // Written to disk by whoever keeps the key file (the daemon's lane 0),
                    // outside this lock (`Dataplane::take_changed_keys`).
                    if !self.keys_changed.contains(&peer) {
                        self.keys_changed.push(peer);
                    }
                    self.keys_dirty.store(true, Ordering::Release);
                }
                Event::Alarm {
                    peer,
                    address,
                    muted_until_ms,
                } => {
                    self.node_counts.pair_key_alarms += 1;
                    // K5P §8.6 (draft 104): the peer's alarm in status, raised or moved.
                    if self
                        .pair_key_alarms
                        .record(peer, address, muted_until_ms, now_ms)
                    {
                        crate::log::warn("pair-key-alarm", &[("peer", &crate::hex::encode(&peer))]);
                    }
                }
            }
        }
        out.events = events;
        let lane = from.map_or(0, |f| f.0);
        let mut sends = std::mem::take(&mut out.send);
        for d in sends.drain(..) {
            self.send_datagram(d, lane, now_ms);
        }
        out.send = sends;
        if let Some((_, local, from, len)) = from {
            for d in &out.probes {
                self.stats.probes_in += 1;
                let (mut sealer, paths, wires) = self.sealer();
                paths.received(
                    d.peer,
                    local,
                    from,
                    d.session,
                    d.lane,
                    len,
                    Received::Probe(&d.packet),
                    now_ms,
                    &mut sealer,
                    wires,
                );
            }
            // Every other packet that authenticated (an empty packet, each segment of a
            // control message, one its session may not carry) marks its path alive and
            // is counted for the reports, once (paths §4, §7.3).
            for h in &out.heard {
                let (mut sealer, paths, wires) = self.sealer();
                let what = if h.empty {
                    Received::Empty
                } else {
                    Received::Control
                };
                paths.received(
                    h.peer,
                    local,
                    from,
                    h.session,
                    h.lane,
                    len,
                    what,
                    now_ms,
                    &mut sealer,
                    wires,
                );
            }
            // A whole control message is acted on, and not counted again.
            for c in &out.control {
                match frame_owner(c.ctype) {
                    FrameOwner::Relay => {
                        self.relay_frame(&c.peer, c.session, c.ctype, &c.body, now_ms);
                    }
                    // K5P's own (§8.2): k5-p acts on them and hands none up; a
                    // `PK_PING` is not even counted (§8.5). One that came up would be
                    // no layer's here.
                    FrameOwner::PairKey => self.stats.control_ignored += 1,
                    FrameOwner::Node => match &self.node {
                        Some(n) => {
                            if n.frame(c.peer, c.session, c.ctype, c.body.clone()) {
                                self.node_counts.frames += 1;
                            } else {
                                self.node_counts.frames_dropped += 1;
                            }
                        }
                        None => self.stats.control_ignored += 1,
                    },
                    FrameOwner::Paths => {
                        let (mut sealer, paths, wires) = self.sealer();
                        paths.frame(
                            c.peer,
                            c.session,
                            c.ctype,
                            &c.body,
                            now_ms,
                            &mut sealer,
                            wires,
                        );
                    }
                }
            }
        } else {
            self.stats.control_ignored += out.control.len() as u64;
        }
        out.clear();
        self.take_wires(now_ms);
        if hub_touched {
            self.hub_counts(now_ms);
        }
        if maybe_ready {
            self.flush_ready(now_ms);
        }
        for k in rekick {
            self.wants_to_send(k, now_ms);
        }
    }

    /// Records whether this member holds a normal session with hub `peer` that counts
    /// (K5P §8.4), for relay §3's second case; nothing is opened here. At a session's
    /// `Established` (whose own `after_gap` opens what a gap owes) and its promotion.
    fn hub_counted_now(&mut self, peer: &[u8; 16], now_ms: u64) {
        if self.relay.hub.is_some() || !self.relay.known.get(peer).is_some_and(|k| k.hub) {
            return;
        }
        let c = self.ep.holds_counting(peer, now_ms);
        match self.hub_counted.iter_mut().find(|(h, _)| h == peer) {
            Some((_, was)) => *was = c,
            None => self.hub_counted.push((*peer, c)),
        }
    }

    /// Relay §3's second case (relay draft 27): when this member comes to hold a normal
    /// session with a hub that counts, having held none, it opens every pair it still
    /// wants there. A session becoming Established is acted on where its event is
    /// (`after_gap`); this is the other way a session comes to count: a packet that
    /// authenticates on one on which `DEAD_AFTER` had fired. One condition, so one open
    /// for a gap: whichever of the two comes first, the second finds a session that
    /// counts.
    fn hub_counts(&mut self, now_ms: u64) {
        for k in 0..self.hub_counted.len() {
            let (hub, was) = self.hub_counted[k];
            let c = self.ep.holds_counting(&hub, now_ms);
            self.hub_counted[k].1 = c;
            if c && !was && self.relay.known.get(&hub).is_some_and(|x| x.hub) {
                let (member, view) = self.member_side();
                let out = member.hub_session(&hub, false, now_ms, &view);
                self.relay.counts.opens_on_revival += 1;
                self.relay_send(out, now_ms);
                self.relay_arm(now_ms);
                self.relay_want_at(&hub, now_ms);
            }
        }
    }

    /// Does what the path manager asked: probes to send, control messages for K5P, the
    /// `small_path` mark, and delivery reports for the lanes' pacers (each lane's sender
    /// whose data went on that path takes it).
    fn take_wires(&mut self, now_ms: u64) {
        // A control message sent here may ask for a path that isn't there, which can add
        // more; each round is smaller, and 8 rounds is far more than ever happens.
        for _ in 0..8 {
            if self.wires.is_empty() {
                return;
            }
            let mut wires = std::mem::take(&mut self.wires);
            for w in wires.drain(..) {
                match w {
                    Wire::Datagram {
                        session,
                        lane,
                        to,
                        df,
                        bytes,
                        ..
                    } => {
                        self.stats.probes_out += 1;
                        let real = self.real(to);
                        self.send_to(lane, bytes, real, df, Some(session));
                    }
                    Wire::Control {
                        peer,
                        session,
                        ctype,
                        body,
                    } => {
                        // This machine's lane records go in its REPORT (§7.3, draft 10).
                        let body = if ctype == CTYPE_REPORT {
                            self.add_lane_records(&peer, session, body, now_ms)
                        } else {
                            body
                        };
                        let mut out = std::mem::take(&mut self.out);
                        out.clear();
                        self.ep_dirty = true;
                        let r = self.ep.send_control(
                            &self.p,
                            &peer,
                            &ControlOut { ctype, body: &body },
                            now_ms,
                            &mut self.entropy,
                            &mut out,
                        );
                        if r.is_err() {
                            self.stats.send_failed += 1;
                            self.stats.send_failed_control += 1;
                        }
                        let mut sends = std::mem::take(&mut out.send);
                        for d in sends.drain(..) {
                            self.send_datagram(d, 0, now_ms);
                        }
                        out.send = sends;
                        out.clear();
                        self.out = out;
                    }
                    Wire::Hint { peer, hint } => {
                        // Written to the key file by whoever keeps it, outside this lock
                        // (`Dataplane::take_changed_hints`); the latest for the peer wins.
                        // Never for a peer k5-p no longer holds (a `Forget` ended it).
                        if self.by_id.contains_key(&peer) {
                            self.hints_changed.retain(|(p, _)| *p != peer);
                            self.hints_changed.push((peer, hint));
                            self.keys_dirty.store(true, Ordering::Release);
                        }
                    }
                    Wire::SmallPath { peer, addr, small } => {
                        self.ep_dirty = true;
                        self.ep
                            .set_small_path(&peer, &source_of(addr), small, now_ms);
                    }
                    Wire::TargetChanged {
                        peer,
                        to,
                        small,
                        moved,
                    } => self.target_changed(&peer, to, small, moved, now_ms),
                    Wire::Delivery {
                        peer,
                        path,
                        rx_packets,
                        rx_rate,
                        srtt_us,
                    } => {
                        // Each lane's sender whose data went on that path takes it, at its
                        // next pass.
                        // The rate is the tag record's; the loss is the lane records'.
                        let _ = (rx_packets, srtt_us);
                        if let Some(&k) = self.by_id.get(&peer) {
                            for q in &mut self.deliveries {
                                q.push(Delivery {
                                    peer: k,
                                    path,
                                    what: Evidence::Rate(rx_rate),
                                    at_ms: now_ms,
                                });
                            }
                        }
                    }
                    Wire::LaneRecord {
                        peer,
                        session,
                        lane,
                        settled,
                        count,
                    } => self.take_lane_record(&peer, session, lane, settled, count, now_ms),
                }
            }
            if self.wires.is_empty() {
                self.wires = wires;
            }
        }
    }

    /// Sends one datagram the endpoint made, outside the batch: a handshake message to
    /// the peer's handshake address, or to where its message came from (K5P §4, from the
    /// socket of lane `lane`, the one it arrived on); a transport packet of a session (a
    /// control frame, an empty packet) where the path manager says (§5), or nowhere if no
    /// path of its session's table may carry it.
    fn send_datagram(&mut self, d: Datagram, lane: u8, now_ms: u64) {
        let marked = d.session;
        self.count_output(&d.bytes);
        let to = match (&d.to, d.session) {
            // A handshake's reply goes where its message came from (§4).
            (To::Source(s), _) => Some((lane, addr_of(s), Df::Set)),
            // Paths §9: the CONF goes on the relayed path the RESP came through.
            (To::Peer(id), None)
                if matches!(PacketType::of(&d.bytes), Ok(PacketType::Conf))
                    && self.resp_via.get(id).is_some_and(|(_, t)| *t == now_ms) =>
            {
                let (via, _) = self.resp_via.remove(id).expect("checked");
                Some((0, self.real(via), Df::Set))
            }
            (To::Peer(id), None) => {
                let id = *id;
                let (to, changed) = self.paths.handshake_target(&id, now_ms);
                // A target that moved since the last look ([`Paths::check_targets`] runs
                // after the timers and the relay's changes): this message was made for
                // the old one; K5P's next is made for the new one.
                if let (Some(t), Some((small, moved))) = (to, changed) {
                    self.target_changed(&id, t, small, moved, now_ms);
                }
                // A transmission's first datagram: its resend goes on the next relayed
                // path.
                // Its index: an INIT's and a cookie request's `sender_index`, a fragment's
                // `frag_id` (K5P §4.1, §4.7, §4.8).
                let index = |b: &[u8]| u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                let first = match PacketType::of(&d.bytes) {
                    Ok(PacketType::Init | PacketType::CookieRequest) if d.bytes.len() >= 8 => {
                        Some(index(&d.bytes))
                    }
                    Ok(PacketType::Fragment) => k5p::wire::Fragment::parse(&d.bytes)
                        .ok()
                        .filter(|f| f.index() == 0 && f.of() == k5p::wire::FragmentOf::Init)
                        .map(|f| f.frag_id()),
                    _ => None,
                };
                if let Some(i) = first {
                    self.paths.handshake_sent(&id, i);
                    self.note_attempt(&id, to, now_ms);
                }
                to.map(|a| (0, self.real(a), Df::Set))
            }
            (To::Peer(id), Some(session)) => {
                let id = *id;
                let (mut sealer, paths, wires) = self.sealer();
                let o = paths.route_control(&id, session, now_ms, &mut sealer, wires);
                if o.is_some() {
                    self.session_ready.entry(session).or_insert(now_ms);
                }
                match o {
                    Some((o, second)) => {
                        // During failover the same bytes go on the second path too (§5).
                        if let Some(o2) = second {
                            let to = self.real(o2.to);
                            self.send_to(o2.socket_lane, d.bytes.clone(), to, Df::Set, marked);
                        }
                        Some((o.socket_lane, self.real(o.to), Df::Set))
                    }
                    None => {
                        // A control frame waits for a path of its session's table (§3):
                        // kept a moment, and sent when a probe validates one.
                        if self.ctl_wait.len() == CTL_WAIT_MAX {
                            self.ctl_wait.remove(0);
                            self.stats.send_failed += 1;
                            self.stats.send_failed_control += 1;
                        }
                        self.ctl_wait.push((now_ms, id, session, d.bytes));
                        self.stats.control_waited += 1;
                        return;
                    }
                }
            }
        };
        match to {
            Some((lane, addr, df)) => self.send_to(lane, d.bytes, addr, df, marked),
            // Only a handshake message to the peer has no `to` here: the path manager
            // knows no address for its handshake.
            None => {
                self.stats.send_failed += 1;
                self.stats.send_failed_handshake += 1;
            }
        }
    }

    /// Handshakes with `peer` now go to `to` (the path rules' doing,
    /// [`Wire::TargetChanged`]): K5P is told, and uses the cookie and `small_path` mark
    /// it keeps for `to` (K5P §4.6, §4.8; relay §5: each relayed path's name has its
    /// own), forgetting nothing of the address before. The mark is set for `to` if its
    /// path is small, so the next attempt starts as that path needs: a whole INIT with
    /// `to`'s own `mac2` or none, never another address's, or, on a small path, fragments
    /// under `to`'s cookie or a cookie request first. `moved`: handshakes went to
    /// another address before (counted), not to none.
    fn target_changed(
        &mut self,
        peer: &[u8; 16],
        to: SocketAddr,
        small: bool,
        moved: bool,
        now_ms: u64,
    ) {
        self.ep_dirty = true;
        let at = source_of(to);
        self.ep.handshake_target_changed(peer, &at);
        if small {
            self.ep.set_small_path(peer, &at, true, now_ms);
        }
        if moved {
            self.stats.target_changes += 1;
        }
    }

    /// Counts a datagram the endpoint made by its type (K5P §4): what `status`, the
    /// metrics and the soak show of the handshake the endpoint is running.
    fn count_output(&mut self, bytes: &[u8]) {
        let s = &mut self.stats;
        match PacketType::of(bytes) {
            Ok(PacketType::Init) => s.out_init += 1,
            Ok(PacketType::Resp) => s.out_resp += 1,
            Ok(PacketType::Conf) => s.out_conf += 1,
            Ok(PacketType::CookieRequest) => s.out_cookie_request += 1,
            Ok(PacketType::CookieReply) => s.out_cookie_reply += 1,
            Ok(PacketType::Fragment) => s.out_fragments += 1,
            Ok(PacketType::Transport) | Err(_) => {}
        }
    }

    /// Sends the control frames that waited for a path and now have one; drops those
    /// that waited `HOLD_MS`, counted (`send_failed_control`). A dropped frame is gone
    /// unless its sender's own rule sends it again: K5P its own frames (§9.1, §8.4),
    /// k5-node a request at 1, 2 and 4 s (control §8), a hub's session its `HEAD` within
    /// 60 s (control §4.1, step 1); not the sent-first `ENTRY` and `HEAD` (§2.4), nor a
    /// result such as `SUBMIT_RESULT` ([`PathStats::control_no_path`]).
    fn flush_control(&mut self, now_ms: u64) {
        if self.ctl_wait.is_empty() {
            return;
        }
        let waiting = std::mem::take(&mut self.ctl_wait);
        for (at, peer, session, bytes) in waiting {
            if now_ms.saturating_sub(at) >= HOLD_MS {
                self.stats.send_failed += 1;
                self.stats.send_failed_control += 1;
                continue;
            }
            let (mut sealer, paths, wires) = self.sealer();
            match paths.route_ready(&peer, session, now_ms, &mut sealer, wires) {
                Some((o, second)) => {
                    let ready = *self.session_ready.entry(session).or_insert(now_ms);
                    let validated_after = self
                        .session_started
                        .get(&session)
                        .map_or("-".to_string(), |t| ready.saturating_sub(*t).to_string());
                    crate::log::debug(
                        "control-frame-waited",
                        &[
                            ("peer", &crate::hex::encode(&peer)),
                            ("waited_ms", &now_ms.saturating_sub(at)),
                            ("validated_after_ms", &validated_after),
                        ],
                    );
                    if let Some(o2) = second {
                        let to = self.real(o2.to);
                        self.send_to(o2.socket_lane, bytes.clone(), to, Df::Set, Some(session));
                    }
                    let to = self.real(o.to);
                    self.send_to(o.socket_lane, bytes, to, Df::Set, Some(session));
                }
                None => self.ctl_wait.push((at, peer, session, bytes)),
            }
        }
        // A request the silent-path rule sent with a frame (§4, d9).
        self.take_wires(now_ms);
    }

    /// [`wrap_relayed`](Self::wrap_relayed) for the outbox: a wrapped datagram keeps its
    /// session, and its mark for the lane records is read from the packet behind the
    /// envelope's header ([`Mark::of`]), so relayed sends go in the ledgers as direct ones
    /// do.
    fn relayed_or(
        &mut self,
        bytes: Vec<u8>,
        to: SocketAddr,
        session: Option<u32>,
    ) -> Option<(Vec<u8>, SocketAddr, Option<u32>)> {
        if !paths::is_relay_name(&to) {
            return Some((bytes, to, session));
        }
        let (b, t) = self.wrap_relayed(bytes, to)?;
        Some((b, t, session))
    }

    /// Puts one datagram in lane `lane`'s outbox: that lane's thread sends it from its
    /// socket of the address's family, at the end of the pass that made it, or when woken.
    fn send_to(&mut self, lane: u8, bytes: Vec<u8>, to: SocketAddr, df: Df, session: Option<u32>) {
        let Some((bytes, to, session)) = self.relayed_or(bytes, to, session) else {
            return;
        };
        let lane = if usize::from(lane) < self.outbox.len() {
            usize::from(lane)
        } else {
            0
        };
        self.outbox[lane].push(Outgoing {
            to,
            df,
            bytes,
            session,
            via0: false,
            ticket: None,
        });
    }

    /// Puts a datagram of a packet lane `lane` read in that lane's own outbox, to leave
    /// from the socket `socket_lane` names (the lane's own, or lane 0's through the lane's
    /// copy of it): so it goes before anything the lane sends after it. Any other socket
    /// lane is that lane's outbox, as [`send_to`](Self::send_to).
    fn send_from(
        &mut self,
        lane: u8,
        socket_lane: u8,
        bytes: Vec<u8>,
        to: SocketAddr,
        df: Df,
        session: Option<u32>,
    ) {
        let Some((bytes, to, session)) = self.relayed_or(bytes, to, session) else {
            return;
        };
        if usize::from(lane) >= self.outbox.len() || (socket_lane != lane && socket_lane != 0) {
            self.send_to(socket_lane, bytes, to, df, session);
            return;
        }
        self.outbox[usize::from(lane)].push(Outgoing {
            to,
            df,
            bytes,
            session,
            via0: socket_lane != lane,
            ticket: None,
        });
    }

    /// Wakes every lane whose packets are held for some peer, so that it sends them
    /// ([`flush_lane`](Self::flush_lane)) if they can go now.
    fn wake_held(&mut self) {
        let lanes = self.peers.iter().fold(0u8, |a, q| a | q.hold.lanes);
        if lanes == 0 {
            return;
        }
        for (l, info) in self.lanes.iter().enumerate() {
            if lanes & (1 << (l % 8)) != 0 {
                ring(&self.waker, info.wake, &info.woken, || {});
            }
        }
    }

    /// Wakes every lane.
    fn wake_all(&mut self) {
        for info in &self.lanes {
            ring(&self.waker, info.wake, &info.woken, || {});
        }
    }

    /// Whether the drain numbered `generation` is done: every outbox is empty, and every lane
    /// has sent a batch it took at `generation` or later. A control frame waiting for a path is
    /// not waited for (control draft 145): it is counted and lost.
    fn drain_done(&self, generation: u64) -> bool {
        self.outbox.iter().all(Vec::is_empty) && self.lanes.iter().all(|l| l.sent_gen >= generation)
    }

    /// Wakes every lane but `me` whose outbox holds something.
    fn wake_others(&mut self, me: u8) {
        for (l, q) in self.outbox.iter().enumerate() {
            if l != usize::from(me) && !q.is_empty() {
                ring(&self.waker, self.lanes[l].wake, &self.lanes[l].woken, || {});
            }
        }
    }

    /// Sends the control frames that waited for a path, and wakes the lanes whose packets
    /// are held: each sends its own if they can go now ([`flush_lane`](Self::flush_lane)).
    fn flush_ready(&mut self, now_ms: u64) {
        self.flush_control(now_ms);
        self.wake_held();
    }

    /// Sends what lane `lane` read and is held, for every peer, oldest first, while each
    /// can go where the lane's next packet would: the same K5P lane and the same route as
    /// [`Dataplane::seal_slot`] gives it, sealed by the endpoint, from the lane's own outbox
    /// ([`send_from`](Self::send_from)). Its thread calls this only while its batch has
    /// nothing sealed and unsent, so what was held leaves before anything the lane read
    /// after it, and after everything it read before. A packet now too big for the path
    /// is dropped; at the first with no session or no path, the rest of the lane's wait.
    /// Another lane's held packets are not looked at: they neither wait for this lane's,
    /// nor this lane's for them.
    fn flush_lane(&mut self, lane: u8, now_ms: u64) {
        for k in 0..self.peers.len() {
            while let Some(pos) = self.peers[k].hold.first_of(lane) {
                match self.seal_held(k, lane, pos, now_ms) {
                    OneOffResult::Wait => break,
                    OneOffResult::Done => {
                        self.stats.sealed += 1;
                        self.stats.held_flushed += 1;
                    }
                    OneOffResult::Refused => self.stats.refused += 1,
                    OneOffResult::Dropped => {
                        self.stats.hold_dropped += 1;
                        self.stats.held_too_big += 1;
                    }
                }
                self.peers[k].hold.remove(pos);
            }
        }
    }

    /// Seals the packet at position `pos` of peer `k`'s hold, which lane `lane` read, as
    /// that lane's next packet would be ([`flush_lane`](Self::flush_lane)).
    fn seal_held(&mut self, k: usize, lane: u8, pos: usize, now_ms: u64) -> OneOffResult {
        let id = self.peers[k].id;
        let n = self.peers[k].lanes.max(1);
        let kl = if lane < n { lane } else { lane % n };
        let len = self.peers[k].hold.packet(pos).len();
        let (mut sealer, paths, wires) = self.sealer();
        let route = paths.route_ip(&id, kl, len + HEAD + TAG, now_ms, &mut sealer, wires);
        let (o, dup) = match route {
            Ok(r) => r,
            Err(k5net_path::Refused::TooBig) => return OneOffResult::Dropped,
            Err(_) => return OneOffResult::Wait,
        };
        self.out.send.clear();
        self.ep_dirty = true;
        let packet = self.peers[k].hold.packet(pos);
        let r = self.ep.send_ip(
            &self.p,
            &id,
            &IpOut {
                class: Class::Ip,
                lane: kl,
                packet,
            },
            now_ms,
            &mut self.entropy,
            &mut self.out,
        );
        let mut sends = std::mem::take(&mut self.out.send);
        for d in sends.drain(..) {
            if d.session.is_some() && matches!(d.to, To::Peer(p) if p == id) {
                if let Some(dd) = dup {
                    let to = self.real(dd.to);
                    self.send_from(lane, dd.socket_lane, d.bytes.clone(), to, dd.df, d.session);
                    self.stats.duplicated += 1;
                }
                let to = self.real(o.to);
                self.send_from(lane, o.socket_lane, d.bytes, to, o.df, d.session);
            } else {
                self.send_datagram(d, 0, now_ms);
            }
        }
        self.out.send = sends;
        match r {
            Ok(_) => OneOffResult::Done,
            Err(Refused::NoSession) => OneOffResult::Wait,
            Err(_) => OneOffResult::Refused,
        }
    }

    /// Seals fragment `frags[at..at + len]` for peer `k` on lane 0 and sends it on its
    /// own, where the path manager says.
    fn seal_one(&mut self, k: usize, src: OneOff, now_ms: u64) -> OneOffResult {
        let id = self.peers[k].id;
        let OneOff::Fragment(at, len) = src;
        let (mut sealer, paths, wires) = self.sealer();
        let route = paths.route_ip(&id, 0, len + HEAD + TAG, now_ms, &mut sealer, wires);
        let Ok((o, dup)) = route else {
            return OneOffResult::Wait;
        };
        self.out.send.clear();
        self.ep_dirty = true;
        let packet = &self.frags[at..at + len];
        let r = self.ep.send_ip(
            &self.p,
            &id,
            &IpOut {
                class: Class::Ip,
                lane: 0,
                packet,
            },
            now_ms,
            &mut self.entropy,
            &mut self.out,
        );
        let mut sends = std::mem::take(&mut self.out.send);
        for d in sends.drain(..) {
            if d.session.is_some() && matches!(d.to, To::Peer(p) if p == id) {
                // The IP packet itself: where the path manager said.
                if let Some(dd) = dup {
                    let to = self.real(dd.to);
                    self.send_to(dd.socket_lane, d.bytes.clone(), to, dd.df, d.session);
                    self.stats.duplicated += 1;
                }
                let to = self.real(o.to);
                self.send_to(o.socket_lane, d.bytes, to, o.df, d.session);
            } else {
                self.send_datagram(d, 0, now_ms);
            }
        }
        self.out.send = sends;
        match r {
            Ok(_) => OneOffResult::Done,
            Err(Refused::NoSession) => OneOffResult::Wait,
            Err(_) => OneOffResult::Refused,
        }
    }
}

/// Binds one lane's sockets (at most one IPv4 and one IPv6), with the settings' buffers;
/// each set-up that fell back from a call it asked for is logged once.
fn bind_lane(
    listen: &[SocketAddr],
    settings: &Settings,
    warnings: &mut Vec<String>,
) -> io::Result<(Option<Udp>, Option<Udp>)> {
    let (mut v4, mut v6) = (None, None);
    for a in listen {
        let slot = if a.is_ipv6() { &mut v6 } else { &mut v4 };
        if slot.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at most one listening address of each family",
            ));
        }
        let mut u = Udp::bind(*a, settings.udp)?;
        if let Some(w) = setup_warning(&u, settings.udp) {
            warnings.push(w);
        }
        if (settings.send_buffer.is_some() || settings.recv_buffer.is_some())
            && let Err(e) = u.set_buffers(settings.send_buffer, settings.recv_buffer)
        {
            let w = format!(
                "the socket on {} kept its buffers ({e}): asked {:?} to send, {:?} to receive",
                u.local_addr(),
                settings.send_buffer,
                settings.recv_buffer
            );
            warnings.push(w);
        }
        *slot = Some(u);
    }
    if v4.is_none() && v6.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no listening address",
        ));
    }
    Ok((v4, v6))
}

/// The send buffer the lanes share ([`SendShare`]): the default that `sock` (lane 0's,
/// just made) reports, on Linux with `send_share` on, more than one lane, and no
/// `send_buffer`; else 0 (off).
fn share_base(settings: &Settings, sock: Option<&Udp>) -> usize {
    if !cfg!(target_os = "linux")
        || !settings.send_share
        || settings.send_buffer.is_some()
        || settings.lanes <= 1
    {
        return 0;
    }
    sock.and_then(|u| u.buffers().ok()).map_or(0, |b| b.send)
}

/// Lane `lane`'s helper threads, if the settings give it any (at most 3), named
/// `k5net-l<lane>h<i>`.
fn lane_helpers(settings: &Settings, lane: u8) -> io::Result<Option<Helpers>> {
    let n = usize::from(settings.helpers);
    if n > elephant::MAX_HELPERS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("at most {} helpers a lane", elephant::MAX_HELPERS),
        ));
    }
    if n == 0 {
        return Ok(None);
    }
    Helpers::new(n, &format!("k5net-l{lane}h")).map(Some)
}

/// Wakes a lane, unless a wake is already on its way: a byte to its wake socket `to`
/// from `sock`, then its flag `woken`. `between` runs between the two: a test's seam,
/// nothing otherwise.
///
/// **The byte goes first and the flag after it,** so whenever a byte waits in the wake
/// socket the flag is set (or about to be) and the lane's next pass ([`take_wake`]) reads
/// it. With the flag first, a pass could clear the flag and find nothing just before the
/// byte arrived: the byte then kept poll(2) returning at once, a spin at a whole core
/// until the next wake (seen on the two-Mac test, where every `status --all` wakes lane
/// 0).
fn ring(sock: &UdpSocket, to: SocketAddr, woken: &AtomicBool, between: impl FnOnce()) {
    if !woken.load(Ordering::Acquire) {
        let _ = sock.send_to(&[1], to);
        between();
        woken.store(true, Ordering::Release);
    }
}

/// A lane's pass takes its wakes: if its flag is set, it clears it and reads every byte
/// waiting in its wake socket ([`ring`]).
fn take_wake(woken: &AtomicBool, wake: &UdpSocket) {
    if woken.swap(false, Ordering::AcqRel) {
        drain_wake(wake);
    }
}

/// Reads every byte waiting in a lane's wake socket, flag or not: after a wait that
/// ended and a pass that found nothing to do (`run`). A byte that arrived after the pass
/// that cleared the flag had read the socket would otherwise end every wait at once.
fn drain_wake(wake: &UdpSocket) {
    let mut b = [0u8; 16];
    while wake.recv(&mut b).is_ok() {}
}

/// The one socket every wake is sent from (`Core::waker`, and each [`Waker`]'s copy of
/// it): bound to 127.0.0.1, a port the kernel picks. It is never read.
fn wake_sender() -> io::Result<UdpSocket> {
    let w = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    w.set_nonblocking(true)?;
    Ok(w)
}

/// A lane's wake socket: another lane, or a thread with a [`Waker`], sends it a byte when
/// it has work for the lane. It is connected to the one sender (`from`, [`wake_sender`]),
/// so the kernel drops a datagram from any other socket: no other process on the machine
/// can reach it. (What it reads is only ever thrown away, [`drain_wake`]; a datagram
/// from elsewhere could at most have ended a wait early.)
fn wake_socket(from: SocketAddr) -> io::Result<UdpSocket> {
    let w = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    w.connect(from)?;
    w.set_nonblocking(true)?;
    Ok(w)
}

impl Stats {
    /// The sum of two sets of counters: a lane's own and the shared part's.
    pub fn plus(self, o: Stats) -> Stats {
        Stats {
            tun_packets: self.tun_packets + o.tun_packets,
            sealed: self.sealed + o.sealed,
            opened: self.opened + o.opened,
            written: self.written + o.written,
            write_failed: self.write_failed + o.write_failed,
            no_route: self.no_route + o.no_route,
            tun_read_failed: self.tun_read_failed + o.tun_read_failed,
            tun_failing: self.tun_failing + o.tun_failing,
            tun_reopens: self.tun_reopens + o.tun_reopens,
            held: self.held + o.held,
            held_for_path: self.held_for_path + o.held_for_path,
            hold_dropped: self.hold_dropped + o.hold_dropped,
            held_behind: self.held_behind + o.held_behind,
            held_flushed: self.held_flushed + o.held_flushed,
            held_too_big: self.held_too_big + o.held_too_big,
            refused: self.refused + o.refused,
            icmp_sent: self.icmp_sent + o.icmp_sent,
            icmp_limited: self.icmp_limited + o.icmp_limited,
            too_big_dropped: self.too_big_dropped + o.too_big_dropped,
            fragments: self.fragments + o.fragments,
            bad_inner: self.bad_inner + o.bad_inner,
            bad_source: self.bad_source + o.bad_source,
            data_no_lease: self.data_no_lease + o.data_no_lease,
            ff_source: self.ff_source + o.ff_source,
            rx_panics: self.rx_panics + o.rx_panics,
            tx_panics: self.tx_panics + o.tx_panics,
            timer_panics: self.timer_panics + o.timer_panics,
            control_ignored: self.control_ignored + o.control_ignored,
            probes_in: self.probes_in + o.probes_in,
            probes_out: self.probes_out + o.probes_out,
            duplicated: self.duplicated + o.duplicated,
            target_changes: self.target_changes + o.target_changes,
            relayed_out: self.relayed_out + o.relayed_out,
            send_failed: self.send_failed + o.send_failed,
            send_failed_handshake: self.send_failed_handshake + o.send_failed_handshake,
            send_failed_control: self.send_failed_control + o.send_failed_control,
            send_failed_outbox: self.send_failed_outbox + o.send_failed_outbox,
            out_init: self.out_init + o.out_init,
            out_resp: self.out_resp + o.out_resp,
            out_conf: self.out_conf + o.out_conf,
            out_cookie_request: self.out_cookie_request + o.out_cookie_request,
            out_cookie_reply: self.out_cookie_reply + o.out_cookie_reply,
            out_fragments: self.out_fragments + o.out_fragments,
            wants_given: self.wants_given + o.wants_given,
            wants_withdrawn: self.wants_withdrawn + o.wants_withdrawn,
            established: self.established + o.established,
            promoted: self.promoted + o.promoted,
            inner_udp: self.inner_udp + o.inner_udp,
            latency: self.latency + o.latency,
            bulk: self.bulk + o.bulk,
            traffic_dropped: self.traffic_dropped + o.traffic_dropped,
            paced: self.paced + o.paced,
            ecn_dropped: self.ecn_dropped + o.ecn_dropped,
            ecn_marked: self.ecn_marked + o.ecn_marked,
            control_waited: self.control_waited + o.control_waited,
            hub_redials: self.hub_redials + o.hub_redials,
            net_changes: self.net_changes + o.net_changes,
            net_resyncs: self.net_resyncs + o.net_resyncs,
            locals_changed: self.locals_changed + o.locals_changed,
            tun_writes: self.tun_writes + o.tun_writes,
            passes: self.passes + o.passes,
            lanes_quiet: self.lanes_quiet + o.lanes_quiet,
            ticks: self.ticks + o.ticks,
            handle_sealed: self.handle_sealed + o.handle_sealed,
            handle_opened: self.handle_opened + o.handle_opened,
            handle_handed_back: self.handle_handed_back + o.handle_handed_back,
            split_batches: self.split_batches + o.split_batches,
            helper_sealed: self.helper_sealed + o.helper_sealed,
            blocks: self.blocks + o.blocks,
            blocks_max_out: self.blocks_max_out.max(o.blocks_max_out),
            burned: self.burned + o.burned,
            waits: self.waits + o.waits,
            blocked_waits: self.blocked_waits + o.blocked_waits,
            zero_waits: self.zero_waits + o.zero_waits,
            idle_wakes: self.idle_wakes + o.idle_wakes,
            no_buffers: self.no_buffers + o.no_buffers,
            latency_dropped: self.latency_dropped + o.latency_dropped,
            stale_dropped: self.stale_dropped + o.stale_dropped,
            head_dropped: self.head_dropped + o.head_dropped,
            lane_records_sent: self.lane_records_sent + o.lane_records_sent,
            lane_records_taken: self.lane_records_taken + o.lane_records_taken,
            lane_intervals: self.lane_intervals + o.lane_intervals,
            lane_intervals_no_loss: self.lane_intervals_no_loss + o.lane_intervals_no_loss,
            lane_records_stale: self.lane_records_stale + o.lane_records_stale,
            lane_records_ahead: self.lane_records_ahead + o.lane_records_ahead,
            lane_records_more: self.lane_records_more + o.lane_records_more,
            send_shares: self.send_shares + o.send_shares,
            send_share_max: self.send_share_max.max(o.send_share_max),
            bulk_share_max: self.bulk_share_max.max(o.bulk_share_max),
            share_dropped: self.share_dropped + o.share_dropped,
            policy_out_dropped: self.policy_out_dropped + o.policy_out_dropped,
            policy_in_dropped: self.policy_in_dropped + o.policy_in_dropped,
            policy_icmp_local: self.policy_icmp_local + o.policy_icmp_local,
            policy_icmp_peer: self.policy_icmp_peer + o.policy_icmp_peer,
            policy_icmp_limited: self.policy_icmp_limited + o.policy_icmp_limited,
        }
    }
}

impl<T: PacketSource + PacketSink, E: Entropy> Dataplane<T, E> {
    /// Lane 0 for the machine whose key is `key`, reading and writing `tun`, with one
    /// socket per address in `listen` (at most one IPv4 and one IPv6), knowing `peers`.
    /// `now_ms` is the loop's clock now. A socket whose set-up fell back from a call it
    /// asked for is kept, for the daemon to log once (`socket-setup`;
    /// [`setup_warnings`](Self::setup_warnings)). More
    /// lanes are added with [`add_lane`](Self::add_lane), each for a thread of its own.
    pub fn new(
        key: &NodeKey,
        settings: Settings,
        tun: T,
        listen: &[SocketAddr],
        peers: Vec<Peer>,
        mut entropy: E,
        now_ms: u64,
    ) -> io::Result<Self> {
        let p = settings.provider.provider;
        let mut warnings = Vec::new();
        let (v4, v6) = bind_lane(listen, &settings, &mut warnings)?;
        let ceiling = settings
            .path_ceiling
            .unwrap_or(0)
            .max(peers.iter().map(|q| q.path_size).max().unwrap_or(0));
        let slot = slot_for(ceiling.max(inner::FLOOR));
        let layout = Layout::new(HEAD, TAG, 16, slot + ENVELOPE_ROOM)
            .and_then(|l| l.with_front(ENVELOPE_ROOM))
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        check_tun_mtu(settings.tun_mtu, &layout)?;
        let me = Identity {
            peer_id: key.peer_id,
            network_id: settings.network_id,
            static_secret: Zeroizing::new(*key.static_secret),
            kem: key.kem(&p),
            hub: settings.hub,
        };
        let lanes = settings.lanes.clamp(1, MAX_LANES);
        let config = Config {
            suites: settings.suites,
            lanes,
            ..Config::default()
        };
        let mut ep = Endpoint::new(&p, me, config, RealGate::new(), &mut entropy, now_ms);
        // A rotation submitted and not applied or over (control §3.4): its keys are on
        // the disk beside the current ones, and an INIT to the new key is answered.
        if let Some(next) = &key.next {
            ep.submit_rotation(&p, Zeroizing::new(*next.static_secret), next.kem(&p));
        }
        // Path MTU probing goes up to the largest path a peer was given, within the slots
        // (a static peer's `path`; the slot's own size with no peer yet).
        let max_size = if ceiling == 0 {
            slot
        } else {
            ceiling.min(slot)
        };
        let tunnel = settings
            .mesh
            .iter()
            .map(|m| paths::prefix_of(m.addr(), m.length()))
            .collect();
        let tx = TxBatch::new(layout, settings.tx_slots);
        // A peer's queues hold handles to the batch's slots, and one read from the TUN
        // fills up to every slot. A bulk queue smaller than the batch would drop the rest
        // of a full read before anything was sent (measured: half of every read of 512,
        // with the default of 256; tests/bench_loop.rs). The loop reads nothing more while
        // a queue holds packets, so the TUN's own queue is what pushes back.
        let mut traffic_cfg = settings.traffic;
        traffic_cfg.bulk_cap = traffic_cfg.bulk_cap.max(tx.capacity());
        let waker = wake_sender()?;
        let wake = wake_socket(waker.local_addr()?)?;
        let woken = Arc::new(AtomicBool::new(false));
        let sockets: Vec<SocketAddr> = v4.iter().chain(v6.iter()).map(Udp::local_addr).collect();
        let core = Core {
            p,
            ep,
            entropy,
            layout,
            peers: Vec::new(),
            dead_slots: Vec::new(),
            free_slots: Vec::new(),
            slot_gen: 0,
            by_id: HashMap::new(),
            routes: HashMap::new(),
            out: Output::default(),
            probe_out: Output::default(),
            paths: Paths::new(max_size, tunnel, settings.hub, OsRandom),
            wires: Vec::new(),
            ctl_wait: Vec::new(),
            session_started: HashMap::new(),
            session_ready: HashMap::new(),
            resp_via: HashMap::new(),
            relayed_restarts_seen: 0,
            hub_counted: Vec::new(),
            hub_redial: false,
            #[cfg(feature = "dev-static-peers")]
            panic_on: None,
            #[cfg(feature = "dev-static-peers")]
            panic_on_inner: None,
            #[cfg(feature = "dev-static-peers")]
            panic_on_timers: false,
            ecn: EcnCounts::default(),
            net: Net::default(),
            locals: Vec::new(),
            map: Vec::new(),
            traffic_cfg,
            mesh: settings.mesh.clone(),
            scratch: vec![0u8; inner::ICMP_MAX.max(slot)].into_boxed_slice(),
            frags: vec![0u8; MAX_FRAGMENTS * slot].into_boxed_slice(),
            frag_at: [(0, 0); MAX_FRAGMENTS],
            warnings,
            stats: Stats::default(),
            lanes: vec![LaneInfo {
                sockets,
                wake: wake.local_addr()?,
                woken: woken.clone(),
                sent_gen: 0,
            }],
            outbox: vec![Vec::new()],
            deliveries: vec![Vec::new()],
            ledgers: Arc::new(Mutex::new(Ledgers::new())),
            clocks: Clocks::new(),
            next_expire: now_ms + lanerec::IDLE_MS,
            join_sweep_at: now_ms + JOIN_SWEEP_MS,
            waker,
            max_lanes: lanes,
            settings: settings.clone(),
            trace: Arc::new(TraceRing::new()),
            send_share: Arc::new(SendShare {
                active: std::sync::atomic::AtomicU8::new(0),
                base: share_base(&settings, v4.as_ref().or(v6.as_ref())),
                bulk: settings.bulk_share && settings.drain && settings.lanes > 1,
            }),
            last_tick: now_ms,
            handles_live: false,
            ep_deadline: None,
            ep_dirty: true,
            ep_asked: now_ms,
            keys_changed: Vec::new(),
            last_head: None,
            hints_changed: Vec::new(),
            keys_dirty: Arc::new(AtomicBool::new(false)),
            drain_asked: Arc::new(AtomicBool::new(false)),
            drain_gen: 0,
            drained: Arc::new(std::sync::Condvar::new()),
            want_due: u64::MAX,
            node: None,
            node_ready: false,
            node_hubs: std::collections::HashSet::new(),
            trying: std::collections::HashSet::new(),
            join_entries: std::collections::HashSet::new(),
            join_principal: None,
            invites_ending: std::collections::HashSet::new(),
            node_counts: NodeCounts::default(),
            pair_key_alarms: crate::pair_key_alarm::PairKeyAlarms::default(),
            #[cfg(feature = "dev-owed-events")]
            owed_held: false,
            roster_path: ceiling.max(inner::FLOOR),
            relay: crate::relay::Relay::new(
                key.peer_id,
                settings
                    .hub
                    .then(|| k5net_relay::hub::Hub::new(settings.relay, &mut OsRandom)),
            ),
            policy: PacketPolicy::new(key.peer_id, now_ms),
            relay_link: settings
                .hub
                .then(|| k5net_relay::fair::Link::new(settings.relay.link_rate, now_ms)),
        };
        let helpers = lane_helpers(&settings, 0)?;
        let mut dp = Self::lane_with(
            Arc::new(Mutex::new(core)),
            0,
            tun,
            (v4, v6),
            wake,
            woken,
            layout,
            &settings,
            helpers,
            now_ms,
        );
        {
            let core = Arc::clone(&dp.core);
            let mut c = core.lock().expect("the shared state");
            c.net.prefixes = prefix_lengths().unwrap_or_default();
            c.refresh_locals(now_ms);
            for peer in peers {
                // The pair keys stored for it, read from disk with the machine's key.
                let keys = stored_of(&p, key, &peer.id);
                c.add_peer(peer, keys, now_ms)?;
            }
        }
        dp.sync_peers();
        Ok(dp)
    }

    #[allow(clippy::too_many_arguments)]
    fn lane_with(
        core: Arc<Mutex<Core<E>>>,
        lane: u8,
        tun: T,
        (v4, v6): (Option<Udp>, Option<Udp>),
        wake: UdpSocket,
        woken: Arc<AtomicBool>,
        layout: Layout,
        settings: &Settings,
        helpers: Option<Helpers>,
        now_ms: u64,
    ) -> Self {
        let tx = TxBatch::new(layout, settings.tx_slots);
        let rx = RxBatch::new(settings.rx_bytes, layout.slot());
        let gro = Coalescer::new(settings.gro, rx.capacity());
        let cap = tx.capacity();
        let rx_cap = rx.capacity();
        let (trace, ledgers, p, send_share, keys_dirty, drain_asked) = {
            let c = core.lock().expect("the shared state");
            (
                Arc::clone(&c.trace),
                Arc::clone(&c.ledgers),
                c.p,
                Arc::clone(&c.send_share),
                Arc::clone(&c.keys_dirty),
                Arc::clone(&c.drain_asked),
            )
        };
        Dataplane {
            core,
            lane,
            tun,
            v4,
            v6,
            via0: (None, None),
            wake,
            woken,
            monitor: None,
            next_net_read: now_ms,
            layout,
            tx,
            rx,
            gro,
            peers: Vec::new(),
            picks: vec![Pick::EMPTY; cap].into_boxed_slice(),
            order: vec![0u32; cap].into_boxed_slice(),
            pace_wake: None,
            sendq: Vec::new(),
            fwd: if settings.hub && !settings.hub_forward_copy {
                Vec::with_capacity(rx_cap)
            } else {
                Vec::new()
            },
            ledgers,
            marks: vec![None; cap.max(settings.tx_slots)].into_boxed_slice(),
            sent_marks: Vec::with_capacity(cap.max(settings.tx_slots)),
            tx_slots: settings.tx_slots,
            rx_bytes: settings.rx_bytes,
            max_segments: settings.max_segments,
            wait: settings.wait,
            drain: settings.drain,
            order_lat: vec![0u32; cap].into_boxed_slice(),
            order_bulk: vec![0u32; cap].into_boxed_slice(),
            order_old: vec![0u32; cap].into_boxed_slice(),
            last_active: now_ms,
            quiet: false,
            stats: Stats::default(),
            timing: false,
            stages: Stages::default(),
            trace,
            last_now: now_ms,
            tun_rest_until: 0,
            tun_failed_reads: 0,
            tun_reopen_at: 0,
            tun_last_error: String::new(),
            blocked: 0,
            no_buffers: 0,
            p,
            helpers,
            deferred: vec![Deferred::EMPTY; cap].into_boxed_slice(),
            ndeferred: 0,
            run_slots: vec![0u32; cap].into_boxed_slice(),
            run_lens: vec![0u32; cap].into_boxed_slice(),
            outcomes: vec![Outcome::Endpoint; cap].into_boxed_slice(),
            handed_back: vec![0u32; cap].into_boxed_slice(),
            nhanded_back: 0,
            rx_handles: Vec::with_capacity(RX_HANDLES),
            rx_next: 0,
            rx_done: vec![RxDone::Endpoint; rx_cap].into_boxed_slice(),
            rx_want: Vec::with_capacity(RX_HANDLES),
            rx_pend: RxPend::default(),
            rx_peer: 0,
            slot_gen: 0,
            send_share,
            keys_dirty,
            drain_asked,
            taken_gen: 0,
            share_last: 0,
            share_n: 1,
            share_next: now_ms,
            bulk_n: 1,
        }
    }

    fn trace_clock(&self) -> u64 {
        self.last_now
    }

    /// Adds the next lane (1, 2, … up to `Settings::lanes` − 1), reading and writing
    /// `tun` (on Linux, a queue of the same `IFF_MULTI_QUEUE` TUN), with its own sockets
    /// at `listen` (by the static peers' convention, lane `l` at lane 0's port plus `l`).
    /// It shares this lane's protocol state, path manager and peers, and is run on a
    /// thread of its own ([`run`](Self::run)). Only lane 0 adds lanes.
    pub fn add_lane(&mut self, tun: T, listen: &[SocketAddr], now_ms: u64) -> io::Result<Self> {
        if self.lane != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "only lane 0 adds lanes",
            ));
        }
        let core = Arc::clone(&self.core);
        let mut c = core.lock().expect("the shared state");
        let lane = c.lanes.len();
        if lane >= usize::from(c.max_lanes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no more lanes than Settings::lanes",
            ));
        }
        let settings = c.settings.clone();
        let mut warnings = Vec::new();
        let socks = bind_lane(listen, &settings, &mut warnings)?;
        c.warnings.extend(warnings);
        let wake = wake_socket(c.waker.local_addr()?)?;
        let woken = Arc::new(AtomicBool::new(false));
        c.lanes.push(LaneInfo {
            sockets: socks
                .0
                .iter()
                .chain(socks.1.iter())
                .map(Udp::local_addr)
                .collect(),
            wake: wake.local_addr()?,
            woken: woken.clone(),
            sent_gen: 0,
        });
        c.outbox.push(Vec::new());
        c.deliveries.push(Vec::new());
        c.refresh_locals(now_ms);
        drop(c);
        let helpers = lane_helpers(&settings, lane as u8)?;
        let mut dp = Self::lane_with(
            core,
            lane as u8,
            tun,
            socks,
            wake,
            woken,
            self.layout,
            &settings,
            helpers,
            now_ms,
        );
        dp.via0 = (
            self.v4.as_ref().map(Udp::try_clone).transpose()?,
            self.v6.as_ref().map(Udp::try_clone).transpose()?,
        );
        dp.sync_peers();
        Ok(dp)
    }

    /// This lane's number.
    pub fn lane(&self) -> u8 {
        self.lane
    }

    fn core(&self) -> MutexGuard<'_, Core<E>> {
        self.core.lock().expect("the shared state")
    }

    /// Makes this lane's copy of each slot given a peer or freed since it last looked, and
    /// a sender for each (allocates; only when a slot changes). A copy made again drops
    /// what the lane held for the slot's last peer: its queues, its handle, its counts.
    fn sync_peers_with(&mut self, c: &Core<E>) {
        if self.slot_gen == c.slot_gen && self.peers.len() == c.peers.len() {
            return;
        }
        for k in 0..c.peers.len() {
            if self
                .peers
                .get(k)
                .is_some_and(|q| q.stamp == c.peers[k].stamp)
            {
                continue;
            }
            let q = self.lane_peer(c, k);
            if k < self.peers.len() {
                self.peers[k] = q;
            } else {
                self.peers.push(q);
            }
        }
        self.slot_gen = c.slot_gen;
    }

    /// A new copy of the shared part's slot `k`.
    fn lane_peer(&self, c: &Core<E>, k: usize) -> LanePeer {
        let mut key = [0u8; 16];
        // The flow table's hash key: from the OS, or the lane's number if that fails
        // (it only spreads flows over buckets).
        if crate::random::os_random(&mut key).is_err() {
            key[0] = self.lane;
        }
        let p = &c.peers[k];
        LanePeer {
            id: p.id,
            stamp: p.stamp,
            inner: p.inner.clone(),
            leases: Arc::clone(&p.leases),
            traffic: Traffic::new(c.traffic_cfg, key),
            path: None,
            seen: k5net_traffic::Stats::default(),
            tx: None,
            tx_lane: 0,
            tx_epoch: 0,
            tx_retry_at: 0,
            watch: Watch::default(),
            pend: Pend::default(),
            train_cap: 0,
        }
    }

    fn sync_peers(&mut self) {
        let core = Arc::clone(&self.core);
        let c = core.lock().expect("the shared state");
        self.sync_peers_with(&c);
    }

    /// The warnings the sockets' set-up left (each was logged once when it was made).
    pub fn setup_warnings(&self) -> Vec<String> {
        self.core().warnings.clone()
    }

    /// True if some peer's stored pair keys changed since they were last taken
    /// ([`Dataplane::take_changed_keys`]): read without the shared lock, and taking
    /// nothing.
    pub fn keys_changed_waiting(&self) -> bool {
        self.keys_dirty.load(Ordering::Acquire)
    }

    /// The pair keys of each peer whose stored keys changed (`Event::KeysChanged`) since
    /// this was last asked, copied out of the endpoint (`Endpoint::stored_keys`: the
    /// current and the previous, wiped when dropped) for the key file
    /// (`keyfile::KeyFile::set_pair`). A peer with none gives empty keys. Takes the shared
    /// lock only when something changed, and allocates only then: a lane may ask at every
    /// pass. Nothing may log what it gives.
    pub fn take_changed_keys(&mut self) -> Vec<([u8; 16], PairKeys)> {
        if !self.keys_dirty.swap(false, Ordering::AcqRel) {
            return Vec::new();
        }
        let mut c = self.core();
        let peers = std::mem::take(&mut c.keys_changed);
        peers
            .into_iter()
            .map(|peer| {
                let keys =
                    c.ep.stored_keys(&peer)
                        .map_or_else(PairKeys::default, |k| PairKeys {
                            current: k.current,
                            previous: k.previous,
                        });
                (peer, keys)
            })
            .collect()
    }

    /// The hints to keep in the key file, or erase (`None`), since this was last asked
    /// (paths §9; `Wire::Hint`), the latest for each peer. Asked after
    /// [`take_changed_keys`](Self::take_changed_keys) found a change (the two share the
    /// flag, [`keys_changed_waiting`](Self::keys_changed_waiting)); takes the shared lock.
    pub fn take_changed_hints(&mut self) -> Vec<([u8; 16], Option<k5net_path::Hint>)> {
        std::mem::take(&mut self.core().hints_changed)
    }

    /// The hint the path manager holds for `peer` and its age at `now_ms` (paths §9).
    pub fn hint_of(&self, peer: &[u8; 16], now_ms: u64) -> Option<(k5net_path::Hint, u64)> {
        self.core().paths.hint(peer, now_ms)
    }

    /// Adds a peer with no pair key stored: the first session is restricted, and the
    /// pair-key exchange runs on it (`spec/k5p-v1.md` §8.5). Its path must fit the lane's
    /// slots, and its inner addresses must be no other peer's.
    pub fn add_peer(&mut self, peer: Peer, now_ms: u64) -> io::Result<()> {
        self.add_peer_with_keys(peer, KeyStore::default(), now_ms)
    }

    /// Adds a peer with the pair keys stored for it (§8.3), as read from disk.
    pub fn add_peer_with_keys(
        &mut self,
        peer: Peer,
        keys: KeyStore,
        now_ms: u64,
    ) -> io::Result<()> {
        let core = Arc::clone(&self.core);
        let mut c = core.lock().expect("the shared state");
        c.add_peer(peer, keys, now_ms)?;
        self.sync_peers_with(&c);
        Ok(())
    }

    /// Socket addresses as the path manager is to see them: each `(real, path)` pair
    /// says that what arrives from `real` came from `path`, and what goes to `path` goes
    /// to `real`. For tests on loopback, where every socket shares one IP address and a
    /// forwarder stands between the loops: the path rules compare IP addresses (a
    /// request from the machine's own address is refused, §2; a record at its own address
    /// is skipped, §7.1; a response's `observed` must be its own, §2), so each machine is
    /// given an IP of its own. A peer's addresses are given as path addresses. The local
    /// addresses are given again at once. Nothing but a test sets one.
    pub fn set_address_map(&mut self, map: Vec<(SocketAddr, SocketAddr)>, now_ms: u64) {
        let mut c = self.core();
        c.map = map;
        c.refresh_locals(now_ms);
    }

    /// Opens the event socket and joins it to this lane's poll (lane 0's, normally), with
    /// the tunnel's own interface `tunnel` filtered out (its addresses are never paths),
    /// and reads every link and address once.
    pub fn watch_network(&mut self, tunnel: Option<u32>, now_ms: u64) -> io::Result<()> {
        let mut m = Monitor::open()?;
        m.set_ignore(tunnel);
        let snap = m.resync().map_err(io::Error::other)?;
        let mut c = self.core();
        c.net.kinds = snap.kinds;
        c.net.addrs = snap.addrs;
        c.net.prefixes = prefix_lengths().unwrap_or_default();
        c.net.down = snap
            .links
            .iter()
            .filter(|(_, up)| !up)
            .map(|(i, _)| *i)
            .collect();
        c.refresh_locals(now_ms);
        drop(c);
        self.monitor = Some(m);
        Ok(())
    }

    /// Routes the mesh's prefixes ([`Settings::mesh`]) through the tunnel, interface
    /// `index` (Linux by netlink; macOS by `PF_ROUTE`, the Link form). Needs
    /// the privilege to change routes. A route already there is an error, said with its
    /// prefix.
    pub fn install_routes(&self, index: u32) -> io::Result<()> {
        let mesh = self.core().mesh.clone();
        for p in &mesh {
            add_route(p, index).map_err(|e| io::Error::other(format!("route {p}: {e:?}")))?;
        }
        Ok(())
    }

    /// Network changes, as an event socket reports them: what the loop does with each
    /// read of its own [`watch_network`](Self::watch_network) socket, and what a test
    /// hands over itself. A change to an address or a link gives the path manager its
    /// `Locals` event (§9); `lost` reads every link and address again, if there is an
    /// event socket.
    pub fn network_changed(&mut self, changes: &Changes, now_ms: u64) {
        // The kind of each link the changes name, as the event socket last said it (its
        // link messages are read for their kind whether or not their state changed).
        let kinds: Vec<(u32, LinkKind)> = match &self.monitor {
            Some(m) => changes
                .as_slice()
                .iter()
                .filter_map(|c| match *c {
                    Change::Address { index, .. } | Change::Link { index, .. } => {
                        m.link_kind(index).map(|k| (index, k))
                    }
                    Change::DefaultRoute => None,
                })
                .collect(),
            None => Vec::new(),
        };
        self.network_changed_with_kinds(changes, &kinds, now_ms);
    }

    /// [`network_changed`](Self::network_changed) with each named link's kind given
    /// (`kinds`, as the event socket says them: Paths §7.1), for a test that has no event
    /// socket to say them.
    pub fn network_changed_with_kinds(
        &mut self,
        changes: &Changes,
        kinds: &[(u32, LinkKind)],
        now_ms: u64,
    ) {
        let snap = if changes.lost() {
            self.monitor.as_mut().and_then(|m| m.resync().ok())
        } else {
            None
        };
        let core = Arc::clone(&self.core);
        let mut c = core.lock().expect("the shared state");
        c.network_changed(changes, snap, kinds, now_ms);
        self.take_outbox(&mut c);
        drop(c);
        self.send_outbox();
    }

    /// Starts a handshake with a peer now, rather than at its first packet.
    pub fn connect(&mut self, peer: &[u8; 16], now_ms: u64) -> Result<(), Refused> {
        let core = Arc::clone(&self.core);
        let mut c = core.lock().expect("the shared state");
        let r = c.connect(peer, now_ms);
        self.take_outbox(&mut c);
        drop(c);
        self.send_outbox();
        r
    }

    /// An operator's start of a handshake with a peer (`k5net connect`): one attempt at
    /// once, not held by the back-off, unless one is under way (K5P §9.1, draft 40).
    pub fn connect_by_hand(&mut self, peer: &[u8; 16], now_ms: u64) -> Result<(), Refused> {
        let core = Arc::clone(&self.core);
        let mut c = core.lock().expect("the shared state");
        let r = c.connect_by_hand(peer, now_ms);
        self.take_outbox(&mut c);
        drop(c);
        self.send_outbox();
        r
    }

    /// The counters: this lane's own and the shared part's, added. With several lanes,
    /// each lane's view includes the shared part's ([`lane_stats`](Self::lane_stats) is
    /// the lane's alone).
    pub fn stats(&self) -> Stats {
        self.stats.plus(self.core().stats)
    }

    /// This lane's own counters.
    pub fn lane_stats(&self) -> Stats {
        self.stats
    }

    /// Packets in this lane's senders' queues now, every peer's added: latency, bulk.
    pub fn queued_packets(&self) -> (usize, usize) {
        self.peers.iter().fold((0, 0), |(l, b), q| {
            let (x, y) = q.traffic.queued();
            (l + x, b + y)
        })
    }

    /// Packets of this lane's batch sealed and not sent yet (a full socket's backlog).
    pub fn unsent(&self) -> usize {
        self.tx.unsent()
    }

    /// New pacer settings for this lane's senders, and for every sender made from now on
    /// (for measurement: the daemon's development command `dev-pacing`).
    pub fn set_pacer(&mut self, cfg: k5net_traffic::PacerConfig) {
        self.core().traffic_cfg.pacer = cfg;
        for q in &mut self.peers {
            q.traffic.set_pacer(cfg);
        }
    }

    /// Times each stage of the loop ([`Stages`]), for measuring. Off when made.
    pub fn set_timing(&mut self, on: bool) {
        self.timing = on;
        self.tx.set_timing(on);
    }

    /// Where the time went, with timing on.
    pub fn stages(&self) -> Stages {
        let tx = self.tx.stats();
        Stages {
            tun_read_ns: tx.read_ns,
            split_ns: tx.split_ns,
            ..self.stages
        }
    }

    /// The outgoing batch's counters: reads from the TUN, inner packets, drops.
    pub fn tx_stats(&self) -> k5net_io::batch::TxStats {
        self.tx.stats()
    }

    /// The send buffer the lanes share ([`SendShare`]), as lane 0's socket reported the
    /// system's default at start; 0 when the share is off.
    pub fn send_share_base(&self) -> usize {
        self.send_share.base
    }

    /// The send buffer of the lane's first socket as the kernel reports it (for the
    /// share among the lanes, [`SendShare`]).
    pub fn send_buffer(&self) -> Option<usize> {
        self.v4
            .as_ref()
            .or(self.v6.as_ref())
            .and_then(|u| u.buffers().ok())
            .map(|b| b.send)
    }

    /// The bytes of packet buffer this lane holds now: its slots and its receive buffer,
    /// most of which it gives back after a minute with no traffic.
    pub fn pool_bytes(&self) -> usize {
        self.tx.bytes() + self.rx.bytes()
    }

    /// How much the loop holds now, table by table ([`Tables`]): the machine's shared
    /// part and this lane's own. For soak tests and status (takes the shared lock, and
    /// the ledgers' lock).
    pub fn table_sizes(&self) -> Tables {
        let c = self.core();
        let ledgers = c.ledgers.lock().expect("the ledgers").len();
        Tables {
            peers: c.peers.len(),
            held: c.peers.iter().map(|q| q.hold.n).sum(),
            routes: c.routes.len(),
            wires: c.wires.len(),
            ctl_wait: c.ctl_wait.len(),
            outbox: c.outbox.iter().map(Vec::len).sum(),
            deliveries: c.deliveries.iter().map(Vec::len).sum(),
            ledgers,
            clocks: c.clocks.len(),
            locals: c.locals.len(),
            ep_peers: c.ep.peers(),
            ep_indexes: c.ep.indexes(),
            lane_peers: self.peers.len(),
            sendq: self.sendq.len(),
            sent_marks: self.sent_marks.len(),
            rx_handles: self.rx_handles.len(),
            rx_want: self.rx_want.len(),
            pool_bytes: self.pool_bytes(),
            policy_flows: c.policy.engine.flows().len(),
            policy_frags: c.policy.engine.frags().len(),
        }
    }

    /// The path manager's counters, and the adapter's.
    pub fn path_stats(&self) -> (k5net_path::Counters, PathStats) {
        let c = self.core();
        (c.paths.counters(), c.paths.stats())
    }

    /// The path manager, for status and tests (the shared state is locked while the
    /// look lives).
    pub fn path_manager(&self) -> Shared<'_, k5net_path::PathManager, E> {
        Shared {
            guard: self.core(),
            view: |c| c.paths.manager(),
        }
    }

    /// The paths to a peer now (status and tests; allocates).
    pub fn paths_of(&self, peer: &[u8; 16], now_ms: u64) -> Vec<k5net_path::PathView> {
        self.core().paths.manager().paths(peer, now_ms)
    }

    /// True if a direct path to the peer is Validated (or Suspect) in the pair table: one
    /// data may go on.
    pub fn path_ready(&self, peer: &[u8; 16], now_ms: u64) -> bool {
        self.core().path_ready(peer, now_ms)
    }

    /// The path data to the peer last went on, as the path manager has it now (status
    /// and tests; allocates).
    pub fn current_path(&self, peer: &[u8; 16], now_ms: u64) -> Option<k5net_path::PathView> {
        let c = self.core();
        let id = c.paths.current(peer)?;
        c.paths
            .manager()
            .paths(peer, now_ms)
            .into_iter()
            .find(|v| v.id == id)
    }

    /// K5P's `small_path` mark for the peer as the path manager last set it (§8), if it
    /// did.
    pub fn small_path(&self, peer: &[u8; 16]) -> Option<bool> {
        self.core().paths.small_path(peer)
    }

    /// The lanes data to the peer may be sealed on now: what its last normal session
    /// agreed (1 before there was one).
    pub fn peer_lanes(&self, peer: &[u8; 16]) -> Option<u8> {
        let c = self.core();
        c.by_id.get(peer).map(|k| c.peers[*k].lanes)
    }

    /// The real socket address a path address stands for (the address map's, if any).
    pub fn real_addr(&self, path: SocketAddr) -> SocketAddr {
        self.core().real(path)
    }

    /// A peer's sender on this lane: its queues and pacer (status and tests).
    pub fn traffic(&self, peer: &[u8; 16]) -> Option<&Traffic> {
        let k = *self.core().by_id.get(peer)?;
        self.peers.get(k).map(|q| &q.traffic)
    }

    /// What RFC 6040 decapsulation saw.
    pub fn ecn_counts(&self) -> EcnCounts {
        self.core().ecn
    }

    /// The protocol's state, for status and tests (the shared state is locked while the
    /// look lives).
    pub fn endpoint(&self) -> Shared<'_, Endpoint<RealGate>, E> {
        Shared {
            guard: self.core(),
            view: |c| &c.ep,
        }
    }

    /// The TUN (or its stand-in).
    pub fn tun_mut(&mut self) -> &mut T {
        &mut self.tun
    }

    /// The local addresses the path manager was given last (Paths §9), each with its
    /// interface's kind (§7.1).
    pub fn locals(&self) -> Vec<Local> {
        self.core().locals.clone()
    }

    /// The addresses this lane's sockets are bound to.
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.v4
            .iter()
            .chain(self.v6.iter())
            .map(Udp::local_addr)
            .collect()
    }

    /// The kernel buffers of this lane's IPv4 and IPv6 sockets, as the kernel reports
    /// them.
    pub fn socket_buffers(&self) -> Vec<Buffers> {
        self.v4
            .iter()
            .chain(self.v6.iter())
            .filter_map(|u| u.buffers().ok())
            .collect()
    }

    /// Starts (`true`) or stops recording the machine's path manager trace for the paths
    /// checker's monitor (`crate::pathtrace`). Development only.
    #[cfg(feature = "dev-static-peers")]
    pub fn record_paths(&mut self, on: bool, now_ms: u64) {
        self.core().paths.record(on, now_ms);
    }

    /// The path manager trace written since the last call, and the lines written and the
    /// repeats left out so far (`crate::pathtrace`). Development only.
    #[cfg(feature = "dev-static-peers")]
    pub fn take_paths_trace(&mut self) -> (String, u64, u64) {
        self.core().paths.take_trace()
    }

    /// Makes every received datagram whose first byte is `first` panic where the shared
    /// lock is held, as a bug there would: the test of what the loop does then. `None`
    /// turns it off. Development only.
    #[cfg(feature = "dev-static-peers")]
    pub fn panic_on_datagram(&mut self, first: Option<u8>) {
        self.core().panic_on = first;
    }

    /// Makes every inner packet read from the TUN whose last byte is `last` panic where
    /// the shared lock is held (the TUN side's classifying), as a bug there
    /// would. `None` turns it off. Development only.
    #[cfg(feature = "dev-static-peers")]
    pub fn panic_on_inner(&mut self, last: Option<u8>) {
        self.core().panic_on_inner = last;
    }

    /// Makes the timer pass panic where the shared lock is held, as a bug there would
    /// (the receive-path review's N2). Development only.
    #[cfg(feature = "dev-static-peers")]
    pub fn panic_on_timers(&mut self, on: bool) {
        self.core().panic_on_timers = on;
    }

    /// Fails the next `count` send system calls of each of this lane's sockets (and its
    /// handles on lane 0's) with `errno` (`ENOBUFS`, `EAGAIN`), as if the kernel had:
    /// the soak test's socket errors (`k5net_io`'s `inject`). Development only.
    #[cfg(feature = "dev-static-peers")]
    pub fn inject_send_errors(&mut self, errno: i32, count: u32) {
        for u in self
            .v4
            .iter_mut()
            .chain(self.v6.iter_mut())
            .chain(self.via0.0.iter_mut())
            .chain(self.via0.1.iter_mut())
        {
            u.inject_send_errors(errno, count);
        }
    }

    /// Starts a handshake with `peer` by hand whose packets go to the relayed path named
    /// `name` (K5P's address for that path, relay §5), whatever the path rules' handshake
    /// target is (relay draft 20, EN40 (c): "an INIT it sends under that name"). K5P
    /// builds it with what it keeps for that name. Returns each datagram the start made
    /// for `name`, and whether it went (only if a path set of this machine's sends under
    /// that name). For tests only: the data loop never calls it. Only with the feature
    /// `dev-relay-hooks`, which a release build refuses.
    #[cfg(feature = "dev-relay-hooks")]
    #[doc(hidden)]
    pub fn connect_by_hand_on_relayed_for_test(
        &mut self,
        peer: &[u8; 16],
        name: &[u8; 16],
        now_ms: u64,
    ) -> Result<Vec<(Vec<u8>, bool)>, Refused> {
        let core = Arc::clone(&self.core);
        let mut c = core.lock().expect("the shared state");
        let r = c.connect_by_hand_on(peer, name, now_ms);
        self.take_outbox(&mut c);
        drop(c);
        self.send_outbox();
        r
    }

    /// Erases the path table's relayed paths to `peer` through `hub` and leaves the
    /// relay's path set as it is: the two tables then disagree, as only a bug could make
    /// them, and an envelope under one of that set's `recv_id`s names a relayed path the
    /// table does not hold (the test of `relay_member_in`'s fail-closed guard). For tests
    /// only: the data loop never calls it, and the next change of the relay's sets makes
    /// the paths again (`relay_sync_paths`). Only with the feature `dev-relay-hooks`,
    /// which a release build refuses.
    #[cfg(feature = "dev-relay-hooks")]
    #[doc(hidden)]
    pub fn drop_relayed_paths_for_test(&mut self, peer: &[u8; 16], hub: &[u8; 16], now_ms: u64) {
        let mut guard = self.core();
        let c = &mut *guard;
        let (mut sealer, paths, wires) = c.sealer();
        paths.relay_down(*peer, *hub, now_ms, &mut sealer, wires);
        c.take_wires(now_ms);
    }

    /// The counters of this lane's IPv4 and IPv6 sockets.
    pub fn udp_stats(&self) -> (Option<UdpStats>, Option<UdpStats>) {
        (
            self.v4.as_ref().map(Udp::stats),
            self.v6.as_ref().map(Udp::stats),
        )
    }

    /// The largest inner packet the lane takes from the TUN for this peer now: from the
    /// confirmed size of the path in use (§8), and before there is one, the floor's 1280.
    pub fn inner_max(&self, peer: &[u8; 16]) -> Option<usize> {
        let c = self.core();
        c.by_id.get(peer).map(|k| c.inner_max_of(*k))
    }

    /// The earliest instant something is due without any packet arriving.
    pub fn next_deadline(&mut self, now_ms: u64) -> Option<u64> {
        let shared = self.core().next_deadline(now_ms);
        let retry = if self.tx.unsent() > 0 {
            write_wait(self.blocked, self.no_buffers, now_ms).1
        } else {
            None
        };
        [shared, self.pace_wake, retry].into_iter().flatten().min()
    }

    /// Takes this lane's outbox (what the shared part made for its sockets) into its own
    /// send queue, and wakes the other lanes whose outboxes hold something.
    fn take_outbox(&mut self, c: &mut Core<E>) {
        // What was sealed and opened through handles, into the shared counters.
        for (q, peer) in self.peers.iter_mut().zip(c.peers.iter_mut()) {
            // A copy of a slot's last peer: what it counted is no part of this one.
            if (q.pend.tx_packets == 0 && q.pend.rx_packets == 0) || q.stamp != peer.stamp {
                continue;
            }
            let pend = std::mem::take(&mut q.pend);
            peer.counts.tx_packets += pend.tx_packets;
            peer.counts.tx_bytes += pend.tx_bytes;
            peer.counts.rx_packets += pend.rx_packets;
            peer.counts.rx_bytes += pend.rx_bytes;
            for l in 0..8 {
                if pend.seen & (1 << l) != 0 {
                    peer.counts.note_phase(true, &pend.heads[l]);
                }
                if pend.rx_seen & (1 << l) != 0 {
                    peer.counts.note_phase(false, &pend.rx_heads[l]);
                }
            }
        }
        let rp = std::mem::take(&mut self.rx_pend);
        if rp.opened
            + rp.bad_inner
            + rp.bad_source
            + rp.data_no_lease
            + rp.ff_source
            + rp.ecn_dropped
            > 0
        {
            c.stats.opened += rp.opened;
            c.stats.ff_source += rp.ff_source;
            c.stats.bad_inner += rp.bad_inner;
            c.stats.bad_source += rp.bad_source;
            c.stats.data_no_lease += rp.data_no_lease;
            c.stats.ecn_dropped += rp.ecn_dropped;
            c.stats.ecn_marked += rp.ecn_marked;
            for (a, b) in c.ecn.cells.iter_mut().zip(rp.ecn.cells.iter()) {
                for (x, y) in a.iter_mut().zip(b.iter()) {
                    *x += *y;
                }
            }
            c.ecn.not_ip += rp.ecn.not_ip;
        }
        std::mem::swap(&mut self.sendq, &mut c.outbox[usize::from(self.lane)]);
        self.taken_gen = c.drain_gen;
        // Relay §4 step 7: a datagram the hub forwards leaves only if its path set still
        // exists now, under the lock its tables change under. What passes here is sent
        // just after the lock is let go: at most this one batch per lane.
        if let Some(h) = c.relay.hub.as_ref() {
            let before = self.sendq.len();
            self.sendq.retain(|o| o.ticket.is_none_or(|t| h.alive(&t)));
            c.relay.counts.flush_discarded += (before - self.sendq.len()) as u64;
        }
        for d in c.deliveries[usize::from(self.lane)].drain(..) {
            if let Some(q) = self.peers.get_mut(d.peer)
                && q.path == Some(d.path)
            {
                let at = d.at_ms * 1_000_000;
                match d.what {
                    Evidence::Rate(r) => q.traffic.on_rate(at, r),
                    Evidence::Interval(i) => q.traffic.on_interval(at, i),
                }
            }
        }
        c.wake_others(self.lane);
    }

    /// Sends what the lane's send queue holds, each datagram from this lane's socket of
    /// its family.
    fn send_outbox(&mut self) {
        let mut q = std::mem::take(&mut self.sendq);
        if !q.is_empty() && self.trace.is_on() {
            let now = self.trace_clock();
            for o in &q {
                self.trace
                    .record(now, true, self.lane, &o.bytes, o.to, None, None);
            }
        }
        for o in q.drain(..) {
            let v6 = o.to.is_ipv6();
            let via0 = if v6 {
                self.via0.1.as_mut()
            } else {
                self.via0.0.as_mut()
            };
            let own = if v6 {
                self.v6.as_mut()
            } else {
                self.v4.as_mut()
            };
            let sock = if o.via0 { via0.or(own) } else { own };
            match sock.map(|u| u.send_to(&o.bytes, o.to, o.df)) {
                Some(Ok(true)) => {
                    if let Some(m) = o.session.and_then(|s| Mark::of(s, &o.bytes)) {
                        self.sent_marks.push(m);
                    }
                }
                _ => {
                    self.stats.send_failed += 1;
                    self.stats.send_failed_outbox += 1;
                }
            }
        }
        self.sendq = q;
        self.flush_marks();
        self.drained_report();
    }

    /// While a drain waits ([`Observer::drain_unsent`]): this lane has sent all of the
    /// batch it took at [`taken_gen`](Self::taken_gen), and says so, under the lock.
    /// Nothing at all otherwise (one atomic load).
    fn drained_report(&mut self) {
        if !self.drain_asked.load(Ordering::Acquire) {
            return;
        }
        let core = Arc::clone(&self.core);
        let mut c = core.lock().expect("the shared state");
        let l = usize::from(self.lane);
        if let Some(info) = c.lanes.get_mut(l)
            && info.sent_gen < self.taken_gen
        {
            info.sent_gen = self.taken_gen;
        }
        c.drained.notify_all();
    }

    /// Sends what a hub's lane forwards from its receive batch ([`Fwd`], relay §4 step 6),
    /// from where it lies: each run of datagrams to one address with one "don't
    /// fragment", of one length but a shorter last one, at most `max_segments` and
    /// [`FORWARD_RUN_BYTES`], in one send (`Udp::send_run`: GSO on Linux). Nothing is
    /// copied or allocated. A datagram the socket doesn't take (full, or refused) is not
    /// sent and is counted as a datagram sent outside the batch is
    /// (`send_failed_outbox`): it can't wait, its slot is the next batch's.
    fn send_forwards(&mut self) {
        if self.fwd.is_empty() {
            return;
        }
        if self.trace.is_on() {
            let now = self.trace_clock();
            for f in &self.fwd {
                self.trace.record(
                    now,
                    true,
                    self.lane,
                    self.rx.datagram(f.slot as usize),
                    f.to,
                    None,
                    None,
                );
            }
        }
        let cap = self.max_segments.clamp(1, FORWARD_RUN);
        let mut iov = [IoSlice::new(&[]); FORWARD_RUN];
        let (n, mut k, mut failed) = (self.fwd.len(), 0, 0u64);
        while k < n {
            let f0 = self.fwd[k];
            let len0 = self.rx.datagram(f0.slot as usize).len();
            let (mut j, mut bytes) = (k, 0);
            while j < n && j - k < cap {
                let f = self.fwd[j];
                let d = self.rx.datagram(f.slot as usize);
                if f.to != f0.to || f.df != f0.df || d.len() > len0 {
                    break;
                }
                if bytes + d.len() > FORWARD_RUN_BYTES {
                    break;
                }
                iov[j - k] = IoSlice::new(d);
                bytes += d.len();
                j += 1;
                if d.len() < len0 {
                    break;
                }
            }
            let sock = if f0.to.is_ipv6() {
                self.v6.as_mut()
            } else {
                self.v4.as_mut()
            };
            let sent = match sock.map(|u| u.send_run(&iov[..j - k], f0.to, f0.df)) {
                Some(Ok(r)) => r.sent,
                _ => 0,
            };
            failed += (j - k - sent) as u64;
            k = j;
        }
        self.stats.send_failed += failed;
        self.stats.send_failed_outbox += failed;
        self.fwd.clear();
    }

    /// One pass of the loop (module documentation). True if it did anything, so the
    /// caller should call again before waiting.
    pub fn poll(&mut self, now_ms: u64) -> io::Result<bool> {
        self.stats.passes += 1;
        self.last_now = now_ms;
        take_wake(&self.woken, &self.wake);
        let t = tick(self.timing);
        let mut busy = {
            let core = Arc::clone(&self.core);
            let mut c = core.lock().expect("the shared state");
            // A panic in the timer pass (a bug) is caught here, while the lock is held,
            // as a received batch's is: the lock is not poisoned, the pass is counted and
            // logged, and the loop goes on (the receive-path review's N2).
            let caught = panic::catch_unwind(AssertUnwindSafe(|| {
                #[cfg(feature = "dev-static-peers")]
                assert!(
                    !c.panic_on_timers,
                    "the timer pass made to panic under the shared lock (test hook)"
                );
                let ran = c.timers(now_ms);
                c.housekeeping(now_ms);
                ran
            }));
            let ran = caught.unwrap_or_else(|_| {
                c.stats.timer_panics += 1;
                crate::log::warn(
                    "timer_panic",
                    &[("lane", &self.lane), ("panics", &c.stats.timer_panics)],
                );
                false
            });
            c.relay_link_drain(now_ms);
            self.flush_mine(now_ms, &mut c);
            self.take_outbox(&mut c);
            ran
        };
        self.send_outbox();
        lap(t, &mut self.stages.timers_ns);
        busy |= self.read_network(now_ms);
        let data0 = self.stats.tun_packets + self.stats.written;
        let tun0 = self.stats.tun_packets;
        let got = self.receive(now_ms)?;
        let read = self.transmit(now_ms)?;
        busy |= got || read;
        // A lane is active while it carries data: a probe or a keepalive doesn't count.
        self.pools(self.stats.tun_packets + self.stats.written > data0, now_ms);
        self.share(self.stats.tun_packets > tun0, now_ms);
        Ok(busy)
    }

    /// The lane's part in the share of the send buffer ([`SendShare`]): it counts as
    /// sending while it reads from its TUN, and every [`SHARE_CHECK_MS`] sets its sockets'
    /// send buffers to its share of the lanes sending, if that changed. A set-up the
    /// kernel refuses leaves the buffers as they were (a lane whose sockets fell back is
    /// logged at start; this is not).
    fn share(&mut self, sending: bool, now_ms: u64) {
        let s = &self.send_share;
        if s.base == 0 && !s.bulk {
            return;
        }
        let bit = 1u8 << (self.lane % 8);
        if sending {
            self.share_last = now_ms;
            if s.active.load(Ordering::Relaxed) & bit == 0 {
                s.active.fetch_or(bit, Ordering::Relaxed);
            }
        }
        if now_ms < self.share_next {
            return;
        }
        self.share_next = now_ms + SHARE_CHECK_MS;
        if !sending
            && now_ms.saturating_sub(self.share_last) >= SHARE_IDLE_MS
            && s.active.load(Ordering::Relaxed) & bit != 0
        {
            s.active.fetch_and(!bit, Ordering::Relaxed);
        }
        let n = s.active.load(Ordering::Relaxed).count_ones().max(1);
        if s.bulk {
            self.bulk_n = n;
            self.stats.bulk_share_max = self.stats.bulk_share_max.max(u64::from(n));
        }
        if s.base == 0 || n == self.share_n {
            return;
        }
        // The kernel counts twice what is set (its bookkeeping included).
        let set = SendShare::share(s.base, n) / 2;
        for u in [self.v4.as_mut(), self.v6.as_mut()].into_iter().flatten() {
            let _ = u.set_buffers(Some(set), None);
        }
        self.share_n = n;
        self.stats.send_shares += 1;
        self.stats.send_share_max = self.stats.send_share_max.max(u64::from(n));
    }

    /// Gives back most of the lane's packet buffers after a minute with no traffic, and
    /// takes them again at its first packet (pools per active lane).
    fn pools(&mut self, active: bool, now_ms: u64) {
        if active {
            self.last_active = now_ms;
            if self.quiet {
                self.quiet = false;
                self.tx.grow(self.tx_slots);
                self.rx.grow(self.rx_bytes);
                self.gro = Coalescer::new(self.gro.config(), self.rx.capacity());
            }
            return;
        }
        // Nothing may be in the batch's slots when they are given back: nothing to send,
        // nothing queued, and nothing held (`kept`: a packet a queue dropped is held until
        // the next pass takes it back by its slot's number). Taking them back keeps what
        // the batch holds (`TxBatch::grow`): the pass that read the packet that woke the
        // lane may leave it queued (job 34).
        if !self.quiet
            && now_ms.saturating_sub(self.last_active) >= LANE_QUIET_MS
            && self.tx.unsent() == 0
            && self.tx.kept() == 0
            && !self.queued()
        {
            self.quiet = true;
            self.stats.lanes_quiet += 1;
            self.tx.shrink();
            self.rx.shrink();
            self.gro = Coalescer::new(self.gro.config(), self.rx.capacity());
        }
    }

    fn read_network(&mut self, now_ms: u64) -> bool {
        if self.monitor.is_none() || now_ms < self.next_net_read {
            return false;
        }
        self.next_net_read = now_ms + NET_READ_MS;
        let changes = match self.monitor.as_mut().map(Monitor::read) {
            Some(Ok(c)) => *c,
            _ => return false,
        };
        if changes.is_empty() {
            return false;
        }
        self.network_changed(&changes, now_ms);
        true
    }

    /// Receives from each socket until it has nothing more (a batch that came back short
    /// of full emptied it), at most [`RECV_ROUNDS`] batches a socket a pass: a pass that seals a whole batch takes long, and one
    /// receive batch a pass (16 messages with GRO, each perhaps one small datagram) fell
    /// behind the ACKs of the far side's TCP, which then waited in the socket's buffer,
    /// and every reply with them (perf round 2: 330 KB queued, 20 ms).
    fn receive(&mut self, now_ms: u64) -> io::Result<bool> {
        let mut any = false;
        for v6 in [false, true] {
            for _ in 0..RECV_ROUNDS {
                let sock = if v6 {
                    self.v6.as_mut()
                } else {
                    self.v4.as_mut()
                };
                let Some(sock) = sock else {
                    break;
                };
                let t = tick(self.timing);
                let n = sock.recv(&mut self.rx)?;
                lap(t, &mut self.stages.recv_ns);
                if n == 0 {
                    break;
                }
                let more = sock.recv_was_full();
                any = true;
                self.open_batch(n, now_ms);
                if !more {
                    break;
                }
            }
        }
        Ok(any)
    }

    /// Takes `datagrams` as if a socket of this lane had received them: opens, checks,
    /// coalesces and writes what they carry to the TUN, as a received batch is. For tests
    /// and fuzzing; the sockets are not read. Returns how many were taken (the batch's
    /// room).
    pub fn receive_datagrams(&mut self, datagrams: &[(&[u8], SocketAddr)], now_ms: u64) -> usize {
        self.rx.reset();
        let mut n = 0;
        for (bytes, from) in datagrams {
            if !self.rx.push_copy(bytes, *from) {
                break;
            }
            n += 1;
        }
        self.open_batch(n, now_ms);
        n
    }

    /// [`receive_datagrams`](Self::receive_datagrams), each with the outer TOS or traffic
    /// class it arrived with (RFC 6040 on the way in).
    pub fn receive_datagrams_tos(
        &mut self,
        datagrams: &[(&[u8], SocketAddr, u8)],
        now_ms: u64,
    ) -> usize {
        self.rx.reset();
        let mut n = 0;
        for (bytes, from, tos) in datagrams {
            if !self.rx.push_copy_tos(bytes, *from, *tos) {
                break;
            }
            n += 1;
        }
        self.open_batch(n, now_ms);
        n
    }

    /// Opens the `n` datagrams of the receive batch, sends what that asked for, and writes
    /// their packets to this lane's TUN: first what the lane's receiving handles open,
    /// without the shared lock ([`open_through_handles`](Self::open_through_handles));
    /// then, under the lock, the path manager's record and the inner checks of those,
    /// and everything else through the endpoint.
    fn open_batch(&mut self, n: usize, now_ms: u64) {
        if self.trace.is_on() {
            for i in 0..n {
                self.trace.record(
                    now_ms,
                    false,
                    self.lane,
                    self.rx.datagram(i),
                    self.rx.from(i),
                    None,
                    None,
                );
            }
        }
        let opened = self.open_through_handles(n, now_ms);
        {
            let core = Arc::clone(&self.core);
            let tl = tick(self.timing);
            let mut c = core.lock().expect("the shared state");
            lap(tl, &mut self.stages.lock_ns);
            let th = tick(self.timing);
            self.rx_want.clear();
            self.fwd.clear();
            // Received datagrams are never allowed to take the daemon down. A panic in
            // their handling (a bug) is caught here, while the lock is held, so the
            // guard is not dropped while unwinding and the lock is not poisoned; the
            // rest of this batch is dropped, counted and logged, and the loop goes on.
            let lane = self.lane;
            let caught = panic::catch_unwind(AssertUnwindSafe(|| {
                c.open_batch(
                    lane,
                    &mut self.rx,
                    n,
                    &self.rx_done[..n.min(self.rx_done.len())],
                    &mut self.rx_want,
                    &mut self.fwd,
                    now_ms,
                    self.timing,
                    &mut self.stages,
                );
            }));
            if caught.is_err() {
                c.stats.rx_panics += 1;
                crate::log::warn(
                    "receive_panic",
                    &[
                        ("lane", &lane),
                        ("batch", &n),
                        ("panics", &c.stats.rx_panics),
                    ],
                );
            }
            if opened > 0 {
                // Handle contract 1, as for sealing.
                c.handles_live = true;
            }
            // A handle for each (session, lane) the endpoint opened an IP packet of: a new
            // session's lanes (contract 5).
            for w in 0..self.rx_want.len() {
                let (session, lane) = self.rx_want[w];
                if self
                    .rx_handles
                    .iter()
                    .any(|h| h.session() == session && h.lane() == lane)
                {
                    continue;
                }
                let Some(h) = c.ep.rx_lane(session, lane) else {
                    continue;
                };
                if self.rx_handles.len() < RX_HANDLES {
                    self.rx_handles.push(h);
                } else {
                    self.rx_handles[self.rx_next] = h;
                    self.rx_next = (self.rx_next + 1) % RX_HANDLES;
                }
            }
            // Relay §4 step 7 for what is forwarded from where it lies, as for the outbox
            // (`take_outbox`): sent only if its set still exists now, under the lock its
            // tables change under; what passes leaves just after the lock is let go.
            if !self.fwd.is_empty()
                && let Some(h) = c.relay.hub.as_ref()
            {
                let before = self.fwd.len();
                self.fwd.retain(|f| h.alive(&f.ticket));
                c.relay.counts.flush_discarded += (before - self.fwd.len()) as u64;
            }
            self.take_outbox(&mut c);
            drop(c);
            lap(th, &mut self.stages.rx_core_hold_ns);
        }
        self.send_outbox();
        self.send_forwards();
        let t = tick(self.timing);
        let rep = write_packets(&self.rx, &mut self.gro, &mut self.tun);
        lap(t, &mut self.stages.write_ns);
        self.stats.tun_writes += rep.writes as u64;
        self.stats.written += rep.packets as u64;
        self.stats.write_failed += rep.failed as u64;
    }

    /// Opens what the lane's receiving handles can of the batch's `n` datagrams, without
    /// the shared lock, into `rx_done`: one guard a run of datagrams of one handle (in
    /// practice one a batch, contract 2). A datagram no handle of the lane is for, or that
    /// a handle does not open (a probe, a control frame, an empty packet: contract 4), is
    /// left for the endpoint, untouched; a handle that answers `Gone` is dropped
    /// (contract 5). Returns how many IP packets were opened.
    fn open_through_handles(&mut self, n: usize, now_ms: u64) -> usize {
        let n = n.min(self.rx_done.len());
        // Belt and braces (K5P §4, draft 46; relay §5): a source address that begins `FF`
        // is a multicast address, never a real source, and the first byte of every relayed
        // source's name. Such a datagram is dropped here, counted, before the handles, k5-p
        // or the path layer see it. (k5-p drops it too, at its direct entry.)
        for i in 0..n {
            self.rx_done[i] = if ff_source(self.rx.from(i)) {
                self.rx_pend.ff_source += 1;
                RxDone::Dropped
            } else {
                RxDone::Endpoint
            };
        }
        if self.rx_handles.is_empty() {
            return 0;
        }
        let t = tick(self.timing);
        let mut opened = 0;
        // Handles that answered `Gone`, a bit each (at most RX_HANDLES = 32).
        let mut gone = 0u32;
        let mut cur: Option<(usize, k5p::handle::RxGuard<'_>)> = None;
        // When the guard in `cur` was taken (timing on).
        let mut held: Option<Instant> = None;
        for i in 0..n {
            if matches!(self.rx_done[i], RxDone::Dropped) {
                continue;
            }
            let Ok(tp) = Transport::parse(self.rx.datagram(i)) else {
                continue;
            };
            let (session, lane) = (tp.header.receiver_index, tp.header.lane);
            let Some(hi) = self
                .rx_handles
                .iter()
                .position(|h| h.session() == session && h.lane() == lane)
            else {
                continue;
            };
            if gone & (1 << hi) != 0 {
                continue;
            }
            if cur.as_ref().map(|c| c.0) != Some(hi) {
                if cur.take().is_some() {
                    lap(held.take(), &mut self.stages.rx_lane_hold_ns);
                }
                let tw = tick(self.timing);
                match self.rx_handles[hi].lock() {
                    Ok(g) => {
                        lap(tw, &mut self.stages.rx_lane_wait_ns);
                        held = tick(self.timing);
                        cur = Some((hi, g));
                    }
                    Err(_) => {
                        gone |= 1 << hi;
                        continue;
                    }
                }
            }
            let Some((_, g)) = cur.as_mut() else {
                continue;
            };
            let ta = tick(self.timing);
            let r = g.open_in_place(&self.p, self.rx.datagram_mut(i), now_ms);
            lap(ta, &mut self.stages.rx_aead_ns);
            match r {
                Opened::Ip { range, heard } => {
                    // The checks the shared part would make, here, with the lane's copy
                    // of the peer's inner addresses: only the path manager's record is
                    // left for the lock.
                    let k = if self
                        .peers
                        .get(self.rx_peer)
                        .is_some_and(|q| q.id == heard.peer)
                    {
                        Some(self.rx_peer)
                    } else {
                        self.peers.iter().position(|q| q.id == heard.peer)
                    };
                    let bytes = self.rx.datagram(i).len();
                    let checked = k.map(|k| {
                        self.rx_peer = k;
                        let tos = self.rx.tos(i);
                        let q = &mut self.peers[k];
                        let plain = &mut self.rx.datagram_mut(i)[range.clone()];
                        let pend = &mut self.rx_pend;
                        // What a handle opens came on a direct path: a relayed packet
                        // comes in an envelope, which is never a transport packet and
                        // goes to `relay_member_in`. So the direct lease decides
                        // (paths §5, PN55; `Paths::data_in`), whether or not the table
                        // holds a path for its address. Dropped here, it is still
                        // recorded on its path by the run below (`checked` is `Some`):
                        // its counter is taken, its path alive, and it is in the reports.
                        if q.leases.load(Ordering::Acquire) & LEASE_DIRECT == 0 {
                            pend.data_no_lease += 1;
                            return false;
                        }
                        match check_inner(tos, plain, &q.inner, &mut pend.ecn) {
                            Inner::Pass(plen, marked) => {
                                pend.opened += 1;
                                pend.ecn_marked += u64::from(marked);
                                q.pend.rx_packets += 1;
                                q.pend.rx_bytes += bytes as u64;
                                let l = usize::from(heard.lane & 7);
                                q.pend.rx_heads[l].copy_from_slice(&self.rx.datagram(i)[..4]);
                                q.pend.rx_seen |= 1 << l;
                                self.rx.set_inner(i, range.start, plen);
                                true
                            }
                            Inner::NotIp => {
                                pend.bad_inner += 1;
                                false
                            }
                            Inner::BadSource => {
                                pend.bad_source += 1;
                                false
                            }
                            Inner::EcnDrop => {
                                pend.ecn_dropped += 1;
                                false
                            }
                        }
                    });
                    self.rx_done[i] = RxDone::Ip {
                        peer: heard.peer,
                        session: heard.session,
                        lane: heard.lane,
                        start: range.start as u32,
                        end: range.end as u32,
                        bytes: bytes as u32,
                        checked,
                    };
                    opened += 1;
                }
                Opened::ToEndpoint => {}
                Opened::Dropped(_) => self.rx_done[i] = RxDone::Dropped,
                Opened::Gone => {
                    gone |= 1 << hi;
                    cur = None;
                    lap(held.take(), &mut self.stages.rx_lane_hold_ns);
                }
            }
        }
        drop(cur);
        lap(held.take(), &mut self.stages.rx_lane_hold_ns);
        if gone != 0 {
            let mut hi = self.rx_handles.len();
            while hi > 0 {
                hi -= 1;
                if gone & (1 << hi) != 0 {
                    self.rx_handles.swap_remove(hi);
                }
            }
            self.rx_next = 0;
        }
        self.stats.handle_opened += opened as u64;
        lap(t, &mut self.stages.open_ns);
        opened
    }

    fn queued(&self) -> bool {
        self.peers.iter().any(|q| {
            let (l, b) = q.traffic.queued();
            l + b > 0
        })
    }

    fn transmit(&mut self, now_ms: u64) -> io::Result<bool> {
        if self.drain {
            return self.transmit_drained(now_ms);
        }
        let before = self.tx.unsent();
        if before > 0 {
            self.send_batch()?;
            let after = self.tx.unsent();
            if after > 0 {
                // The sockets are still full: read nothing more from the TUN for now. Busy
                // only if some went: the loop then waits for a full socket to take more
                // (`POLLOUT`, [`run`](Self::run)) rather than try again at once.
                return Ok(after < before);
            }
        }
        // Packets the pacer holds from the last read go first; nothing more is read
        // until they have gone (their slots are still theirs).
        if self.queued() {
            if self.pace_wake.is_some_and(|w| w > now_ms) {
                return Ok(false);
            }
            let send = {
                let core = Arc::clone(&self.core);
                let tl = tick(self.timing);
                let mut c = core.lock().expect("the shared state");
                lap(tl, &mut self.stages.lock_ns);
                let caught = panic::catch_unwind(AssertUnwindSafe(|| {
                    self.flush_mine(now_ms, &mut c);
                    self.trains(now_ms, &mut c)
                }));
                let send = self.tx_caught(caught, &mut c);
                self.take_outbox(&mut c);
                send
            };
            self.send_outbox();
            self.seal_after_lock(now_ms);
            if send {
                self.send_batch()?;
            }
            return Ok(send);
        }
        if self.tun_resting(now_ms) {
            return Ok(false);
        }
        self.tun_reopen_due(now_ms);
        // A fill discards what the batch held: nothing sealed is left unsent here (the
        // batch is sent first), so no mark is lost.
        let held = self.tx.len().min(self.marks.len());
        for m in &mut self.marks[..held] {
            *m = None;
        }
        let n = match self.tx.fill(&mut self.tun) {
            Ok(n) => {
                self.tun_read_ok();
                n
            }
            Err(e) => {
                self.tun_failed(&e, now_ms);
                return Ok(false);
            }
        };
        if n == 0 {
            return Ok(false);
        }
        self.stats.tun_packets += n as u64;
        let now_ns = now_ms * 1_000_000;
        let send = {
            let core = Arc::clone(&self.core);
            let tl = tick(self.timing);
            let mut c = core.lock().expect("the shared state");
            lap(tl, &mut self.stages.lock_ns);
            // A packet from the TUN is never allowed to take the daemon down either: a
            // panic while it is classified, queued or sealed (a bug) is caught here, while
            // the lock is held, as for received datagrams (`tx_caught`).
            let caught = panic::catch_unwind(AssertUnwindSafe(|| {
                self.sync_peers_with(&c);
                self.flush_mine(now_ms, &mut c);
                let t = tick(self.timing);
                for i in 0..n {
                    self.tx.set_dest(i, None);
                    let inner = self.tx.inner(i);
                    #[cfg(feature = "dev-static-peers")]
                    if c.panic_on_inner.is_some() && inner.last().copied() == c.panic_on_inner {
                        panic!(
                            "a packet from the TUN made to panic under the shared lock (test hook)"
                        );
                    }
                    let len = inner.len();
                    let Some(dst) = ip_addr(inner, true) else {
                        self.stats.bad_inner += 1;
                        continue;
                    };
                    let Some(&k) = c.routes.get(&dst) else {
                        self.stats.no_route += 1;
                        continue;
                    };
                    // The sender's check (policy §3), on the whole packet before Paths §8
                    // may fragment it.
                    if !self.policy_out(i, k, now_ms, &mut c) {
                        continue;
                    }
                    if len > c.inner_max_for(k, self.lane) {
                        self.too_big(i, k, now_ms, &mut c);
                        continue;
                    }
                    let pkt = self.tx.inner(i);
                    self.stats.inner_udp += u64::from(is_udp(pkt));
                    match self.peers[k].traffic.enqueue(now_ns, pkt, i as u32) {
                        Ok(k5net_traffic::Class::Latency) => self.stats.latency += 1,
                        Ok(k5net_traffic::Class::Bulk) => self.stats.bulk += 1,
                        Err(_) => self.stats.traffic_dropped += 1,
                    }
                }
                lap(t, &mut self.stages.classify_ns);
                self.trains(now_ms, &mut c)
            }));
            let send = self.tx_caught(caught, &mut c);
            self.take_outbox(&mut c);
            send
        };
        self.send_outbox();
        self.seal_after_lock(now_ms);
        if send {
            self.send_batch()?;
        }
        Ok(true)
    }

    /// [`transmit`](Self::transmit) with the TUN's queue kept drained
    /// ([`Settings::drain`]).
    fn transmit_drained(&mut self, now_ms: u64) -> io::Result<bool> {
        // Busy means something moved: packets sent, read or sealed. A pass that only
        // found its socket full again is not busy, so the loop waits for the socket to
        // take more (`POLLOUT`, [`run`](Self::run)) instead of spinning on it.
        let mut busy = false;
        let mut blocked = false;
        let sealed0 = self.stats.sealed;
        let unsent0 = self.tx.unsent();
        if unsent0 > 0 {
            self.send_batch()?;
            let after = self.tx.unsent();
            blocked = after > 0;
            busy = after < unsent0;
        }
        // Keep what still waits (queued, or sealed and not sent), at the front.
        let before = self.tx.len();
        let kept = self.tx.retain();
        if kept < before {
            for q in &mut self.peers {
                let tx = &self.tx;
                q.traffic.remap(|h| tx.moved(h as usize).map(|m| m as u32));
            }
            // A sealed packet still to send keeps its mark in its new slot (each moves
            // to a slot at or before its own, in order).
            for i in 0..before.min(self.marks.len()) {
                let m = self.marks[i].take();
                if let (Some(j), Some(m)) = (self.tx.moved(i), m) {
                    self.marks[j] = Some(m);
                }
            }
        }
        let start = self.tx.len();
        let added = if start < self.tx.capacity() && !self.tun_resting(now_ms) {
            self.tun_reopen_due(now_ms);
            match self.tx.fill_more(&mut self.tun) {
                Ok(n) => {
                    self.tun_read_ok();
                    n
                }
                Err(e) => {
                    self.tun_failed(&e, now_ms);
                    0
                }
            }
        } else {
            0
        };
        let full = self.tx.is_full();
        self.stats.tun_packets += added as u64;
        busy |= added > 0;
        let now_ns = now_ms * 1_000_000;
        let send = {
            let core = Arc::clone(&self.core);
            let tl = tick(self.timing);
            let mut c = core.lock().expect("the shared state");
            lap(tl, &mut self.stages.lock_ns);
            // As in `transmit`: a panic here is caught where the lock is held.
            let caught = panic::catch_unwind(AssertUnwindSafe(|| {
                self.sync_peers_with(&c);
                self.flush_mine(now_ms, &mut c);
                let t = tick(self.timing);
                for i in start..start + added {
                    self.tx.set_dest(i, None);
                    let inner = self.tx.inner(i);
                    #[cfg(feature = "dev-static-peers")]
                    if c.panic_on_inner.is_some() && inner.last().copied() == c.panic_on_inner {
                        panic!(
                            "a packet from the TUN made to panic under the shared lock (test hook)"
                        );
                    }
                    let len = inner.len();
                    let Some(dst) = ip_addr(inner, true) else {
                        self.stats.bad_inner += 1;
                        continue;
                    };
                    let Some(&k) = c.routes.get(&dst) else {
                        self.stats.no_route += 1;
                        continue;
                    };
                    // The sender's check (policy §3), on the whole packet before Paths §8
                    // may fragment it.
                    if !self.policy_out(i, k, now_ms, &mut c) {
                        continue;
                    }
                    if len > c.inner_max_for(k, self.lane) {
                        self.too_big(i, k, now_ms, &mut c);
                        continue;
                    }
                    let pkt = self.tx.inner(i);
                    self.stats.inner_udp += u64::from(is_udp(pkt));
                    match self.peers[k].traffic.enqueue(now_ns, pkt, i as u32) {
                        Ok(k5net_traffic::Class::Latency) => {
                            self.stats.latency += 1;
                            self.tx.hold(i);
                        }
                        Ok(k5net_traffic::Class::Bulk) => {
                            self.stats.bulk += 1;
                            self.tx.hold(i);
                        }
                        Err(_) => self.stats.traffic_dropped += 1,
                    }
                }
                // The queue's bound: a read that found every slot taken drops bulk from the
                // head until a quarter of them are free.
                if full {
                    let free = self.tx.capacity() - self.tx.len();
                    let mut want = (self.tx.capacity() / 4).saturating_sub(free);
                    for q in &mut self.peers {
                        if want == 0 {
                            break;
                        }
                        want -= q.traffic.drop_bulk_head(want);
                    }
                }
                // And while the socket is full, the lane's share of that bound (`SendShare`):
                // what waits beyond it is dropped from the head, down to three quarters.
                let limit = self.bulk_limit();
                if blocked && self.tx.len() > limit {
                    let mut want = self.tx.len() - limit * 3 / 4;
                    for q in &mut self.peers {
                        if want == 0 {
                            break;
                        }
                        let k = q.traffic.drop_bulk_head(want);
                        want -= k;
                        self.stats.share_dropped += k as u64;
                    }
                }
                lap(t, &mut self.stages.classify_ns);
                self.trains_drained(now_ms, blocked, full, &mut c)
            }));
            let send = self.tx_caught(caught, &mut c);
            self.take_outbox(&mut c);
            send
        };
        self.send_outbox();
        self.seal_after_lock(now_ms);
        busy |= self.stats.sealed != sealed0;
        if send {
            let before = self.tx.unsent();
            self.send_batch()?;
            busy |= self.tx.unsent() < before;
        }
        Ok(busy)
    }

    /// What a TUN-side pass under the shared lock gave: its "anything to send", or, if it
    /// panicked (a bug), nothing to send. The panic was caught while the
    /// lock was held, so the guard was not dropped while unwinding and the lock is not
    /// poisoned; what the lane held is dropped, as the receive side drops the rest of its
    /// batch: every packet its queues held and every slot of its batch (a slot that was
    /// sealed for an address goes unsent), each counted and the pass logged.
    fn tx_caught(&mut self, caught: std::thread::Result<bool>, c: &mut Core<E>) -> bool {
        if let Ok(send) = caught {
            return send;
        }
        c.stats.tx_panics += 1;
        let mut dropped = 0usize;
        for q in &mut self.peers {
            let (l, b) = q.traffic.queued();
            dropped += l + b;
            q.traffic.remap(|_| None);
        }
        for i in 0..self.tx.len() {
            self.tx.set_dest(i, None);
        }
        for m in self.marks.iter_mut() {
            *m = None;
        }
        crate::log::warn(
            "send_panic",
            &[
                ("lane", &self.lane),
                ("batch", &self.tx.len()),
                ("queued_dropped", &dropped),
                ("panics", &c.stats.tx_panics),
            ],
        );
        false
    }

    /// Adds what peer `k`'s sender dropped since the last look to the lane's counters by
    /// kind (each also in `traffic_dropped`).
    fn note_drops(&mut self, k: usize) {
        let s = self.peers[k].traffic.stats();
        let o = std::mem::replace(&mut self.peers[k].seen, s);
        self.stats.latency_dropped += (s.dropped_latency_full + s.refused_flow_cap)
            - (o.dropped_latency_full + o.refused_flow_cap);
        self.stats.stale_dropped += s.dropped_stale - o.dropped_stale;
        self.stats.head_dropped += (s.dropped_bulk_head + s.dropped_bulk_full)
            - (o.dropped_bulk_head + o.dropped_bulk_full);
    }

    /// The drained reader's trains: each peer's latency packets, then bulk (at most half
    /// the slots while the TUN had a backlog, none while the socket is full), sealed in
    /// place; the send order is
    /// this pass's latency packets, then what was sealed before and is not sent yet, then
    /// this pass's bulk. True if there is anything to send.
    fn trains_drained(
        &mut self,
        now_ms: u64,
        blocked: bool,
        backlog: bool,
        c: &mut Core<E>,
    ) -> bool {
        let t = tick(self.timing);
        let (route0, seal0) = (self.stages.route_ns, self.stages.seal_ns);
        let now_ns = now_ms * 1_000_000;
        // What was sealed before and is not sent yet: only those have an address now.
        let mut no = 0;
        for i in 0..self.tx.len() {
            if self.tx.is_unsent(i) {
                self.order_old[no] = i as u32;
                no += 1;
            }
        }
        let (mut nl, mut nb) = (0, 0);
        // Half the slots a pass only while the read found more than the slots hold: the
        // reader then reads ahead of the sealer, and the backlog sits here. With no
        // backlog, everything read is sealed in the pass (round 2: half the slots every
        // pass cost about 8% of throughput, in more and shorter passes).
        let mut budget = match (blocked, backlog) {
            (true, _) => 0,
            (false, true) => self.tx.capacity() / 2,
            (false, false) => self.tx.capacity(),
        };
        // A lane's share of the bound (`SendShare`): at most half of it sealed a pass
        // while the TUN has a backlog.
        let limit = self.bulk_limit();
        if backlog && limit < self.tx.capacity() {
            budget = budget.min(limit / 2);
        }
        self.pace_wake = None;
        for k in 0..self.peers.len() {
            while let Some(h) = self.peers[k].traffic.pop_dropped() {
                self.tx.set_dest(h as usize, None);
                self.stats.traffic_dropped += 1;
            }
            self.note_drops(k);
            let (l, b) = self.peers[k].traffic.queued();
            if l + b == 0 {
                continue;
            }
            let room = self.picks.len().min(self.tx.capacity()) - nl - nb;
            self.peers[k].train_cap = room.min(budget);
            let tr =
                self.peers[k]
                    .traffic
                    .train_with(now_ns, room, budget, &mut self.picks[..room]);
            for j in 0..tr.picks {
                let slot = self.picks[j].handle as usize;
                // Sealed or not, it leaves the queue now.
                self.tx.set_dest(slot, None);
                let latency = self.picks[j].class == k5net_traffic::Class::Latency;
                let queue = if latency { Queue::Latency } else { Queue::Bulk };
                if !latency {
                    budget = budget.saturating_sub(1);
                }
                if self.seal_slot(slot, k, queue, now_ms, c) {
                    if latency {
                        self.order_lat[nl] = slot as u32;
                        nl += 1;
                    } else {
                        self.order_bulk[nb] = slot as u32;
                        nb += 1;
                    }
                }
            }
            self.peers[k].traffic.commit(now_ns, tr.picks);
            while let Some(h) = self.peers[k].traffic.pop_dropped() {
                self.tx.set_dest(h as usize, None);
                self.stats.traffic_dropped += 1;
            }
            self.note_drops(k);
            if let Some(w) = tr.wake {
                self.stats.paced += 1;
                let ms = w.div_ceil(1_000_000);
                self.pace_wake = Some(self.pace_wake.map_or(ms, |x| x.min(ms)));
            }
        }
        c.take_wires(now_ms);
        // This pass's latency, then the older unsent, then this pass's bulk.
        let mut n = 0;
        for &s in &self.order_lat[..nl] {
            self.order[n] = s;
            n += 1;
        }
        for &s in &self.order_old[..no] {
            self.order[n] = s;
            n += 1;
        }
        for &s in &self.order_bulk[..nb] {
            self.order[n] = s;
            n += 1;
        }
        self.lap_train(t, route0, seal0);
        if n == 0 {
            return false;
        }
        let ok = self.tx.set_order(&self.order[..n]);
        debug_assert!(ok, "each slot once, each below the batch's length");
        true
    }

    /// Each peer's next train, routed and sealed in place in that order (under the shared
    /// lock); true if the batch is to be sent, in that order.
    fn trains(&mut self, now_ms: u64, c: &mut Core<E>) -> bool {
        let t = tick(self.timing);
        let (route0, seal0) = (self.stages.route_ns, self.stages.seal_ns);
        let now_ns = now_ms * 1_000_000;
        let mut ordered = 0;
        self.pace_wake = None;
        for k in 0..self.peers.len() {
            self.note_drops(k);
            let (l, b) = self.peers[k].traffic.queued();
            if l + b == 0 {
                continue;
            }
            let room = self.picks.len().min(self.tx.capacity()) - ordered;
            self.peers[k].train_cap = room;
            let tr = self.peers[k]
                .traffic
                .train(now_ns, room, &mut self.picks[..room]);
            for j in 0..tr.picks {
                let slot = self.picks[j].handle as usize;
                let queue = match self.picks[j].class {
                    k5net_traffic::Class::Latency => Queue::Latency,
                    k5net_traffic::Class::Bulk => Queue::Bulk,
                };
                if self.seal_slot(slot, k, queue, now_ms, c) {
                    self.order[ordered] = slot as u32;
                    ordered += 1;
                }
            }
            self.peers[k].traffic.commit(now_ns, tr.picks);
            while self.peers[k].traffic.pop_dropped().is_some() {
                self.stats.traffic_dropped += 1;
            }
            self.note_drops(k);
            if let Some(w) = tr.wake {
                self.stats.paced += 1;
                let ms = w.div_ceil(1_000_000);
                self.pace_wake = Some(self.pace_wake.map_or(ms, |x| x.min(ms)));
            }
        }
        c.take_wires(now_ms);
        if ordered == 0 {
            self.lap_train(t, route0, seal0);
            return false;
        }
        let ok = self.tx.set_order(&self.order[..ordered]);
        debug_assert!(ok, "each slot once, each below the batch's length");
        self.lap_train(t, route0, seal0);
        true
    }

    /// The trains' own time: all of it less the routing and sealing inside.
    fn lap_train(&mut self, t: Option<Instant>, route0: u64, seal0: u64) {
        if let Some(t) = t {
            let inner = (self.stages.route_ns - route0) + (self.stages.seal_ns - seal0);
            self.stages.train_ns += (t.elapsed().as_nanos() as u64).saturating_sub(inner);
        }
    }

    /// Sends the batch: this lane's packets from its own sockets, and on a lane above 0,
    /// the packets whose path is lane 0's from lane 0's (§5).
    fn send_batch(&mut self) -> io::Result<()> {
        let t = tick(self.timing);
        let me = self.lane;
        let (mut blocked, mut no_buffers) = (0u8, 0u8);
        for (bit, sock) in [(1u8, self.v4.as_mut()), (2, self.v6.as_mut())] {
            let Some(sock) = sock else { continue };
            let rep = if me == 0 {
                sock.send(&mut self.tx, self.max_segments)?
            } else {
                sock.send_via(&mut self.tx, me, self.max_segments)?
            };
            if rep.blocked {
                blocked |= bit;
                no_buffers |= if rep.no_buffers { bit } else { 0 };
            }
        }
        if me != 0 {
            for (bit, sock) in [(4u8, self.via0.0.as_mut()), (8, self.via0.1.as_mut())] {
                let Some(sock) = sock else { continue };
                let rep = sock.send_via(&mut self.tx, 0, self.max_segments)?;
                if rep.blocked {
                    blocked |= bit;
                    no_buffers |= if rep.no_buffers { bit } else { 0 };
                }
            }
        }
        self.blocked = blocked;
        self.no_buffers = no_buffers;
        self.stats.no_buffers += u64::from(no_buffers != 0);
        self.settle_marks();
        lap(t, &mut self.stages.send_ns);
        Ok(())
    }

    /// The batch's sealed packets that a socket took are put on the wire, in the ledgers;
    /// those dropped are forgotten; those still to send keep their marks.
    fn settle_marks(&mut self) {
        let n = self.tx.len().min(self.marks.len());
        for i in 0..n {
            let Some(m) = self.marks[i] else { continue };
            if self.tx.is_sent(i) {
                self.sent_marks.push(m);
                self.marks[i] = None;
            } else if !self.tx.is_unsent(i) {
                self.marks[i] = None;
            }
        }
        self.flush_marks();
    }

    /// Tells the ledgers what a socket took since the last time.
    fn flush_marks(&mut self) {
        if self.sent_marks.is_empty() {
            return;
        }
        self.ledgers
            .lock()
            .expect("the ledgers")
            .mark(&self.sent_marks, self.last_now);
        self.sent_marks.clear();
    }

    /// Sends what this lane read and is held ([`Core::flush_lane`]), unless its batch still
    /// has packets sealed and not sent: those were read before what is held, so they go
    /// first, and what is held waits for a pass that finds the batch sent.
    fn flush_mine(&mut self, now_ms: u64, c: &mut Core<E>) {
        if self.tx.unsent() == 0 {
            c.flush_lane(self.lane, now_ms);
        }
    }

    /// The most packets the lane keeps waiting while its socket is full: every slot with
    /// one lane sending (or the share off), else its share of them, `slots / n`, at least
    /// [`BULK_SHARE_FLOOR`] (`SendShare`).
    fn bulk_limit(&self) -> usize {
        let cap = self.tx.capacity();
        if self.bulk_n <= 1 {
            return cap;
        }
        (cap / self.bulk_n as usize).max(BULK_SHARE_FLOOR).min(cap)
    }

    /// Whether a TUN that is readable gives the next pass something to do: not while a
    /// full socket holds packets back and the reader reads nothing more until they go
    /// (or, drained, has no slot left to read into and no bulk to drop to make one), and
    /// not while the pacer holds the last read back. Otherwise a readable TUN would wake
    /// the loop at once, again and again, with nothing to do.
    fn tun_wanted(&self) -> bool {
        if self.tun_resting(self.last_now) {
            return false;
        }
        if self.drain {
            if self.tx.unsent() == 0 || self.tx.kept() < self.tx.capacity() {
                return true;
            }
            return self.peers.iter().any(|q| q.traffic.queued().1 > 0);
        }
        self.tx.unsent() == 0 && !self.queued()
    }

    /// Whether the TUN is left alone at `now_ms` after a failed read ([`TUN_REST_MS`]).
    fn tun_resting(&self, now_ms: u64) -> bool {
        now_ms < self.tun_rest_until
    }

    /// A read of the TUN failed with an error other than would-block: counted, said in
    /// the log (the first time, then at each power of two), and the TUN left alone for
    /// [`TUN_REST_MS`]. Before, the error ended the lane's loop (a dead lane carries
    /// nothing either way); and a read that came back with nothing and no error
    /// (macOS 26's utun) made the loop read it again at once, for ever, at 100% CPU.
    fn tun_failed(&mut self, e: &io::Error, now_ms: u64) {
        self.stats.tun_read_failed += 1;
        self.tun_rest_until = now_ms + TUN_REST_MS;
        self.tun_last_error = e.to_string();
        self.tun_failed_reads += 1;
        self.stats.tun_failing += 1;
        let n = self.stats.tun_read_failed;
        if n.is_power_of_two() {
            crate::log::warn(
                "tun-read-failed",
                &[
                    ("lane", &self.lane),
                    ("why", &e.to_string()),
                    ("failures", &n),
                    (
                        "doing",
                        &"the tunnel's device is read again in 1 s; nothing this machine sends goes out meanwhile",
                    ),
                ],
            );
        }
    }

    /// A read of the TUN succeeded or found nothing: no read is failing now.
    fn tun_read_ok(&mut self) {
        self.tun_failed_reads = 0;
        self.stats.tun_failing = 0;
    }

    /// After [`TUN_REOPEN_AFTER`] failed reads of the TUN in a row (0 bytes, or any error
    /// but would-block), and at most once each [`TUN_REOPEN_MIN_MS`]: the TUN is replaced by a fresh
    /// one (`PacketSource::reopen`; on macOS a new utun from the root helper, with the
    /// same addresses, MTU and routes), said in the log (`tun-reopened`, with what the
    /// failed reads said) and counted (`tun_reopens`). A device that can't be reopened,
    /// or a reopen that fails (`tun-reopen-failed`), is tried again after the same time.
    fn tun_reopen_due(&mut self, now_ms: u64) {
        if self.tun_failed_reads < TUN_REOPEN_AFTER || now_ms < self.tun_reopen_at {
            return;
        }
        self.tun_reopen_at = now_ms + TUN_REOPEN_MIN_MS;
        match self.tun.reopen() {
            Ok(Some((old, new))) => {
                self.stats.tun_reopens += 1;
                self.tun_read_ok();
                crate::log::warn(
                    "tun-reopened",
                    &[
                        ("lane", &self.lane),
                        ("old", &old),
                        ("new", &new),
                        ("failed", &self.tun_last_error),
                        ("reopens", &self.stats.tun_reopens),
                    ],
                );
            }
            Ok(None) => {}
            Err(e) => crate::log::warn(
                "tun-reopen-failed",
                &[
                    ("lane", &self.lane),
                    ("why", &e.to_string()),
                    ("failed", &self.tun_last_error),
                    (
                        "doing",
                        &"the tunnel's device is reopened again in 30 s at the soonest",
                    ),
                ],
            ),
        }
    }

    /// Routes inner packet `i` of the outgoing batch, for peer `k`, and seals it in its
    /// slot. True if it is to be sent; otherwise it was held, dropped or refused.
    ///
    /// It is sealed on this lane if the peer's session agreed that many lanes, else on
    /// lane `lane mod n` (a K5P lane two lane threads share has one counter, under its
    /// own lock), and sent where the path manager routes that lane (from lane 0's socket
    /// when the lane has no Validated path of its own, §5). It is sealed through the
    /// lane's handle once the shared lock is let go ([`seal_deferred`](Self::seal_deferred)):
    /// it is then only noted here, and gets its address when it is sealed. It is sealed
    /// here, through the endpoint, when the lane has no handle for the peer yet, or when
    /// the path manager asks for a copy on a second path (failover, §5).
    fn seal_slot(
        &mut self,
        i: usize,
        k: usize,
        queue: Queue,
        now_ms: u64,
        c: &mut Core<E>,
    ) -> bool {
        let id = c.peers[k].id;
        let n = c.peers[k].lanes.max(1);
        let lane = if self.lane < n {
            self.lane
        } else {
            self.lane % n
        };
        // A lane's packets keep their order: while earlier ones it read are held for the
        // peer, this one waits behind them. They go first, from the lane's own outbox, as
        // soon as they can go where this one would (`Core::flush_lane`, at the start of
        // the lane's next pass or locked section). Routed at once, it could arrive before
        // them by up to `HOLD_MS`: the soak test saw blocks of 32 (the hold's size) late.
        if c.peers[k].hold.holds(self.lane) {
            // With no session at all, the held packet gives the endpoint a standing want
            // if none stands (`hold_slot`, `Core::wants_to_send`): K5P's back-off decides
            // when each attempt starts, and K5P starts them itself from then (K5P §9.1,
            // draft 41), however long a flow keeps its lane's hold from emptying.
            self.stats.held_behind += 1;
            self.hold_slot(i, k, now_ms, false, c);
            return false;
        }
        let len = self.tx.inner_len(i);
        let wire_len = self.layout.wire_len(len);
        let t = tick(self.timing);
        let (mut sealer, paths, wires) = c.sealer();
        let route = paths.route_ip(&id, lane, wire_len, now_ms, &mut sealer, wires);
        lap(t, &mut self.stages.route_ns);
        let (o, dup) = match route {
            Ok(r) => r,
            Err(_) => {
                // No Validated path yet (or no normal session): hold it while the
                // handshake and the probes run (§3); with no session at all, `hold_slot`
                // gives the endpoint its standing want.
                self.hold_slot(i, k, now_ms, true, c);
                return false;
            }
        };
        if self.peers[k].path != Some(o.path) {
            self.peers[k].path = Some(o.path);
            self.peers[k].traffic.path_changed(o.relayed);
        }
        // The outer TOS comes from the inner header (RFC 6040), so it is read before the
        // packet is sealed: after, the slot holds ciphertext.
        let tos = outer_tos(self.tx.inner(i));
        let mut d = Deferred {
            slot: i as u32,
            peer: k as u32,
            lane,
            path: o.path,
            to: c.real(o.to),
            df: o.df,
            tos,
            via: o.socket_lane,
            queue,
            wire_len: wire_len as u32,
            bulk: queue == Queue::Bulk,
            envelope: None,
        };
        // A packet on a relayed path goes to the hub in an envelope (relay §1), from the
        // batch like any other: the header is written in the slot's front once it is
        // sealed. With the set or the path to the hub gone, it is not sealed (counted in
        // the relay's counters).
        match c.relay_route(d.to) {
            None => {}
            Some(None) => return false,
            Some(Some((send_id, hub))) => {
                d.envelope = Some(send_id);
                d.to = hub;
            }
        }
        if dup.is_none() && self.handle_for(k, lane, c, now_ms) {
            // Handle contract 1: the endpoint's timer call runs at least every TICK_MS
            // while handles are in use.
            c.handles_live = true;
            self.deferred[self.ndeferred] = d;
            self.ndeferred += 1;
            return true;
        }
        self.seal_now(&d, dup, now_ms, c)
    }

    /// Whether the lane has a sending handle for peer `k` on K5P lane `lane`: the one it
    /// holds, if it is of the peer's current epoch, else a new one from the endpoint
    /// (`Endpoint::tx_lane`; contract 5). After a handle answered `Gone`, or none was to
    /// be had, it asks again only once the epoch moves or `TX_HANDLE_RETRY_MS` have
    /// passed: meanwhile the packets go through the endpoint.
    fn handle_for(&mut self, k: usize, lane: u8, c: &Core<E>, now_ms: u64) -> bool {
        let epoch = c.peers[k].epoch;
        let q = &mut self.peers[k];
        let same = q.tx_lane == lane && q.tx_epoch == epoch;
        if same && q.tx.is_some() {
            return true;
        }
        if same && now_ms < q.tx_retry_at {
            return false;
        }
        q.tx = c.ep.tx_lane(&c.peers[k].id, lane);
        q.tx_lane = lane;
        q.tx_epoch = epoch;
        q.tx_retry_at = now_ms + TX_HANDLE_RETRY_MS;
        q.tx.is_some()
    }

    /// Seals packet `d` through the endpoint, now (under the shared lock), and sends a
    /// copy on `dup`'s path if the path manager asked for one. True if it is to be sent.
    fn seal_now(
        &mut self,
        d: &Deferred,
        dup: Option<paths::Out>,
        now_ms: u64,
        c: &mut Core<E>,
    ) -> bool {
        let (i, k, lane) = (d.slot as usize, d.peer as usize, d.lane);
        let id = c.peers[k].id;
        c.out.send.clear();
        c.ep_dirty = true;
        let t = tick(self.timing);
        let r = c.ep.seal_ip_in_place(
            &c.p,
            &id,
            Class::Ip,
            lane,
            self.tx.packet_mut(i),
            now_ms,
            &mut c.entropy,
            &mut c.out,
        );
        lap(t, &mut self.stages.seal_ns);
        // Anything in `out.send` is a handshake that this packet started: sent before
        // anything below can use the shared `Output` again.
        if !c.out.send.is_empty() {
            let mut sends = std::mem::take(&mut c.out.send);
            for d in sends.drain(..) {
                c.send_datagram(d, 0, now_ms);
            }
            c.out.send = sends;
        }
        match r {
            Ok(sealed) => {
                // Put on the wire once a socket takes it (lane records, §7.3).
                self.marks[i] = Some(Mark {
                    session: sealed.session,
                    lane,
                    counter: sealed.counter,
                    path: Some(d.path.0),
                });
                self.envelope(d);
                self.tx.set_dest(i, Some(d.to));
                self.tx.set_df(i, d.df);
                self.tx.set_tos(i, d.tos);
                self.tx.set_via(i, d.via);
                self.stats.sealed += 1;
                let wire = self.tx.packet_mut(i);
                let counts = &mut c.peers[k].counts;
                counts.tx_packets += 1;
                counts.tx_bytes += wire.len() as u64;
                counts.note_phase(true, wire);
                if d.envelope.is_none() {
                    c.trace
                        .record(now_ms, true, self.lane, wire, d.to, Some(id), Some(d.queue));
                }
                if let Some(dd) = dup {
                    let to = c.real(dd.to);
                    let bytes = self.tx.packet_mut(i).to_vec();
                    c.send_to(dd.socket_lane, bytes, to, dd.df, Some(sealed.session));
                    self.stats.duplicated += 1;
                }
                true
            }
            Err(Refused::NoSession) => {
                self.hold_slot(i, k, now_ms, false, c);
                false
            }
            Err(_) => {
                // A lane above what the session agreed is never asked for (the lanes are
                // the agreed count): no lane is tried again on another.
                self.stats.refused += 1;
                false
            }
        }
    }

    /// Seals the packets routed this pass through the lane's handles, after the shared
    /// lock was let go: each peer's run under one guard (one lock a batch, contract 2),
    /// in the order they were picked. When the lane carries an elephant for the peer
    /// ([`Watch`]) and has helpers, the run's bulk is split over them
    /// ([`elephant::seal_split`]). A packet a handle gives back (its session replaced or
    /// erased, or its lane at its last phase) is left in `handed_back` for the endpoint
    /// ([`seal_handed_back`](Self::seal_handed_back)).
    fn seal_deferred(&mut self, now_ms: u64) {
        let n = std::mem::take(&mut self.ndeferred);
        self.nhanded_back = 0;
        let mut a = 0;
        while a < n {
            let k = self.deferred[a].peer;
            let mut b = a + 1;
            while b < n && self.deferred[b].peer == k {
                b += 1;
            }
            self.seal_run_of(a, b, now_ms);
            a = b;
        }
    }

    /// Seals `deferred[a..b]`, one peer's run (see [`seal_deferred`](Self::seal_deferred)).
    fn seal_run_of(&mut self, a: usize, b: usize, now_ms: u64) {
        let k = self.deferred[a].peer as usize;
        let len = b - a;
        // Whether the lane carries an elephant: its batches full, batch after batch, and
        // one flow most of them. Looked at only by a lane that has helpers.
        let mut split = false;
        if self.helpers.is_some() {
            let cap = self.peers[k].train_cap;
            let top = if Watch::is_full(len, cap) {
                let (tx, dd) = (&self.tx, &self.deferred[a..b]);
                elephant::top_flow(len, |j| {
                    k5net_traffic::parse(tx.inner(dd[j].slot as usize)).key
                })
            } else {
                0
            };
            split = self.peers[k].watch.batch(len, cap, top);
        }
        let t = tick(self.timing);
        let Some(handle) = self.peers[k].tx.clone() else {
            self.hand_back(a, b);
            return;
        };
        let Ok(mut guard) = handle.lock() else {
            self.gone(k, now_ms);
            self.hand_back(a, b);
            return;
        };
        // The run: what is not bulk first, through the guard; then the bulk, split over
        // the helpers if the lane carries an elephant (only bulk from the run's end
        // on: the counters still rise in the order picked).
        let mut from = len;
        if split {
            while from > 0 && self.deferred[a + from - 1].bulk {
                from -= 1;
            }
        }
        for j in 0..len {
            let d = &self.deferred[a + j];
            self.run_slots[j] = d.slot;
            self.run_lens[j] = d.wire_len;
        }
        let slot = self.layout.slot();
        let slab = self.tx.slots_mut();
        let (o1, o2) = self.outcomes[..len].split_at_mut(from);
        let (s1, s2) = self.run_slots[..len].split_at(from);
        let (l1, l2) = self.run_lens[..len].split_at(from);
        let mut report = elephant::seal_run(
            &mut guard,
            &self.p,
            Run {
                slab: &mut *slab,
                slot,
                slots: s1,
                lens: l1,
            },
            now_ms,
            o1,
        );
        let mut r2 = elephant::Report::default();
        if from < len {
            let run = Run {
                slab,
                slot,
                slots: s2,
                lens: l2,
            };
            // `seal_split` drops the guard before it waits for the helpers (contract 2).
            r2 = match &mut self.helpers {
                Some(h) => elephant::seal_split(h, guard, &self.p, run, now_ms, o2),
                None => {
                    let r = elephant::seal_run(&mut guard, &self.p, run, now_ms, o2);
                    drop(guard);
                    r
                }
            };
        } else {
            drop(guard);
        }
        lap(t, &mut self.stages.seal_ns);
        report.endpoint += r2.endpoint;
        if r2.blocks > 0 {
            self.stats.split_batches += 1;
            self.stats.helper_sealed += r2.by_helpers as u64;
            self.stats.blocks += u64::from(r2.blocks);
            self.stats.blocks_max_out = self.stats.blocks_max_out.max(u64::from(r2.max_out));
            self.stats.burned += r2.burned;
        }
        if report.endpoint > 0 {
            self.gone(k, now_ms);
        }
        let session = handle.session();
        for j in 0..len {
            let d = self.deferred[a + j];
            let i = d.slot as usize;
            match self.outcomes[j] {
                Outcome::Sealed(counter) => {
                    self.marks[i] = Some(Mark {
                        session,
                        lane: d.lane,
                        counter,
                        path: Some(d.path.0),
                    });
                    self.envelope(&d);
                    self.tx.set_dest(i, Some(d.to));
                    self.tx.set_df(i, d.df);
                    self.tx.set_tos(i, d.tos);
                    self.tx.set_via(i, d.via);
                    self.stats.sealed += 1;
                    self.stats.handle_sealed += 1;
                    let wire = self.tx.packet_mut(i);
                    let q = &mut self.peers[k];
                    q.pend.tx_packets += 1;
                    q.pend.tx_bytes += wire.len() as u64;
                    let l = usize::from(d.lane & 7);
                    q.pend.heads[l].copy_from_slice(&wire[..4]);
                    q.pend.seen |= 1 << l;
                    if d.envelope.is_none() {
                        self.trace.record(
                            now_ms,
                            true,
                            self.lane,
                            wire,
                            d.to,
                            Some(q.id),
                            Some(d.queue),
                        );
                    }
                }
                Outcome::Endpoint => {
                    self.handed_back[self.nhanded_back] = (a + j) as u32;
                    self.nhanded_back += 1;
                    self.stats.handle_handed_back += 1;
                }
                Outcome::Refused => self.stats.refused += 1,
            }
        }
    }

    /// A sealed packet `d` on a relayed path: its envelope's header (relay §1) goes in its
    /// slot's front, so the batch sends the envelope whole, byte for byte what
    /// `k5net_relay::envelope::wrap` makes. Its mark stays: a relayed send goes in the
    /// lane-record ledgers like a direct one (lanerec; job 31), so the lane records judge
    /// relayed traffic too.
    fn envelope(&mut self, d: &Deferred) {
        let Some(send_id) = d.envelope else { return };
        let i = d.slot as usize;
        let mut head = [0u8; k5net_relay::envelope::HEADER];
        k5net_relay::envelope::write_header(send_id, &mut head);
        let fits = self.tx.set_prefix(i, &head);
        debug_assert!(fits, "the slots' front holds an envelope's header");
        self.stats.relayed_out += 1;
    }

    /// Peer `k`'s sending handle answered `Gone` (or its lane is at its last phase): it
    /// is dropped, and asked for again at the next epoch or after `TX_HANDLE_RETRY_MS`.
    fn gone(&mut self, k: usize, now_ms: u64) {
        let q = &mut self.peers[k];
        q.tx = None;
        q.tx_retry_at = now_ms + TX_HANDLE_RETRY_MS;
    }

    /// Leaves `deferred[a..b]` for the endpoint.
    fn hand_back(&mut self, a: usize, b: usize) {
        for j in a..b {
            self.handed_back[self.nhanded_back] = j as u32;
            self.nhanded_back += 1;
        }
        self.stats.handle_handed_back += (b - a) as u64;
    }

    /// Seals what a handle gave back through the endpoint (under the shared lock), which
    /// refuses it, holds it or starts the handshake it needs as `seal_ip_in_place` does.
    fn seal_handed_back(&mut self, now_ms: u64, c: &mut Core<E>) {
        for j in 0..std::mem::take(&mut self.nhanded_back) {
            let d = self.deferred[self.handed_back[j] as usize];
            self.seal_now(&d, None, now_ms, c);
        }
    }

    /// After a pass's trains were routed under the shared lock: seals what was left for
    /// the handles, then, if a handle gave packets back, takes the lock again for the
    /// endpoint to seal them.
    fn seal_after_lock(&mut self, now_ms: u64) {
        if self.ndeferred == 0 {
            return;
        }
        self.seal_deferred(now_ms);
        if self.nhanded_back == 0 {
            return;
        }
        {
            let core = Arc::clone(&self.core);
            let tl = tick(self.timing);
            let mut c = core.lock().expect("the shared state");
            lap(tl, &mut self.stages.lock_ns);
            self.seal_handed_back(now_ms, &mut c);
            self.take_outbox(&mut c);
        }
        self.send_outbox();
    }

    /// Holds the packet in slot `i` for peer `k` (at most [`HOLD_PACKETS`] for
    /// [`HOLD_MS`]), and tells the shared part the peer has something to send
    /// (`Core::wants_to_send`: with no session, its standing want).
    fn hold_slot(&mut self, i: usize, k: usize, now_ms: u64, for_path: bool, c: &mut Core<E>) {
        c.wants_to_send(k, now_ms);
        let padded = self.layout.padded(self.tx.inner_len(i));
        let w = self.tx.packet_mut(i);
        if c.peers[k]
            .hold
            .push(&w[HEAD..HEAD + padded], now_ms, self.lane)
        {
            self.stats.held += 1;
            if for_path {
                self.stats.held_for_path += 1;
            }
        } else {
            self.stats.hold_dropped += 1;
        }
    }

    /// The sender's check (`spec/k5net-policy-v1.md` §3, "out") of inner packet `i`, read
    /// from the TUN for peer `k`: true if it may be sealed. A refused one is counted; for
    /// a refusal of §3.2 step 3 its local sender is told at once with an ICMP
    /// "administratively prohibited" from the peer's address, written to the TUN (at most
    /// 10 a second for the peer, §3.2). Nothing is allocated.
    fn policy_out(&mut self, i: usize, k: usize, now_ms: u64, c: &mut Core<E>) -> bool {
        let t = tick(self.timing);
        let id = c.peers[k].id;
        let pkt = self.tx.inner(i);
        let verdict = c.policy.check(now_ms, &id, PolicyDir::Out, pkt);
        lap(t, &mut self.stages.policy_ns);
        match verdict {
            PolicyVerdict::Pass => true,
            PolicyVerdict::Drop(why) => {
                self.stats.policy_out_dropped += 1;
                if why.answered()
                    && let Some(n) = c.policy_answer(k, PolicyDir::Out, pkt, now_ms)
                {
                    let parts = [
                        IoSlice::new(Coalescer::plain_vnet()),
                        IoSlice::new(&c.scratch[..n]),
                    ];
                    match self.tun.write_packet(&parts).map(|_| self.tun.flush()) {
                        Ok(0) => self.stats.policy_icmp_local += 1,
                        _ => self.stats.write_failed += 1,
                    }
                }
                false
            }
        }
    }

    /// Outgoing inner packet `i` is longer than peer `k`'s path carries
    /// (`spec/k5p-paths-v1.md` §8).
    fn too_big(&mut self, i: usize, k: usize, now_ms: u64, c: &mut Core<E>) {
        let max = c.inner_max_for(k, self.lane);
        let pkt = self.tx.inner(i);
        match inner::plan(pkt) {
            TooBig::Drop => self.stats.too_big_dropped += 1,
            TooBig::Icmp => {
                if !c.peers[k].icmp.take(now_ms) {
                    self.stats.icmp_limited += 1;
                    return;
                }
                let Some(n) = inner::icmp_too_big(pkt, max, &mut c.scratch) else {
                    self.stats.too_big_dropped += 1;
                    return;
                };
                let parts = [
                    IoSlice::new(Coalescer::plain_vnet()),
                    IoSlice::new(&c.scratch[..n]),
                ];
                // A sink that batches its writes (a batched utun) sends it now.
                match self.tun.write_packet(&parts).map(|_| self.tun.flush()) {
                    Ok(0) => self.stats.icmp_sent += 1,
                    _ => self.stats.write_failed += 1,
                }
            }
            TooBig::Fragment => {
                let slot = self.layout.slot();
                let Core {
                    frags,
                    frag_at,
                    scratch,
                    ..
                } = c;
                let mut count = 0;
                let made = inner::fragment_v4(pkt, max, scratch, |f| {
                    if count < MAX_FRAGMENTS {
                        let base = count * slot;
                        let padded = f.len().next_multiple_of(16);
                        frags[base..base + f.len()].copy_from_slice(f);
                        frags[base + f.len()..base + padded].fill(0);
                        frag_at[count] = (base, padded);
                        count += 1;
                    }
                });
                if made.is_none_or(|m| m > MAX_FRAGMENTS) {
                    self.stats.too_big_dropped += 1;
                    return;
                }
                for f in 0..count {
                    let (at, len) = c.frag_at[f];
                    match c.seal_one(k, OneOff::Fragment(at, len), now_ms) {
                        OneOffResult::Done => self.stats.fragments += 1,
                        OneOffResult::Wait | OneOffResult::Refused | OneOffResult::Dropped => {
                            self.stats.refused += 1
                        }
                    }
                }
            }
        }
    }
}

fn socket_v6(l: &Local) -> bool {
    !l.addr.is_v4()
}

/// What [`Core::seal_one`] seals.
#[derive(Clone, Copy)]
enum OneOff {
    /// `frags[at..at + len]`.
    Fragment(usize, usize),
}

/// What another thread may see of a data loop while its lanes run: the part the lanes
/// share, read under its lock (each call takes it once, briefly, as a lane does per
/// batch). For status, ping, trace and metrics. Every call allocates only what it
/// returns.
pub struct Observer<E: Entropy> {
    core: Arc<Mutex<Core<E>>>,
}

/// What [`Observer::drain_unsent`] found and did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Drained {
    /// Everything that was to leave had left before the bound.
    pub done: bool,
    /// How long it took (the bound, when not done).
    pub took: std::time::Duration,
    /// The datagrams in the lanes' outboxes when the drain began.
    pub outbox_before: usize,
    /// The control frames waiting for a path when the drain began.
    pub waiting_before: usize,
    /// The lanes that had not reported a batch sent since the drain began.
    pub lanes_behind: usize,
}

impl<E: Entropy> Clone for Observer<E> {
    fn clone(&self) -> Self {
        Observer {
            core: Arc::clone(&self.core),
        }
    }
}

/// What [`Observer::key_look`] sees of the keys held for one peer.
#[derive(Clone, Debug, Default)]
pub struct KeyLook {
    /// Each slot's session: its local index and kind.
    pub sessions: Vec<(Slot, u32, Kind)>,
    /// For the current session, each receiving lane with the instant at which it must
    /// erase its previous key, `None` for a lane that holds none
    /// (`Endpoint::previous_lane_erase_at`); `None` with no current session.
    pub erase_at: Option<Vec<(u8, Option<u64>)>>,
}

/// The data loop's peer table, as [`Observer::slots`] counts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slots {
    /// Slots whose peer the loop holds (its id map).
    pub held: usize,
    /// Slots whose peer is gone, waiting for k5-p to hold nothing of it.
    pub dead: usize,
    /// Free slots, for the next peers added.
    pub free: usize,
    /// Every slot: the table's length.
    pub all: usize,
}

/// A peer as [`Observer::peers`] shows it.
#[derive(Clone, Debug)]
pub struct PeerView {
    /// Its `peer_id`.
    pub id: [u8; 16],
    /// Its inner addresses.
    pub inner: Vec<IpAddr>,
    /// The lanes data to it may be sealed on.
    pub lanes: u8,
    /// Its counters.
    pub counts: PeerCounts,
    /// The kind of its current session, if it has one.
    pub session: Option<Kind>,
    /// Whether a previous session is still kept (during a key update or a new handshake).
    pub previous: bool,
    /// Its pair-key state (`spec/k5p-v1.md` §8), if it has one.
    pub pair_key: Option<k5p::endpoint::PairKeyStatus>,
    /// K5P's `small_path` mark as the path manager last set it.
    pub small_path: Option<bool>,
    /// The largest inner packet it takes now.
    pub inner_max: usize,
    /// The path data to it last went on.
    pub current: Option<PathId>,
    /// Whether the endpoint holds a standing want for it (K5P §9.1, draft 41): something
    /// to send and no session, so the endpoint starts each attempt itself.
    pub wants: bool,
    /// Handshakes with it an operator started by hand (`k5net connect`).
    pub hand_starts: u64,
}

impl<E: Entropy> Observer<E> {
    /// This machine's own rotation submitted (control §3.4): an INIT to the new key is
    /// answered from now, beside the current one.
    pub fn rotation_submitted(&self, next: &crate::keyfile::NextKeys, now_ms: u64) {
        let mut c = self.core();
        c.ep.clock(now_ms);
        let p = c.p;
        c.ep.submit_rotation(&p, Zeroizing::new(*next.static_secret), next.kem(&p));
        c.ep_dirty = true;
        c.wake_others(u8::MAX);
    }

    /// The submitted rotation is over unapplied: an INIT to the new key is dropped from
    /// now. Returns whether one was submitted.
    pub fn rotation_withdrawn(&self, now_ms: u64) -> bool {
        let mut c = self.core();
        c.ep.clock(now_ms);
        let r = c.ep.withdraw_rotation();
        c.ep_dirty = true;
        c.wake_others(u8::MAX);
        r
    }

    /// The submitted rotation's binding is applied at `epoch` (K5P §2); at a start,
    /// with no previous key kept. Returns whether one was submitted.
    pub fn rotation_applied(&self, epoch: u64, at_start: bool, now_ms: u64) -> bool {
        let mut c = self.core();
        c.ep.clock(now_ms);
        let r = if at_start {
            c.ep.apply_rotation_at_start()
        } else {
            c.ep.apply_rotation(epoch)
        };
        c.ep_dirty = true;
        c.wake_others(u8::MAX);
        r
    }

    fn core(&self) -> MutexGuard<'_, Core<E>> {
        self.core.lock().expect("the shared state")
    }

    /// Before the process ends with the restart status (control §3.4; control draft 145):
    /// waits until every datagram already made has been given to the network, at most
    /// `bound`. Done when every lane's outbox is empty and every lane has taken its
    /// outbox and sent all of it since this call began: each lane is woken, and says so
    /// itself after its send (the lane's `drained_report`), under the lock this waits
    /// on. It waits for nothing a peer does, and not for a control frame waiting for a
    /// path (paths §3): the `Forget` erased those sessions, and such frames are lost and
    /// counted (the exit's report names them).
    pub fn drain_unsent(&self, bound: std::time::Duration) -> Drained {
        let t0 = Instant::now();
        let mut c = self.core();
        c.drain_gen += 1;
        let generation = c.drain_gen;
        let outbox_before = c.outbox.iter().map(Vec::len).sum();
        let waiting_before = c.ctl_wait.len();
        c.drain_asked.store(true, Ordering::Release);
        c.wake_all();
        let cv = Arc::clone(&c.drained);
        let done = loop {
            if c.drain_done(generation) {
                break true;
            }
            let left = bound.saturating_sub(t0.elapsed());
            if left.is_zero() {
                break false;
            }
            c = cv
                .wait_timeout(c, left.min(std::time::Duration::from_millis(50)))
                .expect("the shared state")
                .0;
            // A lane that has not said so yet is woken again (a ring it took before
            // the drain began asked nothing of it).
            c.wake_all();
        };
        c.drain_asked.store(false, Ordering::Release);
        Drained {
            done,
            took: t0.elapsed(),
            outbox_before,
            waiting_before,
            lanes_behind: c.lanes.iter().filter(|l| l.sent_gen < generation).count(),
        }
    }

    /// Whether a drain before an exit waits now ([`drain_unsent`](Self::drain_unsent)).
    pub fn draining(&self) -> bool {
        self.core().drain_asked.load(Ordering::Acquire)
    }

    /// The datagrams in the lanes' outboxes now: made, and not yet taken by their lane.
    pub fn outbox_len(&self) -> usize {
        self.core().outbox.iter().map(Vec::len).sum()
    }

    /// The sessions the endpoint holds with `peer` and the previous keys its receiving
    /// lanes hold ([`KeyLook`]): what a soak test judges key erasure (K5P §7) and
    /// `REJECT_AFTER` by, while the lanes run on their threads. Allocates.
    pub fn key_look(&self, peer: &[u8; 16]) -> KeyLook {
        let c = self.core();
        KeyLook {
            sessions: Slot::ALL
                .iter()
                .filter_map(|s| c.ep.session(peer, *s).map(|(i, k)| (*s, i, k)))
                .collect(),
            erase_at: c.ep.previous_lane_erase_at(peer, Slot::Current),
        }
    }

    /// The length of each of the path manager's tables now (`k5net_path::Sizes`): what a
    /// soak test watches for growth.
    pub fn path_sizes(&self) -> k5net_path::Sizes {
        self.core().paths.manager().sizes()
    }

    /// The shared part's counters (each lane has its own besides: `Dataplane::lane_stats`).
    pub fn stats(&self) -> Stats {
        self.core().stats
    }

    /// Tests only (feature `dev-owed-events`): while `on`, the tick the daemon runs right
    /// after `set_member` and `set_suspended` is held, so the events they leave owed are
    /// handed over by the endpoint's next call with an output, whichever it is.
    #[cfg(feature = "dev-owed-events")]
    pub fn hold_owed_events(&self, on: bool) {
        self.core().owed_held = on;
    }

    /// The protocol's counters.
    pub fn endpoint_counters(&self) -> k5p::endpoint::Counters {
        self.core().ep.counters()
    }

    /// The path manager's counters, and the adapter's.
    pub fn path_stats(&self) -> (k5net_path::Counters, PathStats) {
        let c = self.core();
        (c.paths.counters(), c.paths.stats())
    }

    /// What RFC 6040 decapsulation saw.
    pub fn ecn_counts(&self) -> EcnCounts {
        self.core().ecn
    }

    /// Every peer.
    pub fn peers(&self) -> Vec<PeerView> {
        let c = self.core();
        c.peers
            .iter()
            .enumerate()
            .filter(|(_, p)| !p.freed)
            .map(|(k, p)| PeerView {
                id: p.id,
                inner: p.inner.clone(),
                lanes: p.lanes,
                counts: p.counts,
                session: c.ep.session(&p.id, Slot::Current).map(|(_, kind)| kind),
                previous: c.ep.session(&p.id, Slot::Previous).is_some(),
                pair_key: c.ep.pair_keys(&p.id),
                small_path: c.paths.small_path(&p.id),
                inner_max: c.inner_max_of(k),
                current: c.paths.current(&p.id),
                wants: c.ep.wants(&p.id).unwrap_or(false),
                hand_starts: c.ep.hand_given_starts(&p.id).unwrap_or(0),
            })
            .collect()
    }

    /// An operator's `k5net connect <peer>`: one handshake started at once, not held by
    /// the back-off (K5P §9.1, draft 40), unless one is under way. What it sends goes out
    /// of the lane whose outbox it is in, which is woken.
    pub fn connect_by_hand(&self, peer: &[u8; 16], now_ms: u64) -> Result<(), Refused> {
        let mut c = self.core();
        let r = c.connect_by_hand(peer, now_ms);
        c.wake_others(u8::MAX);
        r
    }

    /// What the control plane's side of the data loop counted.
    pub fn node_counts(&self) -> NodeCounts {
        self.core().node_counts
    }

    /// The alarms of wrong pair-key tags shown at `now_ms` (K5P §8.6, draft 104), the
    /// oldest last wrong tag first.
    pub fn pair_key_alarms(&self, now_ms: u64) -> Vec<crate::pair_key_alarm::PairKeyAlarm> {
        self.core().pair_key_alarms.shown(now_ms)
    }

    /// What the relay's side of the data loop counted, and at a hub its table's own
    /// counters and how many path sets it holds (`None` at a member).
    pub fn relay_counts(
        &self,
    ) -> (
        crate::relay::RelayCounts,
        Option<(k5net_relay::hub::Counters, usize)>,
    ) {
        let c = self.core();
        let hub = c.relay.hub.as_ref().map(|h| (h.counters(), h.sets()));
        (c.relay.counts, hub)
    }

    /// A hub's relay counters and every live set with its own (relay §4, §6: counted for
    /// status); `None` at a machine that is no hub.
    pub fn relay_hub_view(&self) -> Option<RelayHubView> {
        let c = self.core();
        let hub = c.relay.hub.as_ref()?;
        Some(RelayHubView {
            config: hub.config(),
            counters: hub.counters(),
            sets: hub.set_list(),
            loop_counts: c.relay.counts,
        })
    }

    /// The path set a member holds for `peer` at `hub` (relay §3).
    pub fn relay_held(&self, hub: &[u8; 16], peer: &[u8; 16]) -> Option<k5net_relay::member::Held> {
        self.core().relay.member.held(hub, peer)
    }

    /// What the access rules on packets did (`spec/k5net-policy-v1.md` §6): the rules that
    /// apply to this machine in words, each peer's counters, the refusal log.
    pub fn policy_view(&self) -> PolicyView {
        let c = self.core();
        let rules = c.policy.engine.rules();
        let mut counts: Vec<([u8; 16], crate::policy::engine::PeerCounts)> = c
            .policy
            .engine
            .all_counts()
            .map(|(p, n)| (*p, n.clone()))
            .collect();
        counts.sort_by_key(|x| x.0);
        PolicyView {
            on: c.policy.on(),
            given: c.policy.given.is_some(),
            rules: rules.describe(&c.relay.me),
            counts,
            refusals: c.policy.engine.log().iter().copied().collect(),
            recorded: c.policy.engine.log().recorded,
            flows: c.policy.engine.flows().len(),
            frags: c.policy.engine.frags().len(),
        }
    }

    /// A member's relay counters (relay §3): `RELAY_OPEN`s sent among them.
    pub fn relay_member_counters(&self) -> k5net_relay::member::Counters {
        self.core().relay.member.counters()
    }

    /// A member's marks of relay draft 14, `(hub, peer)` (§3: a grant closed because the
    /// relayed lease alone was out).
    pub fn relay_marks(&self) -> Vec<([u8; 16], [u8; 16])> {
        self.core().relay.member.marks().to_vec()
    }

    /// The control plane's `Admit` with the pair keys stored for the peer (the daemon
    /// reads them from its key file; they are used only if the peer is new here).
    pub fn node_admit(
        &self,
        peer: &[u8; 16],
        record: &crate::node::PeerRecord,
        suspended: bool,
        data: crate::node::Lease,
        keys: KeyStore,
        now_ms: u64,
    ) -> bool {
        self.node_admit_hinted(peer, record, suspended, data, keys, None, now_ms)
    }

    /// [`node_admit`](Self::node_admit) with the hint the key store kept for the peer and
    /// its age (paths §9: the direct address it last had Validated), used only if the
    /// peer is new here: the path manager's `PeerUp` takes it.
    #[allow(clippy::too_many_arguments)]
    pub fn node_admit_hinted(
        &self,
        peer: &[u8; 16],
        record: &crate::node::PeerRecord,
        suspended: bool,
        data: crate::node::Lease,
        keys: KeyStore,
        hint: Option<(k5net_path::Hint, u64)>,
        now_ms: u64,
    ) -> bool {
        let mut c = self.core();
        let r = c.node_admit(peer, record, suspended, data, keys, hint, now_ms);
        c.wake_others(u8::MAX);
        r
    }

    /// The hint the path manager holds for `peer` and its age at `now_ms` (paths §9).
    pub fn hint_of(&self, peer: &[u8; 16], now_ms: u64) -> Option<(k5net_path::Hint, u64)> {
        self.core().paths.hint(peer, now_ms)
    }

    /// The control plane's `TryAsMember` with the pair keys stored for the hub (as
    /// [`node_admit`](Self::node_admit)).
    pub fn node_try_as_member(
        &self,
        hub: &[u8; 16],
        record: &crate::node::PeerRecord,
        keys: KeyStore,
        now_ms: u64,
    ) -> bool {
        let mut c = self.core();
        let r = c.node_try_as_member(hub, record, keys, now_ms);
        c.wake_others(u8::MAX);
        r
    }

    /// Whether the data loop has this peer (or join principal).
    pub fn has_peer(&self, peer: &[u8; 16]) -> bool {
        self.core().by_id.contains_key(peer)
    }

    /// The suite of an INIT this machine would send a peer now (K5P §4.1, k5-p's
    /// `suite_with`): `Some(None)` when the two list no suite in common (no INIT goes
    /// to it), `None` when k5-p holds no such peer.
    pub fn suite_with(&self, peer: &[u8; 16]) -> Option<Option<k5p::wire::Suite>> {
        self.core().ep.suite_with(peer)
    }

    /// The suites this machine lists now (K5P §4.1).
    pub fn suites(&self) -> Suites {
        self.core().ep.suites()
    }

    /// The peer table's slots now: held, dead (the peer gone, k5-p still holding
    /// something of it) and free.
    pub fn slots(&self) -> Slots {
        let c = self.core();
        Slots {
            held: c.by_id.len(),
            dead: c.dead_slots.len(),
            free: c.free_slots.len(),
            all: c.peers.len(),
        }
    }

    /// Attaches the control plane's inbox: from now on each session that comes up or is
    /// erased, and each control frame that is not the path manager's, goes there.
    pub fn set_node_inbox(&self, inbox: Arc<crate::node::run::Inbox>) {
        self.core().node = Some(inbox);
    }

    /// The paths to a peer now.
    pub fn paths_of(&self, peer: &[u8; 16], now_ms: u64) -> Vec<k5net_path::PathView> {
        self.core().paths.manager().paths(peer, now_ms)
    }

    /// The real socket address a path address stands for.
    pub fn real_addr(&self, path: SocketAddr) -> SocketAddr {
        self.core().real(path)
    }

    /// The hub a relayed path goes through, if it is a granted one (`Paths::relay_hub`).
    pub fn relay_hub(&self, relay: k5net_path::RelayId) -> Option<[u8; 16]> {
        self.core().paths.relay_hub(relay)
    }

    /// The warnings the sockets' set-up left.
    pub fn setup_warnings(&self) -> Vec<String> {
        self.core().warnings.clone()
    }

    /// The settings the loop was made with.
    pub fn settings(&self) -> Settings {
        self.core().settings.clone()
    }

    /// Each lane's socket addresses, by lane.
    pub fn lane_sockets(&self) -> Vec<Vec<SocketAddr>> {
        self.core()
            .lanes
            .iter()
            .map(|l| l.sockets.clone())
            .collect()
    }

    /// The trace ring.
    pub fn trace(&self) -> Arc<TraceRing> {
        Arc::clone(&self.core().trace)
    }
}

/// Wakes one lane from another thread: its poll(2) returns, and it runs a pass at once
/// (what a thread that hands the lane work outside its descriptors needs).
pub struct Waker {
    sock: UdpSocket,
    to: SocketAddr,
    woken: Arc<AtomicBool>,
}

impl Waker {
    /// Wakes the lane, unless a wake is already on its way: a byte to its wake socket
    /// first, then its flag, so a pass never leaves a byte behind a clear flag.
    pub fn wake(&self) {
        ring(&self.sock, self.to, &self.woken, || {});
    }
}

/// The control plane's effects on a running tunnel (`crate::node::run::Plane`), through
/// the shared state: each takes its lock once, and wakes the lanes whose outbox it filled.
impl<E: Entropy + Send + 'static> crate::node::run::Plane for Observer<E> {
    fn send(
        &mut self,
        peer: &[u8; 16],
        ctype: u8,
        body: &[u8],
        now_ms: u64,
    ) -> Result<(), Refused> {
        let mut c = self.core();
        // The node's latest `HEAD`, for the last one a hub sends on a door it erases
        // (control §7, K5P draft 69).
        if ctype == HEAD_CTYPE {
            c.last_head = Some(body.to_vec());
        }
        let r = c.node_send(peer, ctype, body, now_ms);
        c.wake_others(u8::MAX);
        r
    }

    fn admit(
        &mut self,
        peer: &[u8; 16],
        record: &crate::node::PeerRecord,
        suspended: bool,
        data: crate::node::Lease,
        now_ms: u64,
    ) {
        self.node_admit(peer, record, suspended, data, KeyStore::default(), now_ms);
    }

    fn forget(&mut self, peer: &[u8; 16], now_ms: u64) {
        let mut c = self.core();
        c.node_forget(peer, now_ms);
        c.wake_others(u8::MAX);
    }

    fn before_exit(&mut self, now_ms: u64) {
        let d = self.drain_unsent(std::time::Duration::from_millis(HOLD_MS));
        self.core().exit_report(now_ms, &d);
    }

    fn submit_rotation(&mut self, next: &crate::keyfile::NextKeys, now_ms: u64) {
        self.rotation_submitted(next, now_ms);
    }

    fn withdraw_rotation(&mut self, now_ms: u64) {
        self.rotation_withdrawn(now_ms);
    }

    fn apply_rotation(&mut self, epoch: u64, at_start: bool, now_ms: u64) {
        self.rotation_applied(epoch, at_start, now_ms);
    }

    fn own_suites(&mut self, suites: u8, now_ms: u64) {
        let mut c = self.core();
        c.ep.clock(now_ms);
        c.ep.set_suites(suites_of(suites));
        c.ep_dirty = true;
        c.wake_others(u8::MAX);
    }

    fn join_hub(&mut self, suites: u8, now_ms: u64) {
        let mut c = self.core();
        if let Some(principal) = c.join_principal {
            c.ep.clock(now_ms);
            c.ep.join_hub_suites(&principal, suites_of(suites));
            c.ep_dirty = true;
        }
        c.wake_others(u8::MAX);
    }

    fn policy(
        &mut self,
        rules: &[crate::node::Rule],
        members: &[crate::node::PolicyMember],
        now_ms: u64,
    ) {
        let mut c = self.core();
        c.node_policy(rules, members, now_ms);
        c.wake_others(u8::MAX);
    }

    fn roster(&mut self, epoch: u64, head8: [u8; 8]) {
        self.core().ep.set_roster(epoch, head8);
    }

    fn suspended(&mut self, on: bool, now_ms: u64) {
        let mut c = self.core();
        // At the instant the node says it (K5P draft 69): when the suspension ends, this
        // machine's end of each door is erased and a handshake with that hub is owed at
        // once; the endpoint's next deadline is now, so the lanes look at once.
        c.ep.clock(now_ms);
        c.ep.set_suspended(on);
        c.tick_now(now_ms);
        // The lists it sends its hubs are a limited session's while the notice is in
        // force (paths §7.1).
        let (mut sealer, paths, wires) = c.sealer();
        paths.suspended(on, now_ms, &mut sealer, wires);
        c.take_wires(now_ms);
        // Its own `admit` for every member that is not a hub is no while the notice is in
        // force (Control §6.4): the relay's marks of relay draft 14 go (relay draft 16).
        c.relay.suspended = on;
        c.relay_recheck(now_ms);
        c.wake_others(u8::MAX);
    }

    fn invite(&mut self, invite_id: &[u8; 8], join_psk: &k5p::keys::Secret) {
        let mut c = self.core();
        c.invites_ending.remove(invite_id);
        c.ep.add_invite(*invite_id, join_psk.clone());
        c.ep_dirty = true;
    }

    fn invite_over(&mut self, invite_id: &[u8; 8]) {
        let mut c = self.core();
        // Interface v2.6: an invite that is over takes no new join, but its join session,
        // if one is up, stays until it ends (`J_DONE` travels on it). K5P §4.9 (draft
        // 60;, ruled): k5-p is told at once that the invite takes no new join
        // handshake (`end_invite`: an INIT and a CONF on it are dropped) and keeps the
        // session; `remove_join`, which erases the sessions and the principal, waits for
        // the last one's end.
        let mut principal = [0u8; 16];
        principal[..8].copy_from_slice(invite_id);
        if Slot::ALL
            .iter()
            .any(|s| c.ep.session(&principal, *s).is_some())
        {
            if c.ep.end_invite(invite_id) {
                c.node_counts.invites_ended_open += 1;
            }
            c.ep_dirty = true;
            c.invites_ending.insert(*invite_id);
            c.node_counts.invites_held_open += 1;
            return;
        }
        c.invites_ending.remove(invite_id);
        c.ep.remove_join(invite_id);
        c.ep_dirty = true;
    }

    fn join_through(
        &mut self,
        hub_static: &[u8; 32],
        hub_addr: &crate::node::HubAddr,
        invite_id: &[u8; 8],
        join_psk: &k5p::keys::Secret,
        now_ms: u64,
    ) {
        let mut c = self.core();
        c.node_join(hub_static, hub_addr, invite_id, join_psk, now_ms);
        c.wake_others(u8::MAX);
    }

    fn join_over(&mut self, principal: &[u8; 16], now_ms: u64) {
        let mut c = self.core();
        c.node_join_over(principal, now_ms);
        c.wake_others(u8::MAX);
    }

    fn try_as_member(&mut self, hub: &[u8; 16], record: &crate::node::PeerRecord, now_ms: u64) {
        self.node_try_as_member(hub, record, KeyStore::default(), now_ms);
    }

    /// Interface v2.15's `Handshake`: one ordinary start with `peer` (`Endpoint::connect`,
    /// held by K5P §9.1's back-off; never `connect_by_hand`), counted.
    fn handshake(&mut self, peer: &[u8; 16], now_ms: u64) {
        let mut c = self.core();
        c.node_counts.handshakes_asked += 1;
        if c.start(peer, now_ms).is_err() {
            c.node_counts.handshakes_held += 1;
        }
        c.wake_others(u8::MAX);
    }

    /// The restore is done: every admitted hub is connected (A8; members are connected
    /// when data is held for them, as before). Pruning the key file is the daemon's.
    fn ready(&mut self, _network_id: &[u8; 32], admitted: &[[u8; 16]], now_ms: u64) {
        let mut c = self.core();
        c.node_ready = true;
        let hubs: Vec<[u8; 16]> = admitted
            .iter()
            .copied()
            .filter(|p| c.node_hubs.contains(p))
            .collect();
        for p in hubs {
            let _ = c.connect(&p, now_ms);
        }
        c.wake_others(u8::MAX);
    }
}

impl<T: PacketSource + PacketSink, E: Entropy> Dataplane<T, E> {
    /// An [`Observer`] of the part this lane shares with the others.
    pub fn observer(&self) -> Observer<E> {
        Observer {
            core: Arc::clone(&self.core),
        }
    }

    /// A [`Waker`] for this lane.
    pub fn waker(&self) -> io::Result<Waker> {
        // A copy of the one sender: the lane's wake socket takes datagrams from it alone.
        let sock = self.core().waker.try_clone()?;
        Ok(Waker {
            sock,
            to: self.wake.local_addr()?,
            woken: Arc::clone(&self.woken),
        })
    }

    /// The TUN (or its stand-in), shared.
    pub fn tun(&self) -> &T {
        &self.tun
    }
}

impl<T: PacketSource + PacketSink + AsFd, E: Entropy> Dataplane<T, E> {
    /// Runs the loop until `stop` is set, reading `clock` (monotonic milliseconds, on the
    /// same base as the `now_ms` given to [`new`](Self::new)). Between passes with
    /// nothing to do it waits in poll(2) for the TUN, a socket, its wake socket or the
    /// event socket, at most until the next deadline and never more than 100 ms (so
    /// `stop` is seen). While a socket is full (the last send left packets unsent), it
    /// waits for that socket to take more (`POLLOUT`) too, and leaves the TUN out while
    /// a read would find nothing to do (no slot to read into): a pass that only finds
    /// the socket full again is not busy, so the loop never spins on a full socket. A
    /// latency packet read while the socket is full is sealed and put first in the send
    /// order, so it goes first once the socket takes more. Nothing is held for time
    /// alone: the deadline is the protocol's and, only while pacing, the pacer's. `each`
    /// is called on the loop's thread before each wait and at least every 100 ms: to
    /// publish counters, or to make a change. Each lane runs this on a thread of its own.
    pub fn run(
        &mut self,
        stop: &AtomicBool,
        clock: impl Fn() -> u64,
        mut each: impl FnMut(&mut Self),
    ) -> io::Result<()> {
        let wait = self.wait;
        #[cfg(target_os = "macos")]
        if wait.interactive {
            // A refusal leaves the thread in its default class: measured, not fatal.
            let _ = k5net_io::macos::set_thread_qos_interactive();
        }
        #[cfg(target_os = "macos")]
        let mut waiter = if wait.kqueue {
            Some(k5net_io::macos::Waiter::new(self.wait_fds(true).read())?)
        } else {
            None
        };
        // A reopened TUN is a new descriptor: the kqueue is made again for it.
        #[cfg(target_os = "macos")]
        let mut waiter_reopens = self.stats.tun_reopens;
        let spin = std::time::Duration::from_micros(u64::from(wait.spin_us));
        let mut last = clock();
        let mut woke = false;
        while !stop.load(Ordering::Relaxed) {
            let now = clock();
            let mut busy = self.poll(now)?;
            if woke && !busy {
                // A wait that ended for nothing to do: a wake byte may have come after its
                // flag was taken ([`drain_wake`]).
                drain_wake(&self.wake);
                self.stats.idle_wakes += 1;
            }
            woke = false;
            if !busy && !spin.is_zero() {
                let t = Instant::now();
                while t.elapsed() < spin && !stop.load(Ordering::Relaxed) {
                    if self.poll(clock())? {
                        busy = true;
                        break;
                    }
                    std::hint::spin_loop();
                }
            }
            if busy {
                if now.saturating_sub(last) >= 100 {
                    each(self);
                    last = now;
                }
                continue;
            }
            each(self);
            last = now;
            let wait_ms = self
                .next_deadline(now)
                .map_or(100, |t| t.saturating_sub(now).min(100));
            self.stats.waits += 1;
            self.stats.zero_waits += u64::from(wait_ms == 0);
            #[cfg(target_os = "macos")]
            if waiter.is_some() && self.stats.tun_reopens != waiter_reopens {
                waiter = Some(k5net_io::macos::Waiter::new(self.wait_fds(true).read())?);
                waiter_reopens = self.stats.tun_reopens;
            }
            let blocked;
            (woke, blocked) = {
                let fds = self.wait_fds(false);
                let blocked = !fds.write().is_empty();
                // The kqueue waits on the full set for reading only; a wait that leaves
                // the TUN out or asks for a socket's room is a poll(2) of its own.
                #[cfg(target_os = "macos")]
                let woke = match &waiter {
                    Some(w) if fds.tun && !blocked => w.wait(wait_ms as i32)?,
                    _ => wait_ready(fds.read(), fds.write(), wait_ms as i32)?,
                };
                #[cfg(not(target_os = "macos"))]
                let woke = wait_ready(fds.read(), fds.write(), wait_ms as i32)?;
                (woke, blocked)
            };
            self.stats.blocked_waits += u64::from(blocked);
            if woke {
                // Whatever woke the loop, the event socket is read at the next pass.
                self.next_net_read = 0;
            }
        }
        Ok(())
    }

    /// The descriptors the loop waits on: for reading, the TUN (when a readable one gives
    /// a pass something to do, [`tun_wanted`](Self::tun_wanted)), the sockets, the wake
    /// socket and the event socket; for writing, the sockets the last send found full.
    /// With `all`, the TUN always, and nothing for writing: the kqueue's fixed set.
    fn wait_fds(&self, all: bool) -> WaitFds<'_> {
        let wake = self.wake.as_fd();
        let mut fds = WaitFds {
            read: [wake; 5],
            nr: 0,
            write: [wake; 4],
            nw: 0,
            tun: false,
        };
        if all || self.tun_wanted() {
            fds.read[0] = self.tun.as_fd();
            fds.nr = 1;
            fds.tun = true;
        }
        for sock in [self.v4.as_ref(), self.v6.as_ref()].into_iter().flatten() {
            fds.read[fds.nr] = sock.as_fd();
            fds.nr += 1;
        }
        fds.read[fds.nr] = wake;
        fds.nr += 1;
        if let Some(m) = self.monitor.as_ref() {
            fds.read[fds.nr] = m.as_fd();
            fds.nr += 1;
        }
        let (write, _) = write_wait(self.blocked, self.no_buffers, self.last_now);
        if !all && write != 0 && self.tx.unsent() > 0 {
            let socks = [
                self.v4.as_ref(),
                self.v6.as_ref(),
                self.via0.0.as_ref(),
                self.via0.1.as_ref(),
            ];
            for (bit, sock) in socks.into_iter().enumerate() {
                if let Some(sock) = sock.filter(|_| write & (1 << bit) != 0) {
                    fds.write[fds.nw] = sock.as_fd();
                    fds.nw += 1;
                }
            }
        }
        fds
    }
}

/// The descriptors a loop waits on ([`Dataplane::run`]): at most 5 for reading and 4
/// for writing, 8 in all at most in practice (a lane above 0 has no event socket).
struct WaitFds<'a> {
    read: [BorrowedFd<'a>; 5],
    nr: usize,
    write: [BorrowedFd<'a>; 4],
    nw: usize,
    /// The TUN is among those read.
    tun: bool,
}

impl<'a> WaitFds<'a> {
    fn read(&self) -> &[BorrowedFd<'a>] {
        &self.read[..self.nr]
    }
    fn write(&self) -> &[BorrowedFd<'a>] {
        &self.write[..self.nw]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// K5P §8.1 and control §8.1 (P2): `PK_PING` (`0x06`, K5P draft 51) is K5P's own, as
    /// `PK1` to `PK_REQ` are; `INVITE_END` (`0x2C`, control draft 66) is the node's, as
    /// every control-plane frame is. Neither is any other layer's, and the daemon keeps no
    /// list that could leave either out.
    #[test]
    fn every_ctype_goes_to_its_layer() {
        assert_eq!(
            frame_owner(k5p::pairkey::CTYPE_PK_PING),
            FrameOwner::PairKey
        );
        assert_eq!(frame_owner(0x2C), FrameOwner::Node);
        for c in 0x01..=0x06 {
            assert_eq!(frame_owner(c), FrameOwner::PairKey, "{c:#04x}");
        }
        for c in 0x10..=0x2C {
            assert_eq!(frame_owner(c), FrameOwner::Node, "{c:#04x}");
        }
        for c in 0x30..=0x37 {
            assert_eq!(frame_owner(c), FrameOwner::Paths, "{c:#04x}");
        }
        for c in 0x38..=0x3C {
            assert_eq!(frame_owner(c), FrameOwner::Relay, "{c:#04x}");
        }
    }

    #[test]
    fn slots_follow_the_path_ceiling() {
        assert_eq!(slot_for(1232), 2048);
        assert_eq!(slot_for(1472), 2048);
        assert_eq!(slot_for(2048), 2048);
        assert_eq!(slot_for(4000), 4096);
        assert_eq!(slot_for(8944), 9216);
    }

    #[test]
    fn sources_map_both_ways() {
        for a in ["198.18.0.1:51820", "[2001:2::1]:9"] {
            let a: SocketAddr = a.parse().unwrap();
            assert_eq!(addr_of(&source_of(a)), a);
        }
        let s = source_of("198.18.0.1:7".parse().unwrap());
        assert_eq!(&s.addr[..12], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
    }

    #[test]
    fn the_hold_queue_keeps_order_size_and_time() {
        let mut h = Hold::new(64);
        for n in 0..HOLD_PACKETS {
            assert!(h.push(&[n as u8; 16], n as u64, 0));
        }
        assert!(!h.push(&[0; 16], 0, 0), "full at 32");
        assert!(!Hold::new(16).push(&[0; 32], 0, 0), "longer than a slot");
        assert_eq!(h.first_of(0), Some(0));
        assert_eq!(h.packet(0), &[0u8; 16][..]);
        h.remove(0);
        assert_eq!(h.packet(0), &[1u8; 16][..]);
        assert_eq!(h.deadline(), Some(1 + HOLD_MS));
        assert_eq!(h.expire(HOLD_MS + 3), 3, "those held at 1, 2 and 3");
        assert_eq!(h.packet(0), &[4u8; 16][..]);
        assert_eq!(h.expire(10 * HOLD_MS), 28);
        assert!(h.first_of(0).is_none() && h.deadline().is_none() && !h.holds(0));
    }

    /// Each lane's packets come out in the order it held them, whatever another lane
    /// holds between them; a slot let go is used again; the whole stays oldest first.
    #[test]
    fn the_hold_keeps_each_lanes_order() {
        let mut h = Hold::new(64);
        // Lanes 0 and 1 interleaved: lane 0 holds 0, 2, 4, …; lane 1 holds 1, 3, 5, ….
        for n in 0..10u8 {
            assert!(h.push(&[n; 16], u64::from(n), n % 2));
        }
        assert!(h.holds(0) && h.holds(1) && !h.holds(2));
        let mut one = Vec::new();
        while let Some(p) = h.first_of(1) {
            one.push(h.packet(p)[0]);
            h.remove(p);
        }
        assert_eq!(one, [1, 3, 5, 7, 9]);
        assert!(!h.holds(1) && h.holds(0));
        // Lane 1 again, into the slots it let go: behind lane 0's in age.
        for n in 10..13u8 {
            assert!(h.push(&[n; 16], u64::from(n), 1));
        }
        let all: Vec<u8> = (0..h.n).map(|p| h.packet(p)[0]).collect();
        assert_eq!(all, [0, 2, 4, 6, 8, 10, 11, 12], "oldest first");
        assert_eq!(h.deadline(), Some(HOLD_MS));
        assert_eq!(h.expire(HOLD_MS + 4), 3, "those held at 0, 2 and 4");
        assert_eq!(h.first_of(0).map(|p| h.packet(p)[0]), Some(6));
        assert_eq!(h.first_of(1).map(|p| h.packet(p)[0]), Some(10));
        // Full is full whatever the lane.
        for n in 0..(HOLD_PACKETS - h.n) {
            assert!(h.push(&[0; 16], 20, (n % 3) as u8));
        }
        assert!(!h.push(&[0; 16], 20, 5));
    }

    #[test]
    fn addresses_of_both_families() {
        let mut v4 = [0u8; 20];
        v4[0] = 0x45;
        v4[12..16].copy_from_slice(&[198, 18, 0, 1]);
        v4[16..20].copy_from_slice(&[198, 18, 0, 2]);
        assert_eq!(ip_addr(&v4, false), Some("198.18.0.1".parse().unwrap()));
        assert_eq!(ip_addr(&v4, true), Some("198.18.0.2".parse().unwrap()));
        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        v6[39] = 2;
        assert_eq!(ip_addr(&v6, true), Some("::2".parse().unwrap()));
        assert_eq!(ip_addr(&v4[..19], true), None);
        assert_eq!(ip_addr(&[0x50; 40], true), None);
    }

    /// A socket stopped by `ENOBUFS` is not waited on for writing (poll(2) may say it is
    /// writable while its queue is full) but tried again in a millisecond; one stopped by
    /// a full buffer is waited on; with both, both.
    #[test]
    fn enobufs_waits_a_millisecond_not_for_writable() {
        assert_eq!(write_wait(0, 0, 7), (0, None));
        assert_eq!(write_wait(0b01, 0, 7), (0b01, None));
        assert_eq!(write_wait(0b01, 0b01, 7), (0, Some(8)));
        assert_eq!(write_wait(0b11, 0b10, 7), (0b01, Some(8)));
        assert_eq!(
            write_wait(0b01, 0b10, 7),
            (0b01, None),
            "only blocked sockets count"
        );
    }

    /// Whether `sock` has a datagram waiting, within `ms`.
    fn readable(sock: &UdpSocket, ms: i32) -> bool {
        #[cfg(target_os = "linux")]
        let r = k5net_io::linux::wait_readable(&[sock.as_fd()], ms);
        #[cfg(target_os = "macos")]
        let r = k5net_io::macos::wait_readable(&[sock.as_fd()], ms);
        r.expect("poll")
    }

    /// The idle lane's spin, made to happen on purpose: a lane's pass runs between a
    /// wake's byte and its flag (the seam of [`ring`]). Whatever runs in between, once the
    /// wake is done and the lane has made one more pass, no byte is left in its wake
    /// socket, so poll(2) has nothing to return at once on. (With the flag set before the
    /// byte, the pass in between clears the flag and reads nothing; the byte then stays,
    /// readable, with the flag clear, and every later pass leaves it there.)
    #[test]
    fn a_pass_between_a_wakes_byte_and_its_flag_leaves_nothing_to_spin_on() {
        let other = wake_sender().unwrap();
        let lane = wake_socket(other.local_addr().unwrap()).unwrap();
        let to = lane.local_addr().unwrap();
        let woken = AtomicBool::new(false);
        // A pass between the two steps, then one more: nothing left.
        let mut between = 0;
        ring(&other, to, &woken, || {
            take_wake(&woken, &lane);
            between += 1;
        });
        assert_eq!(between, 1, "the seam ran");
        assert!(woken.load(Ordering::Acquire), "the flag is set at the end");
        assert!(readable(&lane, 1000), "the byte is there to read");
        take_wake(&woken, &lane);
        assert!(!readable(&lane, 50), "a byte left: the lane would spin");
        assert!(!woken.load(Ordering::Acquire));
        // A pass after the byte and before the flag is the same case; a pass before the
        // byte finds the flag clear and nothing to read; a wake while one is on its way
        // sends nothing.
        ring(&other, to, &woken, || {});
        ring(&other, to, &woken, || panic!("a second byte"));
        // On macOS a datagram on loopback can reach the socket after `send_to` returned
        // (seen in this test): wait for it, as a lane's wait would.
        assert!(readable(&lane, 1000));
        take_wake(&woken, &lane);
        assert!(!readable(&lane, 50) && !woken.load(Ordering::Acquire));
    }

    /// A byte that reaches the wake socket only after the pass that cleared its flag read
    /// the socket (macOS's loopback can hand a datagram on after `send_to` returned: seen
    /// by the test above before it waited for the byte) is left
    /// there by every later pass ([`take_wake`]): the wait that it ends at once and that
    /// finds nothing to do reads it ([`drain_wake`], the loop's `run`), so it ends one
    /// wait, not every one.
    #[test]
    fn a_late_wake_byte_ends_one_wait_not_every_one() {
        let other = wake_sender().unwrap();
        let lane = wake_socket(other.local_addr().unwrap()).unwrap();
        let to = lane.local_addr().unwrap();
        let woken = AtomicBool::new(false);
        other.send_to(&[1], to).unwrap();
        assert!(readable(&lane, 1000));
        take_wake(&woken, &lane);
        assert!(
            readable(&lane, 0),
            "a pass leaves it: the wait would end at once"
        );
        drain_wake(&lane);
        assert!(!readable(&lane, 50));
    }

    /// A lane's wake socket takes datagrams from the one wake sender only: one from any
    /// other socket on the machine (another process's) is dropped by the kernel, and the
    /// sender's own still arrives.
    #[test]
    fn a_wake_socket_takes_bytes_from_its_sender_alone() {
        let sender = wake_sender().unwrap();
        let lane = wake_socket(sender.local_addr().unwrap()).unwrap();
        let to = lane.local_addr().unwrap();
        let stranger = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // The send itself succeeds (UDP); the kernel drops it at the connected socket.
        let _ = stranger.send_to(&[9; 32], to);
        assert!(
            !readable(&lane, 200),
            "a stranger's datagram reached the wake socket"
        );
        let copy = sender.try_clone().unwrap();
        copy.send_to(&[1], to).unwrap();
        assert!(
            readable(&lane, 1000),
            "the sender's (a copy's) byte did not arrive"
        );
        let mut b = [0u8; 16];
        assert_eq!(
            lane.recv(&mut b).unwrap(),
            1,
            "the byte read is the sender's one byte"
        );
        assert!(!readable(&lane, 50), "nothing else is there");
    }

    #[test]
    fn interface_addresses_that_carry_paths() {
        for (a, ok) in [
            ("198.18.0.1", true),
            ("127.0.0.1", false),
            ("169.254.1.1", false),
            ("2001:2::1", true),
            ("fe80::1", false),
            ("::1", false),
            ("0.0.0.0", false),
        ] {
            assert_eq!(usable_ip(&a.parse().unwrap()), ok, "{a}");
        }
    }
}
