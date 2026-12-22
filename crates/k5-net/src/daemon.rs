//! The daemon: the tunnel brought up and down, its lanes on their threads, and what the
//! control socket and the metrics endpoint see of it.
//!
//! **Up** ([`Daemon::up`]): the host's IP forwarding switches are read (policy §3.3,
//! ruling P5: [`forwarding_verdict`]): if one is on, `up` is refused unless the
//! configuration says `allow-forwarding-host yes`, and then it goes on with an alarm
//! ([`Daemon::forwarding_alarm`]); a switch that can't be read refuses `up`. While the
//! tunnel is up they are read again every [`FORWARDING_EVERY_MS`]
//! ([`Daemon::forwarding_tick`], from the control socket's loop): a change is an alarm,
//! or its end ([`HostForwarding`]), and one log line; the tunnel stays up. The mesh
//! prefixes are checked against the machine's routes
//! (a route that overlaps one refuses `up`, with the route named); the
//! interface is opened (a TUN with a queue per lane on Linux, a utun on macOS), given
//! its MTU and this machine's tunnel addresses (host addresses, /32 and /128), and
//! brought up; the data loop is made, one lane per queue, each with its sockets; the mesh
//! is routed through the interface; the event socket is watched; a handshake is started
//! with each peer; and each lane runs on a thread of its own. A step that fails undoes the
//! ones before it.
//!
//! **Down** ([`Daemon::down`]): the lanes are told to stop and joined, the routes removed,
//! every queue of the interface closed (which removes it), and then each is checked gone:
//! the interface, and every route through it. What is still there is said.
//!
//! **The control plane** ([`Daemon::with_control`]): the node's control thread
//! (`node::run`) runs beside the tunnel for the daemon's whole life. Each `up` attaches
//! the new data loop to it, and it gives the loop its mirror of every `Admit`, the roster
//! position, the invites and `Ready`; each `down` lets the loop go first, so the node is
//! told every session down. The key file's pair keys are pruned at the node's `Ready`,
//! not at start (A6). An alarm that stops the node (A10) keeps the tunnel down: `up` is
//! refused with it, and the socket answers every command with it. `SIGTERM` gives the
//! node its `Shutdown` and waits for what it writes ([`Daemon::shutdown_control`]).
//!
//! **Devices.** [`Device`] is the seam between the daemon and the interface: [`Kernel`]
//! is the real one; a test gives a stand-in whose queues are sockets in memory, for which
//! no route, event socket or clash check applies.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use k5net_io::forwarding::Forwarding;
use k5net_io::{GroConfig, PacketSink, PacketSource, Prefix};
use k5net_traffic::Stats as TrafficStats;
use k5net_traffic::{PacerConfig, PacerStats, ReportLog};

use crate::Peer;
use crate::clock::Clock;
use crate::config::Config;
use crate::dataplane::{Dataplane, Observer, Settings, Waker};
use crate::keyfile::{KeyFile, NodeKey};
use crate::log;
use crate::metrics::LaneSnap;
use crate::node::run::{self as node_run, KeyFileHook, Plane, Port};
use crate::node::{ControlNode, HubAddr, Lease, PeerId, PeerRecord};
use crate::random::OsEntropy;
use crate::tap::{Echo, Tap};

/// An interface, opened: its queues and what is known of it.
pub struct Opened<Q> {
    /// One queue per lane.
    pub queues: Vec<Q>,
    /// Its name.
    pub name: String,
    /// Its interface index, for routes (none for a stand-in).
    pub index: Option<u32>,
    /// What may be coalesced on writes to it.
    pub gro: GroConfig,
    /// The offloads it accepted, as one line.
    pub offloads: String,
}

/// What the daemon opens its interface through.
pub trait Device: Send + 'static {
    /// A queue of the interface.
    type Queue: PacketSource + PacketSink + AsFd + Send + 'static;

    /// Opens the interface with `lanes` queues, sets its MTU and this machine's
    /// addresses from `cfg`, and brings it up.
    fn open(&mut self, cfg: &Config, lanes: usize) -> io::Result<Opened<Self::Queue>>;

    /// True for a real interface: routes go through it, the event socket is watched,
    /// the mesh is checked for clashes, and after `down` it must be gone.
    fn kernel(&self) -> bool;

    /// True if an interface of this name exists now.
    fn exists(&self, name: &str) -> bool;

    /// The host's IP forwarding switches behind this interface (policy §3.3), read and
    /// never set; `None` where there is no host to forward (a stand-in interface, the
    /// default). The real interface reads the host's
    /// (`k5net_io::linux::ip_forwarding`, `k5net_io::macos::ip_forwarding`).
    fn forwarding(&self) -> io::Result<Option<Forwarding>> {
        Ok(None)
    }

    /// Gives queue `q` what makes a fresh interface like it, for when its read side has
    /// ended (`PacketSource::reopen`, the data loop's `tun-reopened`): the same MTU and
    /// addresses from `cfg`, up, and `routes` through it again. Nothing by default (a
    /// device that can't be reopened); on macOS a new utun, through the root helper when
    /// the daemon split (its existing `Open` and `AddRoute`, nothing more). The fresh
    /// interface's name and index go to `now` (the live view's, [`Live::refresh`]).
    fn arm_reopen(
        &self,
        _q: &mut Self::Queue,
        _cfg: &Config,
        _routes: &[Prefix],
        _now: Arc<Mutex<Option<(String, u32)>>>,
    ) {
    }
}

/// How often the host's forwarding switches are read again while the tunnel is up
/// (policy §3.3): a switch turned on after `up` is seen within this.
pub const FORWARDING_EVERY_MS: u64 = 30_000;

/// The alarm of a forwarding host the configuration allows: `on`, the switches that are on.
fn allowed_alarm(on: &str) -> String {
    format!(
        "this host forwards IP packets ({on} on): a packet that arrives on the tunnel may be \
         sent on to another interface, which the access rules don't check (policy §3.3). \
         Allowed by `allow-forwarding-host yes`"
    )
}

/// The host's forwarding switches as the daemon last read them (policy §3.3): at `up`,
/// and every [`FORWARDING_EVERY_MS`] while the tunnel is up. Each but `Off` is an alarm,
/// in `status` and `doctor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostForwarding {
    /// Off, or no host to forward (a stand-in interface).
    Off,
    /// On, and `allow-forwarding-host yes`: this alarm, a warning.
    Allowed(String),
    /// Switched on while the tunnel was up, and not allowed: this alarm, a failure. The
    /// tunnel stays up: §3.1 drops every packet not addressed to this machine itself.
    NotAllowed(String),
    /// Unreadable while the tunnel is up: this alarm, a failure (`up` refuses it).
    Unreadable(String),
}

impl HostForwarding {
    /// The alarm, if there is one.
    pub fn alarm(&self) -> Option<&str> {
        match self {
            HostForwarding::Off => None,
            HostForwarding::Allowed(a)
            | HostForwarding::NotAllowed(a)
            | HostForwarding::Unreadable(a) => Some(a),
        }
    }

    /// True for an alarm that is a failure (not allowed, or unknown).
    pub fn fails(&self) -> bool {
        matches!(
            self,
            HostForwarding::NotAllowed(_) | HostForwarding::Unreadable(_)
        )
    }

    /// The same state, for the log (one line on each change, never one per look):
    /// unreadable is the same whatever the error said.
    fn same_as(&self, o: &HostForwarding) -> bool {
        match (self, o) {
            (HostForwarding::Unreadable(_), HostForwarding::Unreadable(_)) => true,
            (a, b) => a == b,
        }
    }

    /// Its line in the log: an alarm raised, or the alarm's end.
    fn log(&self) {
        match self {
            HostForwarding::Off => log::info("host-forwarding-off", &[]),
            HostForwarding::Allowed(a) => log::warn("host-forwards", &[("alarm", a)]),
            HostForwarding::NotAllowed(a) => {
                log::warn("host-forwards-not-allowed", &[("alarm", a)]);
            }
            HostForwarding::Unreadable(a) => {
                log::warn("host-forwarding-unreadable", &[("alarm", a)]);
            }
        }
    }
}

/// What a look at the switches while the tunnel is up finds (policy §3.3), `allow` being
/// `allow-forwarding-host`. Unlike `up` ([`forwarding_verdict`]) it refuses nothing: the
/// tunnel stays up, and §3.1 drops every packet not addressed to this machine itself.
pub fn forwarding_live(read: io::Result<Option<Forwarding>>, allow: bool) -> HostForwarding {
    let linux = cfg!(target_os = "linux");
    match read {
        Ok(None) => HostForwarding::Off,
        Ok(Some(f)) if !f.any() => HostForwarding::Off,
        Ok(Some(f)) if allow => {
            HostForwarding::Allowed(allowed_alarm(&f.named(linux).join(" and ")))
        }
        Ok(Some(f)) => HostForwarding::NotAllowed(format!(
            "this host forwards IP packets ({} on), switched on while the tunnel was up: a \
             packet that arrives on the tunnel could be sent on to another interface (policy \
             §3.3). The tunnel stays up: the access rules drop every packet not addressed to \
             this machine itself (policy §3.1). Turn forwarding off, or, if this host must \
             forward, set `allow-forwarding-host yes` in the configuration",
            f.named(linux).join(" and ")
        )),
        Err(e) => HostForwarding::Unreadable(format!(
            "reading the host's IP forwarding switches while the tunnel is up: {e}. Whether \
             the host forwards is not known (policy §3.3); the tunnel stays up, and the access \
             rules drop every packet not addressed to this machine itself (policy §3.1)"
        )),
    }
}

/// What `up` does about the host's forwarding switches (`spec/k5net-policy-v1.md` §3.3:
/// nothing that arrives on the tunnel may be forwarded to another interface, and the
/// tunnel is refused where that can't be made so; the authors' ruling P5:
/// no packet-filter change, the switches are read at `up`,
/// and a host that forwards raises an alarm and is refused unless the configuration says
/// `allow-forwarding-host yes`).
///
/// `Ok(None)`: go on. `Ok(Some(alarm))`: go on, with this alarm (a forwarding host,
/// allowed). `Err(why)`: refuse `up` (a forwarding host not allowed, or switches that
/// could not be read: §3.3's "can't").
pub fn forwarding_verdict(
    read: io::Result<Option<Forwarding>>,
    allow: bool,
) -> Result<Option<String>, String> {
    let linux = cfg!(target_os = "linux");
    match read {
        Ok(None) => Ok(None),
        Ok(Some(f)) if !f.any() => Ok(None),
        Ok(Some(f)) => {
            let on = f.named(linux).join(" and ");
            if allow {
                Ok(Some(allowed_alarm(&on)))
            } else {
                Err(format!(
                    "this host forwards IP packets ({on} on), so a packet that arrives on \
                     the tunnel could be sent on to another interface (policy §3.3). Turn \
                     forwarding off, or, if this host must forward, set \
                     `allow-forwarding-host yes` in the configuration"
                ))
            }
        }
        Err(e) => Err(format!(
            "reading the host's IP forwarding switches: {e}. The tunnel stays down: it \
             comes up only where forwarding is known to be off or is allowed (policy §3.3)"
        )),
    }
}

/// The real interface: a TUN (Linux) or a utun (macOS).
pub struct Kernel;

#[cfg(target_os = "linux")]
impl Device for Kernel {
    type Queue = k5net_io::linux::TunQueue;

    fn open(&mut self, cfg: &Config, lanes: usize) -> io::Result<Opened<Self::Queue>> {
        use k5net_io::linux::{Offloads, Tun};
        let tun = Tun::open(&cfg.interface, lanes, Offloads::FULL)?;
        tun.set_mtu(cfg.mtu)?;
        if let Some(a) = cfg.ipv4() {
            tun.set_ipv4(a, 32)?;
        }
        if let Some(a) = cfg.ipv6() {
            tun.set_ipv6(a, 128)?;
        }
        tun.set_up()?;
        if let Some(q) = cfg.tun_queue {
            tun.set_tx_queue_len(q)?;
        }
        if let Some(d) = cfg.tun_qdisc {
            let kind = match d {
                crate::config::TunQdisc::FqCodel => k5net_io::linux::Qdisc::FqCodel,
                crate::config::TunQdisc::Cake => k5net_io::linux::Qdisc::Cake,
                crate::config::TunQdisc::PfifoFast => k5net_io::linux::Qdisc::PfifoFast,
            };
            tun.set_qdisc(kind)
                .map_err(|e| io::Error::other(format!("putting {d} at the TUN's root: {e:?}")))?;
        }
        let index = tun.index()?;
        let offloads = tun.offloads();
        Ok(Opened {
            name: tun.name().to_string(),
            index: Some(index),
            gro: tun.gro(),
            offloads: format!(
                "csum {} tso4 {} tso6 {} uso {}",
                offloads.csum, offloads.tso4, offloads.tso6, offloads.uso
            ),
            queues: tun.into_queues(),
        })
    }

    fn kernel(&self) -> bool {
        true
    }

    fn exists(&self, name: &str) -> bool {
        k5net_io::linux::link_index(name).is_ok()
    }

    fn forwarding(&self) -> io::Result<Option<Forwarding>> {
        k5net_io::linux::ip_forwarding().map(Some)
    }
}

#[cfg(target_os = "macos")]
impl Device for Kernel {
    type Queue = k5net_io::macos::Utun;

    fn open(&mut self, cfg: &Config, lanes: usize) -> io::Result<Opened<Self::Queue>> {
        use k5net_io::macos::Utun;
        if lanes > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "on macOS a utun is one queue, so `lanes` must be 1: \
                 set `lanes 1` in the configuration",
            ));
        }
        // Split (`privileges::split`): the root helper makes and sets up the utun and
        // hands it over. Else this process, as root.
        let u = if let Some(h) = crate::helper::installed() {
            let fd = h
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .open(cfg.mtu, cfg.ipv4(), cfg.ipv6())?;
            Utun::from_fd(fd)?
        } else {
            let u = Utun::open()?;
            u.set_mtu(cfg.mtu)?;
            if let Some(a) = cfg.ipv4() {
                u.set_ipv4(a, 32)?;
            }
            if let Some(a) = cfg.ipv6() {
                u.set_ipv6(a, 128)?;
            }
            u.set_up()?;
            u
        };
        let index = u.index()?;
        Ok(Opened {
            name: u.name().to_string(),
            index: Some(index),
            gro: u.gro(),
            offloads: "none (a utun takes one packet at a time)".into(),
            queues: vec![u],
        })
    }

    fn kernel(&self) -> bool {
        true
    }

    fn exists(&self, name: &str) -> bool {
        k5net_io::macos::if_index(name).is_ok()
    }

    fn forwarding(&self) -> io::Result<Option<Forwarding>> {
        k5net_io::macos::ip_forwarding().map(Some)
    }

    fn arm_reopen(
        &self,
        q: &mut Self::Queue,
        cfg: &Config,
        routes: &[Prefix],
        now: Arc<Mutex<Option<(String, u32)>>>,
    ) {
        use k5net_io::macos::Utun;
        let (mtu, v4, v6) = (cfg.mtu, cfg.ipv4(), cfg.ipv6());
        let routes = routes.to_vec();
        q.set_reopener(Box::new(move || {
            // As `open` makes it: through the root helper if the daemon split.
            let u = if let Some(h) = crate::helper::installed() {
                let fd = h
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .open(mtu, v4, v6)?;
                Utun::from_fd(fd)?
            } else {
                let u = Utun::open()?;
                u.set_mtu(mtu)?;
                if let Some(a) = v4 {
                    u.set_ipv4(a, 32)?;
                }
                if let Some(a) = v6 {
                    u.set_ipv6(a, 128)?;
                }
                u.set_up()?;
                u
            };
            let index = u.index()?;
            for p in &routes {
                match add_route(p, index) {
                    Ok(()) | Err(k5net_io::RouteError::Exists) => {}
                    Err(e) => {
                        return Err(io::Error::other(format!(
                            "routing {p} through {}: {e:?}",
                            u.name()
                        )));
                    }
                }
            }
            *now.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some((u.name().to_string(), index));
            Ok(u.into_fd())
        }));
    }
}

/// No interface at all (`tunnel off`, the signer's machine only): the data loop's queue
/// is one end of a socket pair in memory that nothing ever writes to, and what the loop
/// would write to the tunnel is dropped. No TUN or utun is opened, no address is set and
/// no route is added, so nothing here needs a capability or root. The signer's machine
/// has sessions with the hubs only, and they carry no IP packet (policy §2, §3), so
/// nothing is lost: its control frames go over the UDP sockets as always.
#[derive(Default)]
pub struct NoTunnel {
    /// The other ends of the queues' pairs, kept open while the queues are.
    ends: Vec<std::os::unix::net::UnixDatagram>,
}

/// A queue of [`NoTunnel`]: never readable, and a sink that drops.
pub struct NoQueue(std::os::unix::net::UnixDatagram);

impl k5net_io::PacketSource for NoQueue {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf)
    }
}

impl k5net_io::PacketSink for NoQueue {
    fn write_packet(&mut self, parts: &[io::IoSlice<'_>]) -> io::Result<usize> {
        Ok(parts.iter().map(|p| p.len()).sum())
    }
}

impl AsFd for NoQueue {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Device for NoTunnel {
    type Queue = NoQueue;

    fn open(&mut self, _cfg: &Config, lanes: usize) -> io::Result<Opened<NoQueue>> {
        let mut queues = Vec::new();
        self.ends.clear();
        for _ in 0..lanes {
            let (q, end) = std::os::unix::net::UnixDatagram::pair()?;
            q.set_nonblocking(true)?;
            queues.push(NoQueue(q));
            self.ends.push(end);
        }
        Ok(Opened {
            queues,
            name: "none".into(),
            index: None,
            gro: GroConfig::OFF,
            offloads: "none (`tunnel off`: no interface)".into(),
        })
    }

    fn kernel(&self) -> bool {
        false
    }

    fn exists(&self, _name: &str) -> bool {
        false
    }
}

/// Adds a route through the tunnel (the platform's form).
#[cfg(target_os = "linux")]
pub fn add_route(p: &Prefix, index: u32) -> Result<(), k5net_io::RouteError> {
    k5net_io::linux::route::add_route(p, index)
}

/// Adds a route through the tunnel (the platform's form): through the root helper if
/// the daemon split.
#[cfg(target_os = "macos")]
pub fn add_route(p: &Prefix, index: u32) -> Result<(), k5net_io::RouteError> {
    if let Some(h) = crate::helper::installed() {
        return h
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .route(true, p, index);
    }
    k5net_io::macos::route::add_route(p, index, k5net_io::macos::route::RouteForm::Link)
}

/// Removes a route through the tunnel.
#[cfg(target_os = "linux")]
pub fn delete_route(p: &Prefix, index: u32) -> Result<(), k5net_io::RouteError> {
    k5net_io::linux::route::delete_route(p, index)
}

/// Removes a route through the tunnel: through the root helper if the daemon split.
#[cfg(target_os = "macos")]
pub fn delete_route(p: &Prefix, index: u32) -> Result<(), k5net_io::RouteError> {
    if let Some(h) = crate::helper::installed() {
        return h
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .route(false, p, index);
    }
    k5net_io::macos::route::delete_route(p, index, k5net_io::macos::route::RouteForm::Link)
}

/// The machine's routes that overlap `p`, not counting `tunnel`'s own, nor
/// the host routes the kernel keeps for `own`, the tunnel's own addresses (a local route
/// on macOS's `lo0`, Linux's table 255).
#[cfg(target_os = "linux")]
pub fn clashes(
    p: &Prefix,
    tunnel: Option<u32>,
    own: &[IpAddr],
) -> Result<Vec<k5net_io::Route>, k5net_io::RouteError> {
    k5net_io::linux::route::clashes_for(p, tunnel, own)
}

/// The machine's routes that overlap `p`, not counting `tunnel`'s own, nor
/// the host routes the kernel keeps for `own` (as on Linux).
#[cfg(target_os = "macos")]
pub fn clashes(
    p: &Prefix,
    tunnel: Option<u32>,
    own: &[IpAddr],
) -> Result<Vec<k5net_io::Route>, k5net_io::RouteError> {
    k5net_io::macos::route::clashes_for(p, tunnel, own)
}

/// Every route of the machine.
#[cfg(target_os = "linux")]
pub fn route_table() -> Result<Vec<k5net_io::Route>, k5net_io::RouteError> {
    k5net_io::linux::route::table()
}

/// Every route of the machine.
#[cfg(target_os = "macos")]
pub fn route_table() -> Result<Vec<k5net_io::Route>, k5net_io::RouteError> {
    k5net_io::macos::route::table()
}

/// A peer's sender on lane 0, as `status` shows it.
#[derive(Clone, Debug)]
pub struct TrafficView {
    /// The peer.
    pub peer: [u8; 16],
    /// Packets waiting: latency, bulk.
    pub queued: (usize, usize),
    /// The pacer is on.
    pub pacing: bool,
    /// Its rate, bytes a second, while on.
    pub rate: Option<u64>,
    /// The loss the last report showed, parts per million.
    pub loss_ppm: Option<u64>,
    /// The sender's counters.
    pub stats: TrafficStats,
    /// The pacer's settings.
    pub pacer: PacerConfig,
    /// What the evidence says, pacing enabled or not.
    pub evidence_on: bool,
    /// The pacer's counters.
    pub pacer_stats: PacerStats,
    /// The last reports the pacer took, oldest first.
    pub log: Vec<ReportLog>,
}

/// A request to lane 0 for what only its thread holds: each peer's sender; and new
/// pacer settings for every lane.
#[derive(Default)]
pub struct Detail {
    want: AtomicBool,
    got: Mutex<Option<Vec<TrafficView>>>,
    /// The pacer settings asked for, with a number that each lane compares with the last
    /// it applied.
    pacing: Mutex<(u64, Option<PacerConfig>)>,
}

/// What another thread sees of the running tunnel.
#[derive(Clone)]
pub struct Live {
    /// The shared part of the data loop.
    pub observer: Observer<OsEntropy>,
    /// Each lane's last published counters.
    pub lanes: Vec<Arc<Mutex<LaneSnap>>>,
    /// The interface.
    pub name: String,
    /// Its index.
    pub index: Option<u32>,
    /// Its offloads.
    pub offloads: String,
    /// The routes put through it.
    pub routes: Vec<Prefix>,
    /// When the tunnel came up.
    pub up_at: Instant,
    /// The ping echo.
    pub echo: Arc<Echo>,
    /// Wakes lane 0.
    pub wake0: Arc<Waker>,
    /// Lane 0's senders, on request.
    pub detail: Arc<Detail>,
    /// The daemon's clock (the process's continuous clock).
    pub clock: Clock,
    /// The interface's name and index after a reopen of its device (the data loop's
    /// `tun-reopened`), written by the reopener; `None` until one. [`Daemon::live`] gives
    /// them as `name` and `index`.
    pub reopened: Arc<Mutex<Option<(String, u32)>>>,
}

impl Live {
    /// `name` and `index` made the interface's now, after a reopen of its device.
    pub fn refresh(&mut self) {
        let now = self
            .reopened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some((name, index)) = now {
            self.name = name;
            self.index = Some(index);
        }
    }

    /// The daemon's clock now, in milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Each lane's last published counters.
    pub fn lane_snaps(&self) -> Vec<LaneSnap> {
        self.lanes
            .iter()
            .map(|l| *l.lock().unwrap_or_else(PoisonError::into_inner))
            .collect()
    }

    /// Each peer's sender on lane 0, asked of lane 0's thread (at most `wait`).
    pub fn traffic(&self, wait: Duration) -> Option<Vec<TrafficView>> {
        *self
            .detail
            .got
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.detail.want.store(true, Ordering::Release);
        self.wake0.wake();
        let t0 = Instant::now();
        while t0.elapsed() < wait {
            if let Some(v) = self
                .detail
                .got
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                return Some(v);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        None
    }

    /// The pacer's setting now: the last `dev-pacing` asked for, else the one the tunnel
    /// started with (by default pacing on the evidence, by counter).
    pub fn pacing(&self) -> PacerConfig {
        let p = *self
            .detail
            .pacing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        p.1.unwrap_or_else(|| self.observer.settings().traffic.pacer)
    }

    /// New pacer settings for every lane's senders (for measurement only: the command
    /// `dev-pacing`). Each lane takes them before its next wait, within 100 ms.
    pub fn set_pacing(&self, cfg: PacerConfig) {
        let mut p = self
            .detail
            .pacing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *p = (p.0 + 1, Some(cfg));
    }
}

type Lane<D> = Dataplane<Tap<<D as Device>::Queue>, OsEntropy>;

struct Running<D: Device> {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<(Lane<D>, io::Result<()>)>>,
    live: Live,
}

/// The daemon: its configuration, its key file, its peers, and the tunnel when it is up.
pub struct Daemon<D: Device> {
    cfg: Config,
    /// The machine's key and the pair keys stored for its peers, as the key file holds
    /// them: the lanes write each change of a peer's stored keys there
    /// (`keyfile::KeyFile::set_pair`), and an `up` starts from what it holds.
    keys: Arc<Mutex<KeyFile>>,
    peer_id: [u8; 16],
    peers: Vec<Peer>,
    device: D,
    clock: Clock,
    running: Option<Running<D>>,
    /// What the metrics endpoint reads: the tunnel's live view while it is up.
    shared: Arc<Mutex<Option<Live>>>,
    /// The control plane's thread, when the daemon has a node.
    control: Option<node_run::Handle>,
    /// The host's forwarding switches as `up` and the looks since read them (policy §3.3).
    forwarding: HostForwarding,
    /// When the next look at them is due, on the daemon's clock, while the tunnel is up.
    forwarding_due_ms: Option<u64>,
}

/// Seconds since the Unix epoch, by the wall clock (a hint's age must outlive a restart,
/// which the monotonic clock does not); 0 if the clock is before it.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A hint as the key file keeps it, written at `now` (seconds since the Unix epoch): the
/// path manager writes one when lane 0's direct path becomes Validated and again when it
/// stops being so, so its age counts from the last moment it was Validated (paths §9).
pub fn stored_hint(h: &k5net_path::Hint, now: u64) -> crate::keyfile::StoredHint {
    crate::keyfile::StoredHint {
        ip: h.addr.ip,
        port: h.addr.port,
        kind: h.kind.byte(),
        written: now,
    }
}

/// The hint the key file kept, for the path manager, with its age at `now` in
/// milliseconds; the path manager itself uses it only while that is under 30 days, and
/// treats it as a hint and nothing more (§9). One written later than `now` (the wall
/// clock was set back) is as new. `None` for a kind the path rules don't know.
pub fn kept_hint(h: crate::keyfile::StoredHint, now: u64) -> Option<(k5net_path::Hint, u64)> {
    let kind = k5net_path::wire::CandKind::from_byte(h.kind)?;
    Some((
        k5net_path::Hint {
            addr: k5net_path::addr::Addr {
                ip: h.ip,
                port: h.port,
            },
            kind,
        },
        now.saturating_sub(h.written).saturating_mul(1_000),
    ))
}

/// The daemon's key-file hook for a node loop (`node::run::Settings::keys`): the one
/// [`Daemon`] gives its own loop, for a loop a test runs over a key file of its own.
/// `keep`: peers whose pair keys stay whatever the roster says (static peers).
pub fn key_file_hook(
    keys: Arc<Mutex<KeyFile>>,
    keep: Vec<[u8; 16]>,
) -> Arc<dyn node_run::KeyFileHook> {
    Arc::new(KeyKeeper { keys, keep })
}

/// The key file's part in the node's `Ready`, `Admit` and `Forget` (A6): the pair keys
/// kept are those of the admitted peers and the static ones. A `Forget`'s removal is
/// final: the key file refuses the peer's keys until it is admitted again
/// ([`KeyFile::forget`]), so a lane that took them before the `Forget` can't write them
/// back ([`publish`]).
struct KeyKeeper {
    keys: Arc<Mutex<KeyFile>>,
    keep: Vec<[u8; 16]>,
}

impl KeyFileHook for KeyKeeper {
    fn ready(&self, admitted: &[PeerId]) {
        let mut roster: Vec<[u8; 16]> = admitted.to_vec();
        roster.extend_from_slice(&self.keep);
        let mut k = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        for p in admitted {
            k.admit(p);
        }
        match k.keep_only(&roster) {
            Ok(true) => log::info(
                "key-file-rewritten",
                &[
                    ("why", &"the restored roster: pair keys of a peer not in it"),
                    ("peers_with_pair_keys", &k.key().pairs.len()),
                ],
            ),
            Ok(false) => {}
            Err(e) => log::warn(
                "key-file-rewrite-failed",
                &[("why", &e.to_string()), ("kept", &"the old file")],
            ),
        }
    }

    fn admit(&self, peer: &PeerId) {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(peer);
    }

    fn begin_rotation(&self) -> io::Result<([u8; 32], Box<[u8; k5p_crypto::KEM_EK_LEN]>)> {
        let p = k5p_crypto::Selected::at_start_up().provider;
        let mut k = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        k.begin_rotation()?;
        let next = k
            .key()
            .next
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        Ok((next.static_public(&p), Box::new(next.kem(&p).ek)))
    }

    fn withdraw_rotation(&self) -> io::Result<bool> {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .withdraw_rotation()
    }

    fn promote(&self, s: &[u8; 32]) -> io::Result<node_run::Promoted> {
        let p = k5p_crypto::Selected::at_start_up().provider;
        let mut k = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        if k.promote(&p, s)? {
            return Ok(node_run::Promoted::Now);
        }
        Ok(if k.key().static_public(&p) == *s {
            node_run::Promoted::Already
        } else {
            node_run::Promoted::NotHeld
        })
    }

    fn replace_identity(&self, peer_id: PeerId) -> io::Result<()> {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace_identity(peer_id)
    }

    fn next_keys(&self) -> Option<crate::keyfile::NextKeys> {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .key()
            .next
            .clone()
    }

    fn rotation_pending(&self) -> bool {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .key()
            .next
            .is_some()
    }

    fn forget(&self, peer: &PeerId) {
        if self.keep.contains(peer) {
            return;
        }
        let mut k = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(e) = k.forget(*peer) {
            log::warn(
                "key-file-rewrite-failed",
                &[("why", &e.to_string()), ("kept", &"the old file")],
            );
        }
    }
}

/// The node's effects on a running tunnel: the data loop's [`Plane`], with the pair keys
/// a roster peer new to the loop starts from read from the key file.
struct DaemonPlane {
    observer: Observer<OsEntropy>,
    keys: Arc<Mutex<KeyFile>>,
    p: k5p_crypto::Selected,
}

impl Plane for DaemonPlane {
    fn send(
        &mut self,
        peer: &PeerId,
        ctype: u8,
        body: &[u8],
        now_ms: u64,
    ) -> Result<(), k5p::endpoint::Refused> {
        self.observer.send(peer, ctype, body, now_ms)
    }

    fn admit(
        &mut self,
        peer: &PeerId,
        record: &PeerRecord,
        suspended: bool,
        data: Lease,
        now_ms: u64,
    ) {
        let (stored, hint) = if self.observer.has_peer(peer) {
            (k5p::exchange::KeyStore::default(), None)
        } else {
            let k = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            (
                crate::dataplane::stored_of(&self.p, k.key(), peer),
                k.key().hint(peer).and_then(|h| kept_hint(h, unix_now())),
            )
        };
        self.observer
            .node_admit_hinted(peer, record, suspended, data, stored, hint, now_ms);
    }

    fn forget(&mut self, peer: &PeerId, now_ms: u64) {
        self.observer.forget(peer, now_ms);
    }

    fn before_exit(&mut self, now_ms: u64) {
        self.observer.before_exit(now_ms);
    }

    fn policy(
        &mut self,
        rules: &[crate::node::Rule],
        members: &[crate::node::PolicyMember],
        now_ms: u64,
    ) {
        self.observer.policy(rules, members, now_ms);
    }

    fn roster(&mut self, epoch: u64, head8: [u8; 8]) {
        self.observer.roster(epoch, head8);
    }

    fn suspended(&mut self, on: bool, now_ms: u64) {
        self.observer.suspended(on, now_ms);
    }

    fn invite(&mut self, invite_id: &[u8; 8], join_psk: &k5p::keys::Secret) {
        self.observer.invite(invite_id, join_psk);
    }

    fn invite_over(&mut self, invite_id: &[u8; 8]) {
        self.observer.invite_over(invite_id);
    }

    fn ready(&mut self, network_id: &[u8; 32], admitted: &[PeerId], now_ms: u64) {
        self.observer.ready(network_id, admitted, now_ms);
    }

    fn join_through(
        &mut self,
        hub_static: &[u8; 32],
        hub_addr: &HubAddr,
        invite_id: &[u8; 8],
        join_psk: &k5p::keys::Secret,
        now_ms: u64,
    ) {
        self.observer
            .join_through(hub_static, hub_addr, invite_id, join_psk, now_ms);
    }

    fn join_over(&mut self, principal: &PeerId, now_ms: u64) {
        self.observer.join_over(principal, now_ms);
    }

    fn handshake(&mut self, peer: &PeerId, now_ms: u64) {
        self.observer.handshake(peer, now_ms);
    }

    fn own_suites(&mut self, suites: u8, now_ms: u64) {
        self.observer.own_suites(suites, now_ms);
    }

    fn submit_rotation(&mut self, next: &crate::keyfile::NextKeys, now_ms: u64) {
        self.observer.rotation_submitted(next, now_ms);
    }

    fn withdraw_rotation(&mut self, now_ms: u64) {
        self.observer.rotation_withdrawn(now_ms);
    }

    fn apply_rotation(&mut self, epoch: u64, at_start: bool, now_ms: u64) {
        self.observer.rotation_applied(epoch, at_start, now_ms);
    }

    fn join_hub(&mut self, suites: u8, now_ms: u64) {
        self.observer.join_hub(suites, now_ms);
    }

    fn try_as_member(&mut self, hub: &PeerId, record: &PeerRecord, now_ms: u64) {
        let stored = if self.observer.has_peer(hub) {
            k5p::exchange::KeyStore::default()
        } else {
            let k = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            crate::dataplane::stored_of(&self.p, k.key(), hub)
        };
        self.observer
            .node_try_as_member(hub, record, stored, now_ms);
    }
}

/// The public parts of this machine's own keys (interface v2.12): the device key's public
/// half from `device-key` in `sign_dir`, the key file's `S` and `ekS`, and the suites
/// this machine writes ([`crate::node::suites_written`]: 3 with hardware AES, 2 without).
/// Where the machines' names go (the configuration's `names`): `None` for
/// `off`; the hosts file itself, the block file for the Linux oneshot, or the macOS root
/// helper. With no `names` line, the platform's default (`config::Names::default_for`),
/// the helper when one is installed (a daemon split by `--user`).
fn names_sink(cfg: &Config) -> Option<Arc<dyn crate::names::Sink>> {
    #[cfg(target_os = "macos")]
    let split = crate::helper::installed().is_some();
    #[cfg(not(target_os = "macos"))]
    let split = false;
    let names = cfg
        .names
        .clone()
        .unwrap_or_else(|| crate::config::Names::default_for(cfg.tunnel, split));
    match names {
        crate::config::Names::Off => None,
        crate::config::Names::Hosts(path) => Some(Arc::new(crate::names::HostsSink {
            path,
            mesh: cfg.mesh.clone(),
        })),
        crate::config::Names::Block(path) => Some(Arc::new(crate::names::BlockSink { path })),
        crate::config::Names::Helper => helper_names(),
    }
}

/// The macOS root helper as the names' writer; elsewhere (or with no helper installed)
/// none, and the log says why.
fn helper_names() -> Option<Arc<dyn crate::names::Sink>> {
    #[cfg(target_os = "macos")]
    if crate::helper::installed().is_some() {
        return Some(Arc::new(HelperNames));
    }
    log::warn(
        "names-off",
        &[(
            "why",
            &"`names helper` with no root helper (a daemon not split by --user)",
        )],
    );
    None
}

/// The macOS root helper, which judges the block and puts it in `/etc/hosts`.
#[cfg(target_os = "macos")]
struct HelperNames;

#[cfg(target_os = "macos")]
impl crate::names::Sink for HelperNames {
    fn put(&self, block: &str) -> Result<(), String> {
        let h = crate::helper::installed().ok_or("no root helper")?;
        h.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hosts(block)
    }
}

fn own_record<P: k5p_crypto::Provider>(
    p: &P,
    sign_dir: &std::path::Path,
    keys: &Mutex<KeyFile>,
) -> io::Result<crate::node::OwnRecord> {
    let public = node_run::signing_public(p, sign_dir, crate::node::KeyKind::Device)?;
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "a device key's public half");
    let ed: [u8; 32] = public
        .get(..32)
        .ok_or_else(bad)?
        .try_into()
        .map_err(|_| bad())?;
    let mldsa: Box<[u8; 1952]> = public
        .get(32..)
        .ok_or_else(bad)?
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .map_err(|_| bad())?;
    let k = keys.lock().unwrap_or_else(PoisonError::into_inner);
    let key = k.key();
    Ok(crate::node::OwnRecord {
        device: k5control::state::HybridPublic { ed, mldsa },
        s: key.static_public(p),
        ek_s: Box::new(key.kem(p).ek),
        suites: crate::node::suites_written(),
    })
}

/// What `down` found after it took the tunnel down.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DownReport {
    /// The interface that was closed.
    pub interface: String,
    /// The lanes stopped.
    pub lanes: usize,
    /// Routes removed.
    pub routes_removed: Vec<Prefix>,
    /// What is still there that should not be: an interface, a route, a lane that ended
    /// with an error. Empty when all is gone.
    pub left: Vec<String>,
}

impl<D: Device> Daemon<D> {
    /// A daemon for `cfg`, with the machine's key (as read from the key file in its state
    /// directory, pair keys and all) and its peers, opening its interface through
    /// `device`. Nothing is opened until [`up`](Self::up).
    ///
    /// The key file is rewritten here at once if it holds pair keys of a peer that is no
    /// longer in `peers` (erased when the pair is removed),
    /// or if it is version 1. A failure to write is logged, and the old file stays.
    pub fn new(cfg: Config, key: NodeKey, peers: Vec<Peer>, device: D) -> Daemon<D> {
        let d = Daemon::bare(cfg, key, peers, device);
        let roster: Vec<[u8; 16]> = d.peers.iter().map(|p| p.id).collect();
        let mut keys = d.keys.lock().unwrap_or_else(PoisonError::into_inner);
        match keys.keep_only(&roster) {
            Ok(true) => log::info(
                "key-file-rewritten",
                &[
                    (
                        "why",
                        &"a version 1 file, or pair keys of a peer no longer listed",
                    ),
                    ("peers_with_pair_keys", &keys.key().pairs.len()),
                ],
            ),
            Ok(false) => {}
            Err(e) => log::warn(
                "key-file-rewrite-failed",
                &[("why", &e.to_string()), ("kept", &"the old file")],
            ),
        }
        drop(keys);
        d
    }

    /// A daemon with a control plane: `node` on its thread (`node::run::spawn`) over the
    /// state directory, the role the configuration's, the signing keys in
    /// `<state-dir>/keys` (`signer-key`, `device-key`, each 0600). `me` is the machine's
    /// `peer_id` as its device key gives it (`node::run::device_peer_id`); the key file's
    /// must be the same, or nothing starts. The key file is not pruned here: the node's
    /// `Ready` does it, with the restored roster and the static peers (A6). `record`: the
    /// recording seam (A13).
    pub fn with_control<N: ControlNode>(
        cfg: Config,
        key: NodeKey,
        me: PeerId,
        peers: Vec<Peer>,
        device: D,
        node: N,
        record: bool,
    ) -> io::Result<Daemon<D>> {
        if key.peer_id != me {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the key file's peer_id is not the one the device key gives",
            ));
        }
        let mut d = Daemon::bare(cfg, key, peers, device);
        let role = match d.cfg.role {
            crate::config::Role::Member => crate::node::Role::Member,
            crate::config::Role::Hub => crate::node::Role::Hub,
            crate::config::Role::Signer => crate::node::Role::Signer,
        };
        let mut s = node_run::Settings::new(d.cfg.state_dir.clone(), role, me);
        s.record = record;
        s.keys = Some(Arc::new(KeyKeeper {
            keys: Arc::clone(&d.keys),
            keep: d.peers.iter().map(|p| p.id).collect(),
        }));
        s.rotate_days = Some(d.cfg.rotate_days);
        let at_start = k5p_crypto::Selected::at_start_up().provider;
        s.next_me =
            crate::tools::rekey::next_device_public(&at_start, &d.cfg.state_dir.join("keys"))
                .ok()
                .map(|k| k5control::state::peer_id(&at_start, &k));
        let sign_dir = d.cfg.state_dir.join("keys");
        let provider = k5p_crypto::Selected::at_start_up().provider;
        // The public parts of this machine's own keys, for a join (interface v2.12): the
        // device key's from its file, `S` and `ekS` from the key file. A device key that
        // can't be read is said in the log; the node then refuses a join and says why.
        s.own = match own_record(&provider, &sign_dir, &d.keys) {
            Ok(own) => Some(own),
            Err(e) => {
                log::warn(
                    "own-record-unread",
                    &[("why", &e.to_string()), ("doing", &"a join is refused")],
                );
                None
            }
        };
        s.longest_absence = d.cfg.longest_absence;
        s.sign_dir = Some(sign_dir);
        s.sealed_dir = d.cfg.sealed_dir.clone();
        s.names = names_sink(&d.cfg);
        d.control = Some(node_run::spawn(node, provider, s)?);
        Ok(d)
    }

    fn bare(cfg: Config, key: NodeKey, peers: Vec<Peer>, device: D) -> Daemon<D> {
        let peer_id = key.peer_id;
        let keys = KeyFile::new(&cfg.state_dir, key);
        Daemon {
            cfg,
            keys: Arc::new(Mutex::new(keys)),
            peer_id,
            peers,
            device,
            clock: Clock::process(),
            running: None,
            shared: Arc::new(Mutex::new(None)),
            control: None,
            forwarding: HostForwarding::Off,
            forwarding_due_ms: None,
        }
    }

    /// Where the socket gives the node its commands, if the daemon has one.
    pub fn port(&self) -> Option<Arc<Port>> {
        self.control.as_ref().map(node_run::Handle::port)
    }

    /// What the status sees of the node, if the daemon has one.
    pub fn node_view(&self) -> Option<node_run::NodeView> {
        self.control.as_ref().map(node_run::Handle::view)
    }

    /// The alarm that stopped the node, if one did (A10).
    pub fn stopped(&self) -> Option<String> {
        self.control.as_ref().and_then(|c| c.view().stopped)
    }

    /// `SIGTERM`, before `down`: the node is told `Shutdown` and what it writes in answer
    /// is waited for, at most 5 s (A12). The control thread ends here.
    pub fn shutdown_control(&mut self) {
        if let Some(c) = self.control.take() {
            c.shutdown();
        }
    }

    /// The configuration.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// This machine's `peer_id`.
    pub fn peer_id(&self) -> [u8; 16] {
        self.peer_id
    }

    /// How many peers the key file holds pair keys for now, and the writes made and
    /// failed since start-up.
    pub fn key_file_counts(&self) -> (usize, u64, u64) {
        let k = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        (k.key().pairs.len(), k.written, k.failed)
    }

    /// The peers it was given.
    pub fn peers(&self) -> &[Peer] {
        &self.peers
    }

    /// True for a real interface.
    pub fn kernel(&self) -> bool {
        self.device.kernel()
    }

    /// True if an interface of this name exists now.
    pub fn interface_exists(&self, name: &str) -> bool {
        self.device.exists(name)
    }

    /// The alarm about the host's forwarding (policy §3.3), as `up` or the last look
    /// raised it: a host that forwards IP packets, allowed or not, or switches that could
    /// not be read. `None` if the switches were off, or `up` was refused.
    pub fn forwarding_alarm(&self) -> Option<&str> {
        self.forwarding.alarm()
    }

    /// The host's forwarding switches as `up` and the looks since read them.
    pub fn forwarding(&self) -> &HostForwarding {
        &self.forwarding
    }

    /// While the tunnel is up, reads the host's forwarding switches again if a look is
    /// due at `now_ms` (the daemon's clock): every [`FORWARDING_EVERY_MS`] from `up`. A
    /// change raises the alarm or ends it, with one log line ([`HostForwarding`]); the
    /// tunnel stays up. True if it looked.
    pub fn forwarding_tick(&mut self, now_ms: u64) -> bool {
        if self.running.is_none() {
            return false;
        }
        let due = *self
            .forwarding_due_ms
            .get_or_insert(now_ms + FORWARDING_EVERY_MS);
        if now_ms < due {
            return false;
        }
        self.forwarding_due_ms = Some(now_ms + FORWARDING_EVERY_MS);
        let now = forwarding_live(self.device.forwarding(), self.cfg.allow_forwarding_host);
        if !now.same_as(&self.forwarding) {
            now.log();
        }
        self.forwarding = now;
        true
    }

    /// The live view, while up.
    pub fn live(&self) -> Option<Live> {
        self.running.as_ref().map(|r| {
            let mut live = r.live.clone();
            live.refresh();
            live
        })
    }

    /// What the metrics endpoint reads.
    pub fn shared(&self) -> Arc<Mutex<Option<Live>>> {
        Arc::clone(&self.shared)
    }

    /// The daemon's clock now, in milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// The mesh prefixes that clash with a route the machine has: each with the routes.
    pub fn clashes(
        &self,
        tunnel: Option<u32>,
    ) -> Result<Vec<(Prefix, Vec<k5net_io::Route>)>, String> {
        let mut out = Vec::new();
        for p in &self.cfg.mesh {
            let c = clashes(p, tunnel, &self.cfg.addresses)
                .map_err(|e| format!("reading the routing table: {e:?}"))?;
            if !c.is_empty() {
                out.push((*p, c));
            }
        }
        Ok(out)
    }

    /// Brings the tunnel up (module documentation). `Ok(false)` if it already was.
    pub fn up(&mut self) -> Result<bool, String> {
        if self.running.is_some() {
            return Ok(false);
        }
        if let Some(a) = self.stopped() {
            return Err(format!(
                "the control plane has stopped: {a}. The tunnel stays down until that is \
                 mended (see `k5net doctor`)"
            ));
        }
        // Policy §3.3: the host must forward nothing from the tunnel.
        self.forwarding = HostForwarding::Off;
        let alarm = forwarding_verdict(self.device.forwarding(), self.cfg.allow_forwarding_host)
            .inspect_err(|e| log::warn("tunnel-up-refused", &[("why", e)]))?;
        self.forwarding = alarm.map_or(HostForwarding::Off, HostForwarding::Allowed);
        if self.forwarding != HostForwarding::Off {
            self.forwarding.log();
        }
        // The next look, while it is up (policy §3.3).
        self.forwarding_due_ms = Some(self.clock.now_ms() + FORWARDING_EVERY_MS);
        let lanes = usize::from(self.cfg.lanes);
        if self.device.kernel() {
            let clash = self.clashes(None)?;
            if let Some((p, routes)) = clash.first() {
                let list: Vec<String> = routes.iter().map(ToString::to_string).collect();
                return Err(format!(
                    "the mesh prefix {p} overlaps a route this machine has: {}. Remove that \
                     route, or choose a mesh prefix that no route here covers",
                    list.join("; ")
                ));
            }
        }
        let opened = self.device.open(&self.cfg, lanes).map_err(|e| {
            format!(
                "opening the interface `{}`: {e}. The daemon must run as root (it opens a \
                 TUN or utun and sets routes)",
                self.cfg.interface
            )
        })?;
        log::info(
            "interface-open",
            &[
                ("interface", &opened.name),
                ("queues", &opened.queues.len()),
                ("mtu", &self.cfg.mtu),
                ("offloads", &opened.offloads),
            ],
        );
        match self.start(opened) {
            Ok(r) => {
                *self.shared.lock().unwrap_or_else(PoisonError::into_inner) = Some(r.live.clone());
                log::info(
                    "tunnel-up",
                    &[
                        ("interface", &r.live.name),
                        ("lanes", &r.live.lanes.len()),
                        ("peers", &self.peers.len()),
                        ("routes", &log::List(&r.live.routes)),
                    ],
                );
                self.running = Some(r);
                Ok(true)
            }
            Err(e) => {
                log::warn("tunnel-up-failed", &[("why", &e)]);
                Err(e)
            }
        }
    }

    fn start(&mut self, opened: Opened<D::Queue>) -> Result<Running<D>, String> {
        let now = self.now_ms();
        let Opened {
            queues,
            name,
            index,
            gro,
            offloads,
        } = opened;
        let mut settings = Settings::new(self.cfg.network_id, gro);
        settings.tun_mtu = self.cfg.mtu as usize;
        settings.lanes = self.cfg.lanes;
        settings.helpers = self.cfg.helpers;
        settings.tx_slots = self.cfg.tx_slots;
        settings.rx_bytes = self.cfg.rx_bytes;
        settings.send_buffer = self.cfg.send_buffer;
        settings.recv_buffer = self.cfg.recv_buffer;
        settings.send_share = self.cfg.send_share;
        settings.bulk_share = self.cfg.bulk_share;
        settings.mesh = self.cfg.mesh.clone();
        settings.drain = self.cfg.tun_drain;
        settings.hub = self.cfg.role == crate::config::Role::Hub;
        settings.relay = self.cfg.relay.hub_config();
        settings.path_ceiling = self.cfg.path_ceiling;
        let echo = Echo::new();
        let mut queues = queues.into_iter();
        let q0 = queues
            .next()
            .ok_or_else(|| "the interface gave no queue".to_string())?;
        let keys = Arc::clone(&self.keys);
        let held = keys.lock().unwrap_or_else(PoisonError::into_inner);
        let made = Dataplane::new(
            held.key(),
            settings,
            Tap::new(q0, Arc::clone(&echo)),
            &self.cfg.listen_addrs(),
            self.peers.clone(),
            OsEntropy,
            now,
        );
        drop(held);
        let mut dp = made.map_err(|e| {
            format!(
                "making the data loop: {e}. Check `listen` (is the port free?) and `mtu` \
                 in the configuration"
            )
        })?;
        if !self.cfg.address_map.is_empty() {
            dp.set_address_map(self.cfg.address_map.clone(), now);
        }
        let mut more = Vec::new();
        for (l, q) in queues.enumerate() {
            let lane = (l + 1) as u8;
            let at = self.cfg.lane_addrs(lane);
            more.push(
                dp.add_lane(Tap::new(q, Arc::clone(&echo)), &at, now)
                    .map_err(|e| format!("lane {lane} on {}: {e}", log::List(&at)))?,
            );
        }
        // `timing on`: every lane times its stages (status --all --json's stage_*_ns).
        dp.set_timing(self.cfg.timing);
        for m in &mut more {
            m.set_timing(self.cfg.timing);
        }
        for w in dp.setup_warnings() {
            log::warn("socket-setup", &[("warning", &w)]);
        }
        let mut routes = Vec::new();
        if let (true, Some(ix)) = (self.device.kernel(), index) {
            for p in &self.cfg.mesh {
                if let Err(e) = add_route(p, ix) {
                    for q in &routes {
                        let _ = delete_route(q, ix);
                    }
                    return Err(format!(
                        "routing {p} through {name}: {e:?}. Another route to it may be there: \
                         see `k5net doctor`"
                    ));
                }
                log::debug("route-added", &[("prefix", p), ("interface", &name)]);
                routes.push(*p);
            }
            if let Err(e) = dp.watch_network(Some(ix), now) {
                for q in &routes {
                    let _ = delete_route(q, ix);
                }
                return Err(format!("opening the event socket: {e}"));
            }
        } else if !self.cfg.tunnel {
            // `tunnel off` (the signer's machine): no interface, but the machine's own
            // addresses and their changes still come from the event socket (it needs no
            // privilege). Without them a socket bound to the unspecified address has no
            // locals, and the path manager has nothing to send from.
            if let Err(e) = dp.watch_network(None, now) {
                return Err(format!("opening the event socket: {e}"));
            }
        }
        let reopened = Arc::new(Mutex::new(None));
        self.device.arm_reopen(
            dp.tun_mut().inner_mut(),
            &self.cfg,
            &routes,
            Arc::clone(&reopened),
        );
        let observer = dp.observer();
        // The node's mirror first (every Admit, the roster position, the suspension, the
        // invites, Ready), before any handshake starts: the first INIT then carries what
        // the node last gave (k5-p puts the roster position in every payload).
        if let Some(c) = &self.control {
            observer.set_node_inbox(c.inbox());
            let given = c.plane_up(Box::new(DaemonPlane {
                observer: observer.clone(),
                keys: Arc::clone(&self.keys),
                p: k5p_crypto::Selected::at_start_up().provider,
            }));
            if !given {
                log::warn(
                    "control-plane-late",
                    &[(
                        "what",
                        &"the node's mirror was not given to the endpoint within 5 s",
                    )],
                );
            }
        }
        let ids: Vec<[u8; 16]> = self.peers.iter().map(|p| p.id).collect();
        for id in &ids {
            if let Err(e) = dp.connect(id, now) {
                log::debug(
                    "connect-deferred",
                    &[
                        ("peer", &crate::hex::encode(id)),
                        ("why", &format!("{e:?}")),
                    ],
                );
            }
        }
        let wake0 = Arc::new(
            dp.waker()
                .map_err(|e| format!("the lane's wake socket: {e}"))?,
        );
        let detail = Arc::new(Detail::default());
        let stop = Arc::new(AtomicBool::new(false));
        let clock = self.clock;
        let mut snaps = Vec::new();
        let mut threads = Vec::new();
        for lane in std::iter::once(dp).chain(more) {
            let snap = Arc::new(Mutex::new(LaneSnap {
                lane: lane.lane(),
                ..LaneSnap::default()
            }));
            snaps.push(Arc::clone(&snap));
            let (stop2, detail2, ids2) = (Arc::clone(&stop), Arc::clone(&detail), ids.clone());
            let keys2 = Arc::clone(&keys);
            let t = std::thread::Builder::new()
                .name(format!("k5net-lane{}", lane.lane()))
                .spawn(move || {
                    let mut lane = lane;
                    let mut applied = 0u64;
                    let r = lane.run(
                        &stop2,
                        || clock.now_ms(),
                        |dp| publish(dp, &snap, &detail2, &ids2, &keys2, &mut applied),
                    );
                    (lane, r)
                })
                .map_err(|e| format!("starting a lane's thread: {e}"))?;
            threads.push(t);
        }
        Ok(Running {
            stop,
            threads,
            live: Live {
                observer,
                lanes: snaps,
                name,
                index,
                offloads,
                routes,
                up_at: Instant::now(),
                echo,
                wake0,
                detail,
                clock,
                reopened,
            },
        })
    }

    /// Takes the tunnel down (module documentation). `None` if it was down.
    pub fn down(&mut self) -> Option<DownReport> {
        let mut r = self.running.take()?;
        r.live.refresh();
        *self.shared.lock().unwrap_or_else(PoisonError::into_inner) = None;
        // The node lets the loop go (and is told its sessions are down) before the loop
        // stops, so the sockets close with it.
        let mut left_node = None;
        if let Some(c) = &self.control
            && !c.plane_down()
        {
            left_node = Some("the control plane did not let the tunnel go within 5 s".to_string());
        }
        r.stop.store(true, Ordering::Relaxed);
        let mut report = DownReport {
            interface: r.live.name.clone(),
            ..DownReport::default()
        };
        report.left.extend(left_node);
        let mut lanes = Vec::new();
        for t in r.threads {
            match t.join() {
                Ok((lane, res)) => {
                    if let Err(e) = res {
                        report.left.push(format!(
                            "lane {} had stopped with an error: {e}",
                            lane.lane()
                        ));
                    }
                    lanes.push(lane);
                }
                Err(_) => report.left.push("a lane's thread panicked".into()),
            }
        }
        report.lanes = lanes.len();
        if let Some(ix) = r.live.index {
            for p in &r.live.routes {
                match delete_route(p, ix) {
                    Ok(()) => report.routes_removed.push(*p),
                    Err(e) => report
                        .left
                        .push(format!("route {p}: removing it failed: {e:?}")),
                }
            }
        }
        // Closing every queue closes the interface.
        drop(lanes);
        if self.device.kernel() {
            // The kernel removes a closed TUN at once; give it a moment before saying not.
            let t0 = Instant::now();
            while self.device.exists(&r.live.name) && t0.elapsed() < Duration::from_secs(2) {
                std::thread::sleep(Duration::from_millis(20));
            }
            if self.device.exists(&r.live.name) {
                report
                    .left
                    .push(format!("the interface {} is still there", r.live.name));
            }
            if let Some(ix) = r.live.index {
                match route_table() {
                    Ok(t) => {
                        for route in t.iter().filter(|x| x.index == ix) {
                            report
                                .left
                                .push(format!("a route is still through it: {route}"));
                        }
                    }
                    Err(e) => report
                        .left
                        .push(format!("reading the routing table: {e:?}")),
                }
            }
        }
        log::info(
            "tunnel-down",
            &[
                ("interface", &report.interface),
                ("lanes", &report.lanes),
                ("routes_removed", &log::List(&report.routes_removed)),
                ("left", &report.left.len()),
            ],
        );
        for l in &report.left {
            log::warn("down-left", &[("what", l)]);
        }
        Some(report)
    }
}

thread_local! {
    /// When this lane thread last read its CPU time ([`publish`]).
    static CPU_READ: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
    /// When this lane thread last read its tables' lengths ([`publish`]).
    static TABLES_READ: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
}

/// The calling thread's CPU time in nanoseconds (0 if the system won't say).
fn thread_cpu_ns() -> u64 {
    #[cfg(target_os = "linux")]
    let t = k5net_io::linux::thread_cpu_time();
    #[cfg(target_os = "macos")]
    let t = k5net_io::macos::thread_cpu_time();
    t.map_or(0, |d| d.as_nanos() as u64)
}

/// What a lane does between passes: write the pair keys that changed to the key file,
/// publish its counters, take new pacer settings (the number of the last it applied is
/// `applied`), and on lane 0 answer a request for its senders. Allocates only when asked
/// for the senders, or when keys changed.
fn publish<T: PacketSource + PacketSink>(
    dp: &mut Dataplane<T, OsEntropy>,
    snap: &Mutex<LaneSnap>,
    detail: &Detail,
    ids: &[[u8; 16]],
    keys: &Mutex<KeyFile>,
    applied: &mut u64,
) {
    // Whichever lane passes first after a change writes it (`Dataplane::take_changed_keys`
    // takes the change once): the whole file, atomically (`keyfile::save`). The key file's
    // lock is taken BEFORE the change is taken, and held until it is written: a `Forget`
    // (k5-p first, then the key file, both on the control thread) then either comes after
    // the write, and removes what was written, or before the take, which finds the peer
    // gone from k5-p. The key file refuses a forgotten peer's keys as well
    // (`KeyFile::set_pair`).
    if dp.keys_changed_waiting() {
        let mut kf = keys.lock().unwrap_or_else(PoisonError::into_inner);
        for (peer, k) in dp.take_changed_keys() {
            if kf.is_forgotten(&peer) {
                log::info(
                    "pair-keys-dropped",
                    &[
                        ("peer", &crate::hex::encode(&peer)),
                        (
                            "why",
                            &"the peer was forgotten: its keys stay out of the key file",
                        ),
                    ],
                );
                continue;
            }
            let (current, previous) = (k.current.is_some(), k.previous.is_some());
            match kf.set_pair(peer, k) {
                Ok(true) => log::info(
                    "pair-keys-saved",
                    &[
                        ("peer", &crate::hex::encode(&peer)),
                        ("current", &current),
                        ("previous", &previous),
                    ],
                ),
                Ok(false) => {}
                Err(e) => log::warn(
                    "pair-keys-save-failed",
                    &[
                        ("peer", &crate::hex::encode(&peer)),
                        ("why", &e.to_string()),
                        (
                            "meaning",
                            &"the key file keeps the last keys written; after a restart this \
                              peer may need a restricted session (K5P §8.4)",
                        ),
                    ],
                ),
            }
        }
        // The hints (paths §9), with the same file and the same rules: none for a
        // forgotten peer (the key file refuses it too).
        let now = unix_now();
        for (peer, h) in dp.take_changed_hints() {
            if let Err(e) = kf.set_hint(peer, h.map(|h| stored_hint(&h, now))) {
                log::warn(
                    "hint-save-failed",
                    &[
                        ("peer", &crate::hex::encode(&peer)),
                        ("why", &e.to_string()),
                        ("meaning", &"the key file keeps the hint last written"),
                    ],
                );
            }
        }
    }
    let pacing = *detail.pacing.lock().unwrap_or_else(PoisonError::into_inner);
    if let (n, Some(cfg)) = pacing
        && n != *applied
    {
        dp.set_pacer(cfg);
        *applied = n;
    }
    {
        let mut s = snap.lock().unwrap_or_else(PoisonError::into_inner);
        s.stats = dp.lane_stats();
        s.udp = dp.udp_stats();
        s.tx = dp.tx_stats();
        s.pool_bytes = dp.pool_bytes();
        s.queued = dp.queued_packets();
        s.unsent = dp.unsent();
        s.stages = dp.stages();
        s.calls = dp.tun().calls();
        // The thread's CPU time costs a system call: read at most every 20 ms (a lane
        // that waits often publishes at every wait).
        let now = std::time::Instant::now();
        if CPU_READ
            .get()
            .is_none_or(|t| now.duration_since(t).as_millis() >= 20)
        {
            CPU_READ.set(Some(now));
            s.cpu_ns = thread_cpu_ns();
        }
        // The tables' lengths take the shared lock: at most once a second.
        if TABLES_READ
            .get()
            .is_none_or(|t| now.duration_since(t).as_millis() >= 1_000)
        {
            TABLES_READ.set(Some(now));
            s.tables = dp.table_sizes();
        }
    }
    if dp.lane() == 0 && detail.want.swap(false, Ordering::AcqRel) {
        let v = ids
            .iter()
            .filter_map(|id| {
                let t = dp.traffic(id)?;
                let p = t.pacer();
                Some(TrafficView {
                    peer: *id,
                    queued: t.queued(),
                    pacing: p.is_on(),
                    rate: p.rate(),
                    loss_ppm: p.last_loss_ppm(),
                    stats: t.stats(),
                    pacer: p.config(),
                    evidence_on: p.evidence_on(),
                    pacer_stats: p.stats(),
                    log: p.log().copied().collect(),
                })
            })
            .collect();
        *detail.got.lock().unwrap_or_else(PoisonError::into_inner) = Some(v);
    }
}

/// A peer an operator can name (`ping`, `connect`, `trace`): its id, its tunnel
/// addresses, and its stand-in list's socket addresses (a static peer's; a roster peer
/// has none: its addresses are its paths').
#[derive(Clone, Debug)]
pub struct Named {
    /// Its `peer_id`.
    pub id: [u8; 16],
    /// Its tunnel addresses.
    pub inner: Vec<IpAddr>,
    /// Its endpoint and other stand-in addresses (static peers only).
    pub addrs: Vec<SocketAddr>,
}

/// Every peer an operator can name: the static peers the daemon was given
/// (`dev-static-peers`), then each peer the roster admitted (`live`: the data loop's own
/// list, `Observer::peers`, its id and tunnel addresses) that is not one of them.
/// Without the second part no peer of a real network could be named at all: the static
/// list is empty there (the TEST stage's fourth rehearsal).
pub fn named(
    statics: &[Peer],
    live: impl IntoIterator<Item = ([u8; 16], Vec<IpAddr>)>,
) -> Vec<Named> {
    let mut all: Vec<Named> = statics
        .iter()
        .map(|p| Named {
            id: p.id,
            inner: p.inner.clone(),
            addrs: peer_addrs(p),
        })
        .collect();
    for (id, inner) in live {
        if !all.iter().any(|n| n.id == id) {
            all.push(Named {
                id,
                inner,
                addrs: Vec::new(),
            });
        }
    }
    all
}

/// The peer `arg` names among `peers`: one of its tunnel addresses, or the start of its
/// `peer_id` in hex (at least 4 digits). The error says what to do.
pub fn resolve<'a>(peers: &'a [Named], arg: &str) -> Result<&'a Named, String> {
    if let Ok(a) = arg.parse::<IpAddr>() {
        return peers
            .iter()
            .find(|p| p.inner.contains(&a))
            .ok_or_else(|| format!("no peer has the address {a}: see `k5net status --all`"));
    }
    let want = arg.to_ascii_lowercase();
    if want.len() < 4 || want.len() > 32 || !want.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "`{arg}` is neither a tunnel address nor 4 to 32 hex digits of a peer id"
        ));
    }
    let found: Vec<&Named> = peers
        .iter()
        .filter(|p| crate::hex::encode(&p.id).starts_with(&want))
        .collect();
    match found.as_slice() {
        [p] => Ok(p),
        [] => Err(format!(
            "no peer id starts with {want}: see `k5net status --all`"
        )),
        many => Err(format!(
            "{} peers' ids start with {want}: give more digits",
            many.len()
        )),
    }
}

/// The address of this machine's that speaks to a peer whose tunnel addresses are
/// `inner` (the same family as one of them), and that address of the peer's.
pub fn ping_pair(cfg: &Config, inner: &[IpAddr]) -> Option<(IpAddr, IpAddr)> {
    for a in inner {
        let mine = match a {
            IpAddr::V4(_) => cfg.ipv4().map(IpAddr::V4),
            IpAddr::V6(_) => cfg.ipv6().map(IpAddr::V6),
        };
        if let Some(m) = mine {
            return Some((m, *a));
        }
    }
    None
}

/// The socket address a peer is reached at first (its endpoint), and its others.
pub fn peer_addrs(peer: &Peer) -> Vec<SocketAddr> {
    std::iter::once(peer.endpoint)
        .chain(peer.also.iter().copied())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(id: u8, inner: &str) -> Peer {
        Peer {
            id: [id; 16],
            static_key: [id; 32],
            kem_key: Box::new([id; k5p_crypto::KEM_EK_LEN]),
            endpoint: "198.18.0.9:51820".parse().unwrap(),
            also: Vec::new(),
            inner: vec![inner.parse().unwrap()],
            path_size: 1232,
        }
    }

    #[test]
    fn peers_are_named_by_address_or_id_prefix() {
        let mut a = peer(0xab, "198.18.0.2");
        a.id[1] = 0xcd;
        let mut b = peer(0xab, "2001:2:0:5::3");
        b.id[1] = 0xce;
        let statics = vec![a, b];
        let peers = named(&statics, []);
        assert_eq!(resolve(&peers, "198.18.0.2").unwrap().id[1], 0xcd);
        assert_eq!(resolve(&peers, "2001:2:0:5::3").unwrap().id[1], 0xce);
        assert_eq!(resolve(&peers, "ABCD").unwrap().id[1], 0xcd);
        for (arg, want) in [
            ("abc", "neither a tunnel address"),
            ("zzzz", "neither"),
            ("abab", "no peer id starts with abab"),
            ("ab", "neither"),
            ("198.18.0.7", "no peer has the address"),
        ] {
            let e = resolve(&peers, arg).unwrap_err();
            assert!(e.contains(want), "{arg}: {e}");
        }
        let mut c = peer(0xab, "198.18.0.4");
        c.id[1] = 0xcd;
        c.id[2] = 1;
        let peers = named(&[statics[0].clone(), c], []);
        assert!(resolve(&peers, "abcd").unwrap_err().contains("2 peers"));
    }

    /// A peer the roster admitted (only in the data loop's list, no static peer) is
    /// named by its tunnel address or its id, as a static one is: `k5net ping` on a real
    /// network (the TEST stage's fourth rehearsal). A static peer of the same id
    /// is not listed twice, and keeps its stand-in addresses.
    #[test]
    fn a_roster_peer_is_named_like_a_static_one() {
        let r = [0x5a; 16];
        let live = vec![(
            r,
            vec![
                "198.18.0.30".parse().unwrap(),
                "2001:2:0:30::1".parse().unwrap(),
            ],
        )];
        let all = named(&[], live.clone());
        assert_eq!(resolve(&all, "198.18.0.30").unwrap().id, r);
        assert_eq!(resolve(&all, "2001:2:0:30::1").unwrap().id, r);
        assert_eq!(resolve(&all, "5a5a5a").unwrap().id, r);
        assert!(resolve(&all, "198.18.0.30").unwrap().addrs.is_empty());
        let s = peer(0x5a, "198.18.0.30");
        let both = named(std::slice::from_ref(&s), live);
        assert_eq!(both.len(), 1, "one peer, listed once");
        assert_eq!(both[0].addrs, peer_addrs(&s));
    }
    /// Policy §3.3 (ruling P5): what `up` does for each reading of the switches.
    #[test]
    fn the_forwarding_verdict() {
        let f = |v4, v6| Ok(Some(Forwarding { v4, v6 }));
        assert_eq!(forwarding_verdict(Ok(None), false), Ok(None), "no host");
        assert_eq!(forwarding_verdict(f(false, false), false), Ok(None));
        for (v4, v6) in [(true, false), (false, true), (true, true)] {
            let e = forwarding_verdict(f(v4, v6), false).unwrap_err();
            assert!(e.contains("allow-forwarding-host yes"), "{e}");
            let a = forwarding_verdict(f(v4, v6), true)
                .unwrap()
                .expect("an alarm");
            assert!(a.contains("Allowed by `allow-forwarding-host yes`"), "{a}");
        }
        for allow in [false, true] {
            let e = forwarding_verdict(Err(io::ErrorKind::NotFound.into()), allow).unwrap_err();
            assert!(
                e.starts_with("reading the host's IP forwarding switches"),
                "{e}"
            );
        }
    }

    /// Paths §9: a hint goes to the key file as its address, kind and the wall clock's
    /// second, and comes back with its age in milliseconds; a clock set back gives age 0;
    /// a kind the path rules don't know is no hint.
    #[test]
    fn a_hint_goes_to_the_key_file_and_back_with_its_age() {
        let h = k5net_path::Hint {
            addr: k5net_path::addr::Addr {
                ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 18, 0, 9],
                port: 41_641,
            },
            kind: k5net_path::wire::CandKind::Reflexive,
        };
        let st = stored_hint(&h, 1_800_000_000);
        assert_eq!((st.kind, st.port, st.written), (2, 41_641, 1_800_000_000));
        assert_eq!(kept_hint(st, 1_800_000_090), Some((h, 90_000)));
        assert_eq!(
            kept_hint(st, 1_799_999_000),
            Some((h, 0)),
            "the clock set back"
        );
        let bad = crate::keyfile::StoredHint { kind: 9, ..st };
        assert_eq!(kept_hint(bad, 1_800_000_000), None);
    }
}
