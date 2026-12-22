//! The daemon's configuration file: one setting a line, parsed strictly.
//!
//! ```text
//! # k5net daemon configuration
//! network-id 0707070707070707070707070707070707070707070707070707070707070707
//! address 198.18.0.1
//! address 2001:2:0:5::1
//! mesh 198.18.0.0/15
//! mesh 2001:2::/48
//! listen 0.0.0.0:51820
//! listen [::]:51820
//! mtu 1400
//! lanes 1
//! metrics 127.0.0.1:9455
//! ```
//!
//! A line is a setting's name, then its value, separated by spaces or tabs. `#` starts a
//! comment that runs to the end of the line; blank lines are skipped. **Every error is
//! fatal and names its line**: an unknown name, a name given twice that may be given only
//! once, a missing or extra value, a value out of range. Nothing is guessed, and a file
//! is never half read. The file may be at most 64 KiB and a line at most 1024 bytes.
//!
//! | Setting | Value | Default |
//! |---|---|---|
//! | `network-id` | 64 hex digits: the network's id, entry 0's `entry_id` (`k5net network create` prints it; a joiner's is in its join line) | required |
//! | `address` | this machine's tunnel address, IPv4 or IPv6; at most one of each, each inside a `mesh` prefix | at least one |
//! | `mesh` | a mesh prefix (`198.18.0.0/15`): routed through the tunnel. Not a default route; host bits refused | at least one |
//! | `listen` | `ip:port` a lane-0 socket binds; at most one IPv4 and one IPv6. Lane `l` binds the port plus `l` | `0.0.0.0:51820` and `[::]:51820` |
//! | `interface` | Linux: the TUN's name (1 to 15 of `a-z0-9_-`). macOS: only `utun`, the kernel picks the number | `k5net0` / `utun` |
//! | `mtu` | the tunnel's MTU, 1280 to 9000 (it starts at 1400) | `1400` |
//! | `lanes` | lanes this machine offers and runs, 1 to 8: a pair's sessions agree the smaller of its two machines' counts, whatever the path; each lane is one more NAT mapping, so a machine behind a NAT keeps 1 | `1` |
//! | `helpers` | helper threads per lane for elephant splitting, 0 to 3: when one flow fills a lane, they seal most of each batch beside the lane's thread (`dataplane::Settings::helpers`) | `0` |
//! | `tx-slots` | packet slots per lane, 64 to 8192 | `512` |
//! | `rx-bytes` | receive buffer per lane, 64 KiB to 64 MiB | `1048576` |
//! | `send-buffer` | each socket's kernel send buffer in bytes (4 KiB to 64 MiB), or `system` | `system` |
//! | `recv-buffer` | each socket's kernel receive buffer, or `system` | `4194304` |
//! | `send-share` | `on` or `off`: Linux, with `send-buffer system` and more than one lane: the lanes that send share one socket's default send buffer, so that under a bottleneck no more waits in its queue than with one lane (`dataplane::SendShare`) | `on` |
//! | `bulk-share` | `on` or `off`: with more than one lane and `tun-drain on`: the lanes that send share one lane's bound on what waits in their queues while their sockets are full, so that under a bottleneck a packet waits behind its lane's backlog no longer than with one lane (`dataplane::SendShare`) | `on` |
//! | `role` | `member`, `hub` or `signer`: what this machine is in the network; a hub says so in every handshake (K5P §2) | `member` |
//! | `relay-rate` | a hub's bucket for each path set, per direction, in Mbit/s, 1 to 100000 (relay §6) | `100` |
//! | `relay-depth` | that bucket's depth in bytes, 1 to 1073741824; never used below one datagram of the largest size the hub forwards, and `status` shows it then (relay §5, §6) | `2000000` |
//! | `relay-sets-per-peer` | the path sets one peer may hold at a hub, 1 to 65536 (relay §6) | `1024` |
//! | `relay-sets` | the path sets a hub holds in all, 1 to 1048576 (relay §6) | `65536` |
//! | `link-rate` | a hub's link, in Mbit/s, 1 to 400000: its send queue holds at most 1 ms of it, and under pressure it serves the sending peers in turn (relay §6) | `1000` |
//! | `path-ceiling` | 1280 to 9216: the largest K5P packet a path may be confirmed to carry, for peers from the roster (the lanes' slots are sized from it) | the largest static peer's `path` |
//! | `timing` | `on` or `off`: each lane times its stages (a clock read or two per packet), and `status --all --json` gives them as `stage_*_ns` counters: where the sending and the receiving side spend their time, for measurement | `off` |
//! | `tun-queue` | Linux: the TUN's transmit queue length, 2 to 10000 packets (what the kernel holds for the loop's reads; each may be a 64 KB super-packet), or `system` (the kernel's 500) | `system` |
//! | `tun-qdisc` | Linux: the queueing discipline put at the TUN's root, `fq_codel`, `cake` or `pfifo_fast`, or `system` (what the kernel gives it) | `system` |
//! | `tun-drain` | `on` or `off`: keep the TUN's queue drained into the loop's own, where latency packets go first and bulk is dropped from the head (`dataplane::Settings::drain`). It is what meets the latency pass mark under load, for about 8% of throughput | `on` (Linux), `off` (macOS) |
//! | `state-dir` | an absolute path: the key file's directory (0700) | `/var/lib/k5net` (Linux), `/var/db/k5net` (macOS) |
//! | `socket` | an absolute path: the control socket (its directory is made 0700) | `/run/k5net/k5net.sock` (Linux), `/var/run/k5net/k5net.sock` (macOS) |
//! | `user-socket` | `off`, or an absolute path: the app's socket, for the console user (`appsock`: mode 0666, its directory 0755; the daemon admits only the console user). It must not be in the control socket's directory | `/run/k5net-app/k5net.sock` (Linux), `/var/run/k5net-app/k5net.sock` (macOS) |
//! | `app-switch` | `yes` or `no`: whether the console user may switch this machine's tunnel off and on over the app's socket, without a password (`appsock`); `no` leaves `up` and `down` to root | `yes` |
//! | `metrics` | `off`, or a **loopback** `ip:port` for the Prometheus endpoint; any other address is refused | `off` |
//! | `log` | `info` or `debug` | `info` |
//! | `log-file` | an absolute path: the log goes to this file (made 0640), opened again on `SIGHUP` after newsyslog rotated it (macOS; `docs/logging.md`) | none: standard error |
//! | `longest-absence` | seconds, 0 to 999999999999: the signer's setting `longest_absence` (control §3.4: it co-signs no hub's binding while another hub's last binding is younger than this in signer time), given to the node after every start (interface v2.11). Only the signer's machine uses it; elsewhere the node does nothing with it | the node's own (`k5-signer`'s: 2592000, 30 days) |
//! | `tunnel` | `on` or `off`. `off` is for `role signer` only, and refused with any other role: the daemon opens no TUN or utun, gives no address and adds no route, and runs no clash check; its K5P sessions (with the hubs only, policy §2) go on over its UDP sockets as before. So it needs no capability and may run as a user of its own (not root); the machine's addresses still come from the event socket. Its `address` and `mesh` lines are still given: they are its roster addresses and the tunnel's ranges, which the path manager never offers as a candidate. It needs an IP address of its own, never a hub's host: from there it would send from the hub's own address, and a path request from one of a machine's own addresses is never answered (paths §2; the TEST stage: `dist/v0.1/RUN-SHEET.md`) | `on` |
//! | `names` | where the machines' names go (`crate::names`): `off`; `hosts:<path>`, that hosts file, written by this daemon (a test's own file, or a daemon that runs as root with no split); `block:<path>`, the rendered block written to that file for the root `k5net-hosts` oneshot to judge and put in `/etc/hosts` (Linux); `helper`, the macOS root helper puts it in `/etc/hosts` (a daemon split by `--user`). With `tunnel off` (the signer's machine) the default is `off` | Linux `block:/run/k5net/hosts.block`; macOS `helper` when split, else `hosts:/etc/hosts` |
//! | `rotate-days` | days, 7 to 365: how often this machine rotates its own static keys (control §3.4), counted in the daemon's running time since its last rotation was applied (or since it first ran), kept across restarts in the state directory's `rotation-clock`. When it has run, a rotation begins as `k5net rotate` begins one, unless one is pending. 0 is refused: rotation is on for every machine | `90` |
//! | `allow-forwarding-host` | `yes` or `no`: `yes` lets the tunnel come up on a host that forwards IP packets between interfaces (`net.ipv4.ip_forward` or `net.ipv6.conf.all.forwarding` on Linux, `net.inet.ip.forwarding` or `net.inet6.ip6.forwarding` on macOS), with an alarm; with `no`, `up` refuses on such a host (`spec/k5net-policy-v1.md` §3.3, ruling P5) | `no` |
//! | `dev-static-peers` | an absolute path: the static peer file (`static_peers`). Only in a build with the `dev-static-peers` feature; refused otherwise | none |
//! | `dev-address-map` | `<real ip:port> <path ip:port>`, repeatable: how the path manager is to see a socket address, for two daemons on one loopback (`Dataplane::set_address_map`). Only with `dev-static-peers` | none |
//!
//! **Test addresses:** examples and tests use 198.18.0.0/15 and 2001:2::/48 only.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use k5net_io::Prefix;

use crate::hex;

/// The largest file read.
pub const MAX_FILE: usize = 64 * 1024;
/// The longest line.
pub const MAX_LINE: usize = 1024;
/// The lane-0 port by default.
pub const DEFAULT_PORT: u16 = 51820;
/// The tunnel's MTU by default.
pub const DEFAULT_MTU: u32 = 1400;
/// `tun-drain` by default: on on Linux, where it was measured to meet the pass
/// mark under every bottleneck tried (perf round 2); off on macOS until it is measured
/// there.
pub const DEFAULT_TUN_DRAIN: bool = cfg!(target_os = "linux");
/// `rotate-days` unless set (every 90 days).
pub const DEFAULT_ROTATE_DAYS: u16 = 90;

/// The most `dev-address-map` lines.
pub const MAX_MAP: usize = 16;

/// What a machine is in the network (`role`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A member (the default).
    Member,
    /// A relay hub.
    Hub,
    /// The signer's machine.
    Signer,
}

/// How much the daemon logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Starts, stops, changes and failures.
    Info,
    /// And each step of set-up.
    Debug,
}

/// A parsed configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The network's id.
    pub network_id: [u8; 32],
    /// This machine's tunnel addresses: at most one IPv4 and one IPv6.
    pub addresses: Vec<IpAddr>,
    /// The mesh's prefixes.
    pub mesh: Vec<Prefix>,
    /// Lane 0's socket addresses: at most one IPv4 and one IPv6.
    pub listen: Vec<SocketAddr>,
    /// The TUN's name (Linux), or `utun` (macOS).
    pub interface: String,
    /// The tunnel's MTU.
    pub mtu: u32,
    /// Lanes offered and run.
    pub lanes: u8,
    /// Helper threads per lane (elephant splitting).
    pub helpers: u8,
    /// Packet slots per lane.
    pub tx_slots: usize,
    /// Receive buffer bytes per lane.
    pub rx_bytes: usize,
    /// Each socket's kernel send buffer, if not the system's.
    pub send_buffer: Option<usize>,
    /// Each socket's kernel receive buffer, if not the system's.
    pub recv_buffer: Option<usize>,
    /// The lanes that send share one socket's default send buffer (Linux).
    pub send_share: bool,
    /// The lanes that send share one lane's bound on what waits in their queues.
    pub bulk_share: bool,
    /// Each lane times its stages (`dataplane::Stages`), for measurement.
    pub timing: bool,
    /// The TUN's transmit queue length (Linux), if not the kernel's.
    pub tun_queue: Option<u32>,
    /// The queueing discipline put at the TUN's root (Linux), if not the kernel's.
    pub tun_qdisc: Option<TunQdisc>,
    /// Keep the TUN's queue drained into the loop's own.
    pub tun_drain: bool,
    /// The tunnel may come up on a host that forwards IP packets (policy §3.3, ruling P5:
    /// with an alarm); otherwise `up` refuses there.
    pub allow_forwarding_host: bool,
    /// The tunnel interface is opened (`tunnel on`); `false` (`tunnel off`, the signer's
    /// machine only): no TUN, no address, no route, and no capability needed.
    pub tunnel: bool,
    /// The signer key is sealed (`signer-key sealed`, the signer's machine only): systemd
    /// decrypts it at each start into the service's credentials directory
    /// (`LoadCredentialEncrypted=signer-key:…`, a TPM's where the host has one), and the
    /// daemon reads it from there, never from `<state-dir>/keys`; `false` (`signer-key
    /// file`, the default): the key file in `<state-dir>/keys`.
    pub signer_key_sealed: bool,
    /// Where the sealed signer key is kept (`signer-credential`, with `signer-key sealed`):
    /// the file `k5net key --signer --sealed` makes with `systemd-creds encrypt`, and the
    /// drop-in's `LoadCredentialEncrypted=` names. The offline tools (`network record`,
    /// `network cosign`) open it with `systemd-creds decrypt`; the daemon never reads it
    /// (systemd gives it the key in its credentials directory). Default
    /// [`SEALED_SIGNER_CREDENTIAL`].
    pub signer_credential: PathBuf,
    /// The credentials directory the sealed signer key is read from: not a setting, but
    /// what `k5net run` found at start-up (`run::sealed_signer_dir`, from systemd's
    /// `CREDENTIALS_DIRECTORY`); `None` unless `signer-key sealed`.
    pub sealed_dir: Option<PathBuf>,
    /// The signer's `longest_absence` in seconds (control §3.4), given to the node after
    /// every start (interface v2.11); `None`: the node's own default.
    pub longest_absence: Option<u64>,
    /// How often this machine rotates its own static keys, in days of running time:
    /// 7 to 365.
    pub rotate_days: u16,
    /// What this machine is in the network: its endpoint's identity says `hub` for a hub.
    pub role: Role,
    /// The largest K5P packet a path may be confirmed to carry, for peers from the roster
    /// (the lane's slots are sized from it).
    pub path_ceiling: Option<usize>,
    /// A hub's limits (relay §6): each path set's bucket, per direction, in bytes a
    /// second, and its depth in bytes; the path sets per peer and in all; the link's rate
    /// in bits a second (its send queue holds 1 ms of it).
    pub relay: RelayLimits,
    /// The key file's directory.
    pub state_dir: PathBuf,
    /// The control socket.
    pub socket: PathBuf,
    /// The app's socket (`appsock`), if on.
    pub user_socket: Option<PathBuf>,
    /// The console user may switch the tunnel over the app's socket (`app-switch`).
    pub app_switch: bool,
    /// The metrics endpoint, if on: always a loopback address.
    pub metrics: Option<SocketAddr>,
    /// How much is logged.
    pub log: Level,
    /// The file the log goes to (`log-file`), if not standard error.
    pub log_file: Option<PathBuf>,
    /// Where the machines' names go (`names`); `None`: the platform's default, chosen at
    /// start (`Names::default_for`).
    pub names: Option<Names>,
    /// The static peer file (`dev-static-peers` builds only).
    pub static_peers: Option<PathBuf>,
    /// `(real, path)` socket addresses for the path manager (`dev-static-peers` builds
    /// only).
    pub address_map: Vec<(SocketAddr, SocketAddr)>,
}

/// A queueing discipline for the TUN's root (Linux, `tun-qdisc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunQdisc {
    /// `fq_codel`.
    FqCodel,
    /// `cake`.
    Cake,
    /// `pfifo_fast`.
    PfifoFast,
}

impl fmt::Display for TunQdisc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TunQdisc::FqCodel => "fq_codel",
            TunQdisc::Cake => "cake",
            TunQdisc::PfifoFast => "pfifo_fast",
        })
    }
}

/// An error in a configuration file: its line (0 for the file as a whole) and what is
/// wrong, said so that the reader knows what to change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    /// The line, from 1; 0 for the whole file.
    pub line: usize,
    /// What is wrong.
    pub what: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "{}", self.what)
        } else {
            write!(f, "line {}: {}", self.line, self.what)
        }
    }
}

impl std::error::Error for ConfigError {}

/// A hub's limits (relay §6), from `relay-rate`, `relay-depth`, `relay-sets-per-peer`,
/// `relay-sets` and `link-rate`; the defaults are relay §6's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayLimits {
    /// Each path set's bucket, per direction, in bytes a second.
    pub rate: u64,
    /// Its depth, in bytes.
    pub depth: u64,
    /// Path sets one peer may hold.
    pub per_peer: usize,
    /// Path sets in all.
    pub total: usize,
    /// The link's rate, in bits a second.
    pub link_rate: u64,
}

impl Default for RelayLimits {
    fn default() -> RelayLimits {
        let hub = k5net_relay::hub::Config::default();
        RelayLimits {
            rate: hub.rate,
            depth: hub.depth,
            per_peer: hub.per_peer,
            total: hub.total,
            link_rate: hub.link_rate,
        }
    }
}

impl RelayLimits {
    /// The hub's settings these give.
    pub fn hub_config(&self) -> k5net_relay::hub::Config {
        k5net_relay::hub::Config {
            per_peer: self.per_peer,
            total: self.total,
            rate: self.rate,
            depth: self.depth,
            link_rate: self.link_rate,
        }
    }
}

/// Every setting's name, in the order of the module documentation.
pub const NAMES: [&str; 42] = [
    "network-id",
    "address",
    "mesh",
    "listen",
    "interface",
    "mtu",
    "lanes",
    "helpers",
    "tx-slots",
    "rx-bytes",
    "send-buffer",
    "recv-buffer",
    "send-share",
    "bulk-share",
    "role",
    "relay-rate",
    "relay-depth",
    "relay-sets-per-peer",
    "relay-sets",
    "link-rate",
    "path-ceiling",
    "timing",
    "tun-queue",
    "tun-qdisc",
    "tun-drain",
    "state-dir",
    "socket",
    "user-socket",
    "app-switch",
    "metrics",
    "log",
    "log-file",
    "longest-absence",
    "names",
    "rotate-days",
    "allow-forwarding-host",
    "tunnel",
    "signer-key",
    "signer-credential",
    "dev-static-peers",
    "dev-address-map",
    // Not a setting: the end of the list, so that a typo's message can show it.
    "",
];

/// The settings that may be given more than once.
const REPEATABLE: [&str; 4] = ["address", "mesh", "listen", "dev-address-map"];

/// Where the machines' names go (`names`, `crate::names`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Names {
    /// Nowhere.
    Off,
    /// This hosts file, written by the daemon itself.
    Hosts(PathBuf),
    /// The rendered block, written to this file for the root `k5net-hosts` oneshot.
    Block(PathBuf),
    /// The macOS root helper puts the block in `/etc/hosts`.
    Helper,
}

/// The file the Linux daemon writes its rendered block to, for `k5net-hosts.path`.
pub const NAMES_BLOCK: &str = "/run/k5net/hosts.block";

/// The system's hosts file.
pub const SYSTEM_HOSTS: &str = "/etc/hosts";

impl Names {
    /// The default: `off` with no tunnel (the signer's machine); Linux the block file;
    /// macOS the helper when the daemon is split, else the hosts file itself.
    pub fn default_for(tunnel: bool, split: bool) -> Names {
        if !tunnel {
            Names::Off
        } else if cfg!(target_os = "linux") {
            Names::Block(PathBuf::from(NAMES_BLOCK))
        } else if split {
            Names::Helper
        } else {
            Names::Hosts(PathBuf::from(SYSTEM_HOSTS))
        }
    }
}

/// Where the sealed signer key is kept unless `signer-credential` says otherwise: root's
/// folder of its own (0700), never the signer user's (the run sheet's T1 and T2).
pub const SEALED_SIGNER_CREDENTIAL: &str = "/etc/k5net-signer-credstore/signer-key.cred";

/// The default state directory.
pub fn default_state_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/var/db/k5net")
    } else {
        PathBuf::from("/var/lib/k5net")
    }
}

/// The default control socket.
pub fn default_socket() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/var/run/k5net/k5net.sock")
    } else {
        PathBuf::from("/run/k5net/k5net.sock")
    }
}

/// The default app socket (`appsock`).
pub fn default_user_socket() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/var/run/k5net-app/k5net.sock")
    } else {
        PathBuf::from("/run/k5net-app/k5net.sock")
    }
}

/// The default interface name.
pub fn default_interface() -> &'static str {
    if cfg!(target_os = "macos") {
        "utun"
    } else {
        "k5net0"
    }
}

fn number<T: std::str::FromStr + PartialOrd + fmt::Display + Copy>(
    v: &str,
    min: T,
    max: T,
) -> Result<T, String> {
    if v.is_empty() || v.len() > 12 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("`{v}` is not a whole number"));
    }
    let n: T = v
        .parse()
        .map_err(|_| format!("`{v}` is not a whole number"))?;
    if n < min || n > max {
        return Err(format!("{v} is out of range: {min} to {max}"));
    }
    Ok(n)
}

fn socket_addr(v: &str, what: &str) -> Result<SocketAddr, String> {
    let a: SocketAddr = v
        .parse()
        .map_err(|_| format!("`{v}` is not ip:port (an IPv6 address in brackets)"))?;
    if a.port() == 0 {
        return Err(format!("{what} needs a port other than 0"));
    }
    Ok(a)
}

fn abs_path(v: &str) -> Result<PathBuf, String> {
    let p = Path::new(v);
    if !p.is_absolute() {
        return Err(format!("`{v}` is not an absolute path"));
    }
    if p.components().any(|c| c == std::path::Component::ParentDir) {
        return Err(format!("`{v}` has a `..` in it"));
    }
    Ok(p.to_path_buf())
}

fn buffer(v: &str) -> Result<Option<usize>, String> {
    if v == "system" {
        return Ok(None);
    }
    number(v, 4096usize, 64 << 20).map(Some)
}

fn interface_name(v: &str) -> Result<String, String> {
    if cfg!(target_os = "macos") {
        if v != "utun" {
            return Err(format!(
                "`{v}`: on macOS the kernel names the utun; write `interface utun` or leave it out"
            ));
        }
        return Ok(v.to_string());
    }
    if v.is_empty()
        || v.len() > 15
        || !v
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "`{v}` is not an interface name: 1 to 15 of a-z, 0-9, `-` and `_`"
        ));
    }
    Ok(v.to_string())
}

/// Whether this build reads the development settings.
pub const DEV: bool = cfg!(feature = "dev-static-peers");

fn linux_only(name: &str) -> Result<(), String> {
    if cfg!(target_os = "macos") {
        Err(format!(
            "`{name}` is a Linux setting: a utun has no transmit queue or queueing discipline of its own to set"
        ))
    } else {
        Ok(())
    }
}

fn dev_only(name: &str) -> Result<(), String> {
    if DEV {
        Ok(())
    } else {
        Err(format!(
            "`{name}` is a development setting, and this build has no `dev-static-peers` \
             feature: peers come from the network's signed roster (the control plane). \
             Remove the line"
        ))
    }
}

/// Parses a configuration file's bytes.
pub fn parse_bytes(bytes: &[u8]) -> Result<Config, ConfigError> {
    if bytes.len() > MAX_FILE {
        return Err(ConfigError {
            line: 0,
            what: format!(
                "the file is {} bytes; at most {MAX_FILE} are read",
                bytes.len()
            ),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        let line = bytes[..e.valid_up_to()]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1;
        ConfigError {
            line,
            what: "not UTF-8 text".into(),
        }
    })?;
    parse(text)
}

/// Parses a configuration file's text. See the module documentation.
pub fn parse(text: &str) -> Result<Config, ConfigError> {
    if text.len() > MAX_FILE {
        return Err(ConfigError {
            line: 0,
            what: format!(
                "the file is {} bytes; at most {MAX_FILE} are read",
                text.len()
            ),
        });
    }
    let mut seen = [0usize; NAMES.len()];
    let mut c = Config {
        network_id: [0; 32],
        addresses: Vec::new(),
        mesh: Vec::new(),
        listen: Vec::new(),
        interface: default_interface().to_string(),
        mtu: DEFAULT_MTU,
        lanes: 1,
        helpers: 0,
        tx_slots: 512,
        rx_bytes: 1 << 20,
        send_buffer: None,
        recv_buffer: Some(4 << 20),
        send_share: true,
        bulk_share: true,
        timing: false,
        tun_queue: None,
        tun_qdisc: None,
        tun_drain: DEFAULT_TUN_DRAIN,
        allow_forwarding_host: false,
        tunnel: true,
        signer_key_sealed: false,
        signer_credential: PathBuf::from(SEALED_SIGNER_CREDENTIAL),
        names: None,
        sealed_dir: None,
        longest_absence: None,
        rotate_days: DEFAULT_ROTATE_DAYS,
        role: Role::Member,
        path_ceiling: None,
        relay: RelayLimits::default(),
        state_dir: default_state_dir(),
        socket: default_socket(),
        user_socket: Some(default_user_socket()),
        app_switch: true,
        metrics: None,
        log: Level::Info,
        log_file: None,
        static_peers: None,
        address_map: Vec::new(),
    };
    for (n, raw) in text.split('\n').enumerate() {
        let line_no = n + 1;
        let err = |what: String| ConfigError {
            line: line_no,
            what,
        };
        if raw.len() > MAX_LINE {
            return Err(err(format!(
                "the line is {} bytes; at most {MAX_LINE}",
                raw.len()
            )));
        }
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let line = raw.split('#').next().unwrap_or("");
        if line.chars().any(|ch| ch.is_control() && ch != '\t') {
            return Err(err("a control character in the line".into()));
        }
        let mut words = line.split([' ', '\t']).filter(|w| !w.is_empty());
        let Some(name) = words.next() else {
            continue;
        };
        let values: Vec<&str> = words.collect();
        let Some(k) = NAMES[..NAMES.len() - 1].iter().position(|x| *x == name) else {
            return Err(err(format!(
                "unknown setting `{name}`; the settings are: {}",
                NAMES[..NAMES.len() - 1].join(", ")
            )));
        };
        if seen[k] > 0 && !REPEATABLE.contains(&name) {
            return Err(err(format!(
                "`{name}` is given twice (first on line {})",
                seen[k]
            )));
        }
        if seen[k] == 0 {
            seen[k] = line_no;
        }
        let want = if name == "dev-address-map" { 2 } else { 1 };
        if values.len() != want {
            return Err(err(format!(
                "`{name}` takes {want} value{}, not {}",
                if want == 1 { "" } else { "s" },
                values.len()
            )));
        }
        let v = values[0];
        set(&mut c, name, v, &values).map_err(err)?;
    }
    check(&c, &seen)?;
    Ok(c)
}

fn set(c: &mut Config, name: &str, v: &str, values: &[&str]) -> Result<(), String> {
    match name {
        "network-id" => {
            c.network_id =
                hex::decode::<32>(v).ok_or_else(|| format!("`{v}` is not 64 hex digits"))?;
        }
        "address" => {
            let a: IpAddr = v
                .parse()
                .map_err(|_| format!("`{v}` is not an IP address (no prefix length here)"))?;
            if a.is_unspecified() || a.is_loopback() || a.is_multicast() {
                return Err(format!("`{v}` can't be a tunnel address"));
            }
            if c.addresses.iter().any(|b| b.is_ipv6() == a.is_ipv6()) {
                return Err(format!(
                    "a second {} address: at most one of each family",
                    if a.is_ipv6() { "IPv6" } else { "IPv4" }
                ));
            }
            c.addresses.push(a);
        }
        "mesh" => {
            let p: Prefix = v.parse().map_err(|_| {
                format!("`{v}` is not a prefix (address/length, with the host bits zero)")
            })?;
            if p.is_default() {
                return Err(format!(
                    "`{v}` is a default route: the mesh must be a prefix of its own"
                ));
            }
            if let Some(q) = c.mesh.iter().find(|q| q.overlaps(&p)) {
                return Err(format!("`{v}` overlaps the mesh prefix {q}"));
            }
            if c.mesh.len() >= 16 {
                return Err("at most 16 mesh prefixes".into());
            }
            c.mesh.push(p);
        }
        "listen" => {
            let a = socket_addr(v, "`listen`")?;
            if c.listen.iter().any(|b| b.is_ipv6() == a.is_ipv6()) {
                return Err(format!(
                    "a second {} `listen`: at most one of each family",
                    if a.is_ipv6() { "IPv6" } else { "IPv4" }
                ));
            }
            c.listen.push(a);
        }
        "interface" => c.interface = interface_name(v)?,
        "mtu" => c.mtu = number(v, 1280u32, 9000)?,
        "relay-rate" => c.relay.rate = number(v, 1u64, 100_000)? * 1_000_000 / 8,
        "relay-depth" => c.relay.depth = number(v, 1u64, 1 << 30)?,
        "relay-sets-per-peer" => c.relay.per_peer = number(v, 1usize, 65_536)?,
        "relay-sets" => c.relay.total = number(v, 1usize, 1 << 20)?,
        "link-rate" => c.relay.link_rate = number(v, 1u64, 400_000)? * 1_000_000,
        "lanes" => c.lanes = number(v, 1u8, 8)?,
        "helpers" => c.helpers = number(v, 0u8, 3)?,
        "tx-slots" => c.tx_slots = number(v, 64usize, 8192)?,
        "rx-bytes" => c.rx_bytes = number(v, 64usize << 10, 64 << 20)?,
        "send-buffer" => c.send_buffer = buffer(v)?,
        "recv-buffer" => c.recv_buffer = buffer(v)?,
        "tun-queue" => {
            linux_only(name)?;
            c.tun_queue = if v == "system" {
                None
            } else {
                Some(number(v, 2u32, 10_000)?)
            };
        }
        "timing" => {
            c.timing = match v {
                "on" => true,
                "off" => false,
                _ => return Err(format!("`{v}`: on or off")),
            };
        }
        "send-share" => {
            c.send_share = match v {
                "on" => true,
                "off" => false,
                _ => return Err(format!("`{v}`: on or off")),
            };
        }
        "bulk-share" => {
            c.bulk_share = match v {
                "on" => true,
                "off" => false,
                _ => return Err(format!("`{v}`: on or off")),
            };
        }
        "tun-drain" => {
            c.tun_drain = match v {
                "on" => true,
                "off" => false,
                _ => return Err(format!("`{v}`: on or off")),
            };
        }
        "tun-qdisc" => {
            linux_only(name)?;
            c.tun_qdisc = match v {
                "system" => None,
                "fq_codel" => Some(TunQdisc::FqCodel),
                "cake" => Some(TunQdisc::Cake),
                "pfifo_fast" => Some(TunQdisc::PfifoFast),
                _ => {
                    return Err(format!(
                        "`{v}`: the choices are system, fq_codel, cake and pfifo_fast"
                    ));
                }
            };
        }
        "role" => {
            c.role = match v {
                "member" => Role::Member,
                "hub" => Role::Hub,
                "signer" => Role::Signer,
                _ => return Err(format!("`{v}`: member, hub or signer")),
            };
        }
        "path-ceiling" => c.path_ceiling = Some(number(v, 1280usize, 9216)?),
        "state-dir" => c.state_dir = abs_path(v)?,
        "socket" => c.socket = abs_path(v)?,
        "log-file" => c.log_file = Some(abs_path(v)?),
        "user-socket" => c.user_socket = if v == "off" { None } else { Some(abs_path(v)?) },
        "metrics" => {
            c.metrics = if v == "off" {
                None
            } else {
                let a = socket_addr(v, "`metrics`")?;
                if !a.ip().is_loopback() {
                    return Err(format!(
                        "`{v}` is not a loopback address: the metrics endpoint listens on \
                         localhost only (127.0.0.1 or [::1])"
                    ));
                }
                Some(a)
            };
        }
        "log" => {
            c.log = match v {
                "info" => Level::Info,
                "debug" => Level::Debug,
                _ => return Err(format!("`{v}`: the levels are info and debug")),
            };
        }
        "longest-absence" => c.longest_absence = Some(number(v, 0u64, 999_999_999_999)?),
        "rotate-days" => c.rotate_days = number(v, 7u16, 365)?,
        "app-switch" => {
            c.app_switch = match v {
                "yes" => true,
                "no" => false,
                _ => return Err(format!("`{v}`: yes or no")),
            };
        }
        "allow-forwarding-host" => {
            c.allow_forwarding_host = match v {
                "yes" => true,
                "no" => false,
                _ => return Err(format!("`{v}`: yes or no")),
            };
        }
        "tunnel" => {
            c.tunnel = match v {
                "on" => true,
                "off" => false,
                _ => return Err(format!("`{v}`: on or off")),
            };
        }
        "signer-credential" => c.signer_credential = abs_path(v)?,
        "names" => {
            c.names = Some(match v.split_once(':') {
                None if v == "off" => Names::Off,
                None if v == "helper" => Names::Helper,
                Some(("hosts", p)) => Names::Hosts(abs_path(p)?),
                Some(("block", p)) => Names::Block(abs_path(p)?),
                _ => return Err(format!("`{v}`: off, helper, hosts:<path> or block:<path>")),
            })
        }
        "signer-key" => {
            c.signer_key_sealed = match v {
                "sealed" => true,
                "file" => false,
                _ => return Err(format!("`{v}`: sealed or file")),
            };
        }
        "dev-static-peers" => {
            dev_only(name)?;
            c.static_peers = Some(abs_path(v)?);
        }
        "dev-address-map" => {
            dev_only(name)?;
            if c.address_map.len() >= MAX_MAP {
                return Err(format!("at most {MAX_MAP} `dev-address-map` lines"));
            }
            let real = socket_addr(values[0], "the real address")?;
            let path = socket_addr(values[1], "the path address")?;
            c.address_map.push((real, path));
        }
        _ => unreachable!("every name in NAMES has an arm"),
    }
    Ok(())
}

fn check(c: &Config, seen: &[usize]) -> Result<(), ConfigError> {
    let whole = |what: String| ConfigError { line: 0, what };
    let line_of = |name: &str| NAMES.iter().position(|x| *x == name).map_or(0, |k| seen[k]);
    if line_of("network-id") == 0 {
        return Err(whole(
            "`network-id` is missing: add `network-id <64 hex digits>`".into(),
        ));
    }
    if c.mesh.is_empty() {
        return Err(whole(
            "no `mesh` prefix: add one, for example `mesh 198.18.0.0/15`".into(),
        ));
    }
    if c.addresses.is_empty() {
        return Err(whole(
            "no `address`: add this machine's tunnel address inside a mesh prefix".into(),
        ));
    }
    for a in &c.addresses {
        if !c.mesh.iter().any(|m| m.contains(*a)) {
            return Err(ConfigError {
                line: line_of("address"),
                what: format!("the address {a} is in no mesh prefix"),
            });
        }
    }
    if let Some(u) = &c.user_socket
        && (u.parent() == c.socket.parent() || u == &c.socket)
    {
        return Err(ConfigError {
            line: line_of("user-socket"),
            what: "`user-socket` is in the control socket's directory, which is root's alone \
                   (0700): give it a directory of its own"
                .into(),
        });
    }
    if !c.tunnel && c.role != Role::Signer {
        return Err(ConfigError {
            line: line_of("tunnel"),
            what: "`tunnel off` is for the signer's machine only (`role signer`): a hub or a \
                   member carries the tunnel"
                .into(),
        });
    }
    if c.signer_key_sealed && c.role != Role::Signer {
        return Err(ConfigError {
            line: line_of("signer-key"),
            what: "`signer-key sealed` is for the signer's machine only (`role signer`): no \
                   other machine holds a signer key"
                .into(),
        });
    }
    if line_of("signer-credential") != 0 && !c.signer_key_sealed {
        return Err(ConfigError {
            line: line_of("signer-credential"),
            what: "`signer-credential` without `signer-key sealed`: only a sealed signer key \
                   is kept there"
                .into(),
        });
    }
    if !c.address_map.is_empty() && c.static_peers.is_none() {
        return Err(ConfigError {
            line: line_of("dev-address-map"),
            what: "`dev-address-map` without `dev-static-peers`".into(),
        });
    }
    Ok(())
}

impl Config {
    /// Lane 0's sockets: the `listen` lines, or both families on the default port.
    pub fn listen_addrs(&self) -> Vec<SocketAddr> {
        if self.listen.is_empty() {
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_PORT),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), DEFAULT_PORT),
            ]
        } else {
            self.listen.clone()
        }
    }

    /// Lane `l`'s sockets: lane 0's ports plus `l`.
    pub fn lane_addrs(&self, l: u8) -> Vec<SocketAddr> {
        self.listen_addrs()
            .into_iter()
            .map(|a| SocketAddr::new(a.ip(), a.port().saturating_add(u16::from(l))))
            .collect()
    }

    /// The tunnel's IPv4 address, if it has one.
    pub fn ipv4(&self) -> Option<Ipv4Addr> {
        self.addresses.iter().find_map(|a| match a {
            IpAddr::V4(v) => Some(*v),
            IpAddr::V6(_) => None,
        })
    }

    /// The tunnel's IPv6 address, if it has one.
    pub fn ipv6(&self) -> Option<Ipv6Addr> {
        self.addresses.iter().find_map(|a| match a {
            IpAddr::V6(v) => Some(*v),
            IpAddr::V4(_) => None,
        })
    }

    /// True if a port below 1024 is configured (a socket or the metrics endpoint), which
    /// on Linux needs `CAP_NET_BIND_SERVICE` each time it is bound.
    pub fn low_port(&self) -> bool {
        let lanes = u16::from(self.lanes);
        self.listen_addrs()
            .iter()
            .any(|a| a.port() < 1024 || a.port().checked_add(lanes).is_none())
            || self.metrics.is_some_and(|m| m.port() < 1024)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0707070707070707070707070707070707070707070707070707070707070707";

    fn base() -> String {
        format!("network-id {ID}\naddress 198.18.0.1\nmesh 198.18.0.0/15\n")
    }

    #[test]
    fn the_documented_example_parses() {
        let text = format!(
            "# k5net daemon configuration\nnetwork-id {ID}\naddress 198.18.0.1\n\
             address 2001:2:0:5::1\nmesh 198.18.0.0/15\nmesh 2001:2::/48\n\
             listen 0.0.0.0:51820\nlisten [::]:51820\nmtu 1400\nlanes 1\n\
             metrics 127.0.0.1:9455\n"
        );
        let c = parse(&text).unwrap();
        assert_eq!(c.network_id, [7; 32]);
        assert_eq!(c.addresses.len(), 2);
        assert_eq!(c.ipv4(), Some("198.18.0.1".parse().unwrap()));
        assert_eq!(c.ipv6(), Some("2001:2:0:5::1".parse().unwrap()));
        assert_eq!(c.mesh.len(), 2);
        assert_eq!(c.metrics, Some("127.0.0.1:9455".parse().unwrap()));
        assert_eq!(c.mtu, 1400);
        assert_eq!(c.lane_addrs(2)[0], "0.0.0.0:51822".parse().unwrap());
        assert!(!c.low_port());
    }

    /// Relay §6: a hub's numbers are configuration. Each setting reaches the hub's
    /// `Config`, the defaults are §6's, and a value out of range is refused by its line.
    #[test]
    fn a_hubs_relay_limits_are_settings() {
        let b = base();
        let d = parse(&b).unwrap().relay.hub_config();
        assert_eq!(d, k5net_relay::hub::Config::default());
        assert_eq!((d.rate, d.depth), (100_000_000 / 8, 2_000_000));
        assert_eq!(
            (d.per_peer, d.total, d.link_rate),
            (1024, 65_536, 1_000_000_000)
        );
        let c = parse(&format!(
            "{b}role hub\nrelay-rate 40\nrelay-depth 100000\nrelay-sets-per-peer 3\n\
             relay-sets 7\nlink-rate 50\n"
        ))
        .unwrap()
        .relay
        .hub_config();
        assert_eq!(c.rate, 40_000_000 / 8);
        assert_eq!(c.depth, 100_000);
        assert_eq!((c.per_peer, c.total), (3, 7));
        assert_eq!(c.link_rate, 50_000_000);
        for bad in [
            "relay-rate 0",
            "relay-depth 0",
            "relay-sets-per-peer 0",
            "relay-sets 2000000",
            "link-rate 500000",
        ] {
            let e = parse(&format!("{b}{bad}\n")).unwrap_err().to_string();
            assert!(e.contains("out of range"), "{bad}: {e}");
        }
    }

    /// `tunnel off` is the signer's machine's alone: refused with every other role, by
    /// its line, and the default is on.
    #[test]
    fn tunnel_off_is_for_the_signer_only() {
        let b = base();
        assert!(parse(&b).unwrap().tunnel);
        assert!(
            parse(&format!("{b}role signer\ntunnel on\n"))
                .unwrap()
                .tunnel
        );
        let c = parse(&format!("{b}role signer\ntunnel off\n")).unwrap();
        assert!(!c.tunnel);
        assert_eq!(c.role, Role::Signer);
        for role in ["member", "hub"] {
            let e = parse(&format!("{b}role {role}\ntunnel off\n")).unwrap_err();
            assert_eq!(e.line, 5, "{role}: {e}");
            assert!(e.what.contains("signer's machine only"), "{role}: {e}");
        }
        // With no `role` line the role is member: refused too.
        let e = parse(&format!("{b}tunnel off\n")).unwrap_err();
        assert!(e.what.contains("signer's machine only"), "{e}");
        assert!(parse(&format!("{b}role signer\ntunnel no\n")).is_err());
        assert!(parse(&format!("{b}role signer\ntunnel off\ntunnel off\n")).is_err());
    }

    /// `signer-key sealed` is the signer's machine's alone, as `tunnel off` is; `file` is
    /// the default, and nothing else is read.
    #[test]
    fn a_sealed_signer_key_is_for_the_signer_only() {
        let b = base();
        assert!(!parse(&b).unwrap().signer_key_sealed);
        let c = parse(&format!("{b}role signer\nsigner-key sealed\n")).unwrap();
        assert!(c.signer_key_sealed);
        assert_eq!(
            c.sealed_dir, None,
            "found at start-up, never read from the file"
        );
        assert!(
            !parse(&format!("{b}role signer\nsigner-key file\n"))
                .unwrap()
                .signer_key_sealed
        );
        for role in ["member", "hub"] {
            let e = parse(&format!("{b}role {role}\nsigner-key sealed\n")).unwrap_err();
            assert_eq!(e.line, 5, "{role}: {e}");
            assert!(e.what.contains("signer's machine only"), "{role}: {e}");
        }
        let e = parse(&format!("{b}signer-key sealed\n")).unwrap_err();
        assert!(e.what.contains("signer's machine only"), "{e}");
        assert!(parse(&format!("{b}role signer\nsigner-key tpm\n")).is_err());
        assert_eq!(
            c.signer_credential,
            PathBuf::from("/etc/k5net-signer-credstore/signer-key.cred")
        );
        let c = parse(&format!(
            "{b}role signer\nsigner-key sealed\nsigner-credential /srv/x/signer.cred\n"
        ))
        .unwrap();
        assert_eq!(c.signer_credential, PathBuf::from("/srv/x/signer.cred"));
        let e = parse(&format!(
            "{b}role signer\nsigner-credential /srv/x/signer.cred\n"
        ))
        .unwrap_err();
        assert!(e.what.contains("without `signer-key sealed`"), "{e}");
        assert!(
            parse(&format!(
                "{b}role signer\nsigner-key sealed\nsigner-credential rel.cred\n"
            ))
            .is_err()
        );
        assert!(
            parse(&format!(
                "{b}role signer\nsigner-key sealed\nsigner-key sealed\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn defaults_with_comments_tabs_and_crlf() {
        let text = format!("  # header\r\n{}\r\n\t\r\nlanes\t3   # three\r\n", base());
        let c = parse(&text).unwrap();
        assert_eq!(c.lanes, 3);
        assert_eq!(c.helpers, 0);
        assert_eq!(c.mtu, DEFAULT_MTU);
        assert_eq!(c.metrics, None);
        assert_eq!(c.listen_addrs().len(), 2);
        assert_eq!(c.listen_addrs()[0].port(), DEFAULT_PORT);
        assert_eq!(c.recv_buffer, Some(4 << 20));
        assert_eq!(c.send_buffer, None);
        assert_eq!(c.state_dir, default_state_dir());
        assert_eq!(c.socket, default_socket());
        assert_eq!(c.user_socket, Some(default_user_socket()));
        assert_eq!(c.log, Level::Info);
        assert!(
            !c.allow_forwarding_host,
            "a forwarding host is refused by default"
        );
        assert_eq!(c.longest_absence, None, "the node's own default");
    }

    /// `rotate-days`: 90 unless set, 7 to 365, and never 0 (rotation is on
    /// for every machine).
    #[test]
    fn rotate_days_is_7_to_365_and_90_by_default() {
        assert_eq!(parse(&base()).unwrap().rotate_days, 90);
        for (text, days) in [("7", 7), ("30", 30), ("365", 365)] {
            let c = parse(&format!("{}rotate-days {text}\n", base())).unwrap();
            assert_eq!(c.rotate_days, days, "{text}");
        }
        for bad in ["0", "6", "366", "-1", "90d", "1e2"] {
            let e = parse(&format!("{}rotate-days {bad}\n", base())).unwrap_err();
            assert_eq!(e.line, 4, "{bad}: {e}");
        }
    }

    /// `longest-absence` (control §3.4, interface v2.11): seconds, a whole number, given
    /// once.
    #[test]
    fn longest_absence_is_seconds() {
        let c = parse(&format!(
            "{}longest-absence 86400
",
            base()
        ))
        .unwrap();
        assert_eq!(c.longest_absence, Some(86_400));
        let c = parse(&format!(
            "{}longest-absence 0
",
            base()
        ))
        .unwrap();
        assert_eq!(c.longest_absence, Some(0));
        for bad in ["30d", "-1", "1e6", "1000000000000"] {
            let e = parse(&format!(
                "{}longest-absence {bad}
",
                base()
            ))
            .unwrap_err();
            assert_eq!(e.line, 4, "{bad}: {e}");
        }
        let e = parse(&format!("{}longest-absence 1\nlongest-absence 2\n", base())).unwrap_err();
        assert_eq!(e.line, 5, "{e}");
    }

    /// `allow-forwarding-host` (policy §3.3, ruling P5): `yes` or `no`, nothing else.
    #[test]
    fn a_forwarding_host_is_allowed_only_when_said() {
        let c = parse(&format!("{}allow-forwarding-host yes\n", base())).unwrap();
        assert!(c.allow_forwarding_host);
        let c = parse(&format!("{}allow-forwarding-host no\n", base())).unwrap();
        assert!(!c.allow_forwarding_host);
        let e = parse(&format!("{}allow-forwarding-host on\n", base())).unwrap_err();
        assert_eq!(e.line, 4);
        assert!(e.what.contains("yes or no"), "{e}");
    }

    /// `app-switch`: the app may switch the tunnel unless the owner says `no`; nothing else
    /// is read as either.
    #[test]
    fn the_app_switches_the_tunnel_unless_the_owner_says_no() {
        let b = base();
        assert!(parse(&b).unwrap().app_switch, "yes by default");
        assert!(parse(&format!("{b}app-switch yes\n")).unwrap().app_switch);
        assert!(!parse(&format!("{b}app-switch no\n")).unwrap().app_switch);
        for bad in ["off", "No", "false", "0"] {
            let e = parse(&format!("{b}app-switch {bad}\n")).unwrap_err();
            assert_eq!(e.line, 4, "{bad}");
            assert!(e.what.contains("yes or no"), "{bad}: {e}");
        }
    }

    /// The app's socket: on by default in a directory of its own, `off`, or an absolute
    /// path that is not in the control socket's directory.
    #[test]
    fn the_user_socket_setting() {
        let b = base();
        assert_ne!(
            default_user_socket().parent(),
            default_socket().parent(),
            "the defaults are in two directories"
        );
        let c = parse(&format!("{b}user-socket off\n")).unwrap();
        assert_eq!(c.user_socket, None);
        let c = parse(&format!("{b}user-socket /run/x-app/k.sock\n")).unwrap();
        assert_eq!(c.user_socket, Some(PathBuf::from("/run/x-app/k.sock")));
        for (line, why) in [
            ("user-socket relative/k.sock", "is not an absolute path"),
            ("user-socket /run/x/../k.sock", "has a `..`"),
        ] {
            let e = parse(&format!("{b}{line}\n")).unwrap_err().to_string();
            assert!(e.contains(why), "{line}: {e}");
        }
        let e = parse(&format!(
            "{b}socket /run/x/c.sock\nuser-socket /run/x/u.sock\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(e.contains("in the control socket's directory"), "{e}");
    }

    /// The TUN's queue settings: Linux only; numbers in range, the named disciplines,
    /// and `system` for the kernel's own.
    #[test]
    fn the_tun_queue_settings() {
        let b = base();
        let c = parse(&b).unwrap();
        assert_eq!((c.tun_queue, c.tun_qdisc), (None, None));
        let r = parse(&format!("{b}tun-queue 64\ntun-qdisc fq_codel\n"));
        let r2 = parse(&format!("{b}tun-queue system\ntun-qdisc system\n"));
        if cfg!(target_os = "macos") {
            let e = r.unwrap_err().to_string();
            assert!(
                e.starts_with("line 4: `tun-queue` is a Linux setting"),
                "{e}"
            );
            assert!(r2.is_err());
            return;
        }
        let c = r.unwrap();
        assert_eq!(c.tun_queue, Some(64));
        assert_eq!(c.tun_qdisc, Some(TunQdisc::FqCodel));
        let c = r2.unwrap();
        assert_eq!((c.tun_queue, c.tun_qdisc), (None, None));
        assert_eq!(parse(&b).unwrap().tun_drain, DEFAULT_TUN_DRAIN);
        let c = parse(&format!("{b}tun-drain on\n")).unwrap();
        assert!(c.tun_drain);
        assert!(!parse(&format!("{b}tun-drain off\n")).unwrap().tun_drain);
        assert!(parse(&format!("{b}tun-drain yes\n")).is_err());
        assert!(parse(&b).unwrap().send_share);
        assert!(!parse(&format!("{b}send-share off\n")).unwrap().send_share);
        assert!(parse(&format!("{b}send-share 1\n")).is_err());
        assert!(!parse(&b).unwrap().timing);
        assert!(parse(&format!("{b}timing on\n")).unwrap().timing);
        assert_eq!(parse(&format!("{b}role hub\n")).unwrap().role, Role::Hub);
        assert_eq!(parse(&b).unwrap().role, Role::Member);
        assert!(parse(&format!("{b}role relay\n")).is_err());
        assert_eq!(
            parse(&format!("{b}path-ceiling 1400\n"))
                .unwrap()
                .path_ceiling,
            Some(1400)
        );
        assert!(parse(&format!("{b}path-ceiling 900\n")).is_err());
        assert!(parse(&format!("{b}timing yes\n")).is_err());
        assert!(parse(&b).unwrap().bulk_share);
        assert!(!parse(&format!("{b}bulk-share off\n")).unwrap().bulk_share);
        assert!(parse(&format!("{b}bulk-share 2\n")).is_err());
        let c = parse(&format!("{b}tun-qdisc cake\n")).unwrap();
        assert_eq!(c.tun_qdisc.map(|q| q.to_string()), Some("cake".into()));
        for (bad, want) in [
            ("tun-queue 1", "out of range: 2 to 10000"),
            ("tun-queue 10001", "out of range: 2 to 10000"),
            ("tun-queue lots", "is not a whole number"),
            (
                "tun-qdisc red",
                "the choices are system, fq_codel, cake and pfifo_fast",
            ),
        ] {
            let e = parse(&format!("{b}{bad}\n")).unwrap_err().to_string();
            assert!(e.contains(want), "{bad}: {e}");
        }
    }

    #[test]
    fn every_error_names_its_line_and_says_what_to_do() {
        let b = base();
        let cases: Vec<(String, &str)> = vec![
            (format!("{b}colour red"), "line 4: unknown setting `colour`"),
            (
                format!("{b}mtu 1400\nmtu 1400"),
                "line 5: `mtu` is given twice (first on line 4)",
            ),
            (format!("{b}mtu"), "line 4: `mtu` takes 1 value, not 0"),
            (
                format!("{b}mtu 1400 1500"),
                "line 4: `mtu` takes 1 value, not 2",
            ),
            (
                format!("{b}mtu 900"),
                "line 4: 900 is out of range: 1280 to 9000",
            ),
            (format!("{b}mtu -1"), "is not a whole number"),
            (format!("{b}mtu 99999999999999"), "is not a whole number"),
            (format!("{b}lanes 9"), "out of range: 1 to 8"),
            (
                format!("{b}nat-lanes 1"),
                "line 4: unknown setting `nat-lanes`",
            ),
            (format!("{b}helpers 4"), "out of range: 0 to 3"),
            (format!("{b}metrics 0.0.0.0:9455"), "not a loopback address"),
            (format!("{b}metrics 198.18.0.1:9455"), "localhost only"),
            (
                format!("{b}metrics [2001:2::1]:9455"),
                "not a loopback address",
            ),
            (format!("{b}metrics 127.0.0.1:0"), "a port other than 0"),
            (format!("{b}listen 192.0.2.4"), "is not ip:port"),
            (
                format!("{b}listen 0.0.0.0:1\nlisten 0.0.0.0:2"),
                "line 5: a second IPv4 `listen`",
            ),
            (
                format!("{b}address 198.18.0.2"),
                "line 4: a second IPv4 address",
            ),
            (format!("{b}address 198.18.0.2/24"), "no prefix length here"),
            (format!("{b}mesh 0.0.0.0/0"), "is a default route"),
            (format!("{b}mesh 198.18.0.1/15"), "host bits zero"),
            (
                format!("{b}mesh 198.18.4.0/24"),
                "overlaps the mesh prefix 198.18.0.0/15",
            ),
            (
                format!("{b}state-dir var/lib/k5net"),
                "not an absolute path",
            ),
            (format!("{b}socket /run/../tmp/s"), "has a `..`"),
            (format!("{b}log loud"), "the levels are info and debug"),
            (format!("{b}send-buffer 12"), "out of range"),
            (format!("{b}network-id abc"), "given twice"),
            (format!("{b}x\u{7}y 1"), "line 4: a control character"),
            (
                format!("network-id {ID}\nmesh 198.18.0.0/15\n"),
                "no `address`",
            ),
            (
                "address 198.18.0.1\nmesh 198.18.0.0/15\n".into(),
                "`network-id` is missing",
            ),
            (
                format!("network-id {ID}\naddress 198.18.0.1\n"),
                "no `mesh` prefix",
            ),
            (
                format!("network-id {ID}\naddress 2001:2::1\nmesh 198.18.0.0/15\n"),
                "line 2: the address 2001:2::1 is in no mesh prefix",
            ),
            (format!("network-id {ID}zz\n"), "line 1: `"),
            (
                format!("{b}{}", "#".repeat(2000)),
                "line 4: the line is 2000 bytes",
            ),
        ];
        for (text, want) in cases {
            let e = parse(&text).unwrap_err().to_string();
            assert!(e.contains(want), "{e:?} lacks {want:?}");
        }
        // The interface name, by platform.
        let e = parse(&format!("{b}interface K5!")).unwrap_err().to_string();
        assert!(e.starts_with("line 4: `K5!`"), "{e}");
    }

    #[test]
    fn bytes_that_are_not_text_or_too_many_are_refused() {
        let mut b = base().into_bytes();
        b.extend_from_slice(b"mtu \xff\n");
        assert_eq!(
            parse_bytes(&b).unwrap_err(),
            ConfigError {
                line: 4,
                what: "not UTF-8 text".into()
            }
        );
        let big = vec![b'#'; MAX_FILE + 1];
        assert_eq!(parse_bytes(&big).unwrap_err().line, 0);
    }

    #[test]
    fn the_development_settings_follow_the_build() {
        let text = format!(
            "{}dev-static-peers /etc/k5net/peers\ndev-address-map 127.0.0.1:5000 198.19.0.1:5000\n",
            base()
        );
        let r = parse(&text);
        if DEV {
            let c = r.unwrap();
            assert_eq!(c.static_peers, Some(PathBuf::from("/etc/k5net/peers")));
            assert_eq!(c.address_map.len(), 1);
            let e = parse(&format!(
                "{}dev-address-map 127.0.0.1:5000 198.19.0.1:5000\n",
                base()
            ))
            .unwrap_err();
            assert!(e.to_string().contains("without `dev-static-peers`"), "{e}");
        } else {
            let e = r.unwrap_err().to_string();
            assert!(
                e.starts_with("line 4: `dev-static-peers` is a development setting"),
                "{e}"
            );
            assert!(e.contains("signed roster") && !e.contains("phase 3"), "{e}");
        }
    }

    #[test]
    fn low_ports_are_noticed() {
        let c = parse(&format!("{}listen 0.0.0.0:500\n", base())).unwrap();
        assert!(c.low_port());
        let c = parse(&format!("{}metrics [::1]:80\n", base())).unwrap();
        assert!(c.low_port());
    }
}
