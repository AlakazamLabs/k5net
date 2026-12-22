//! Routes, the routing table and network-change events: the types both platforms share,
//! as plain code that builds everywhere.
//!
//! - [`Prefix`]: an address with its host bits clear, and a length.
//! - [`Route`]: one entry of the routing table, as `k5net doctor` and `join` print it.
//! - [`overlapping`]: the clash rule, "does any route the machine already has
//!   overlap prefix P?", on a table already read.
//! - [`Change`] and [`Changes`]: what one wake-up of an event socket says changed, in a
//!   fixed set that coalesces a burst and never grows (`spec/k5p-paths-v1.md` §9).
//! - [`RouteError`]: why the kernel refused a route.
//! - [`ParseError`]: why bytes from the kernel were refused; [`Refused`]: the last
//!   message an event parser refused, kept for printing.
//! - [`Snapshot`]: every link and address, read in full after events were lost.
//!
//! The kernel's own byte layouts are in [`crate::netlink`] (Linux) and
//! [`crate::pfroute`] (macOS); the system calls in `linux::route` and `macos::route`.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// A prefix: an address with its host bits clear, and its length in bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

fn mask4(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
}

fn mask6(len: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
}

impl Prefix {
    /// The prefix of length `len` that holds `addr` (its host bits are cleared): `None`
    /// if `len` is longer than the family's addresses.
    pub fn new(addr: IpAddr, len: u8) -> Option<Prefix> {
        let addr = match addr {
            IpAddr::V4(a) if len <= 32 => IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask4(len))),
            IpAddr::V6(a) if len <= 128 => IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask6(len))),
            _ => return None,
        };
        Some(Prefix { addr, len })
    }

    /// The prefix that is only `addr`: /32 or /128.
    pub fn host(addr: IpAddr) -> Prefix {
        let len = if addr.is_ipv6() { 128 } else { 32 };
        Prefix { addr, len }
    }

    /// The network address (host bits clear).
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The length in bits.
    pub fn length(&self) -> u8 {
        self.len
    }

    /// True for an IPv6 prefix.
    pub fn is_ipv6(&self) -> bool {
        self.addr.is_ipv6()
    }

    /// True for a default route's prefix (length 0).
    pub fn is_default(&self) -> bool {
        self.len == 0
    }

    /// True if `a` is in the prefix (same family, same first `length` bits).
    pub fn contains(&self, a: IpAddr) -> bool {
        match (self.addr, a) {
            (IpAddr::V4(n), IpAddr::V4(a)) => u32::from(a) & mask4(self.len) == u32::from(n),
            (IpAddr::V6(n), IpAddr::V6(a)) => u128::from(a) & mask6(self.len) == u128::from(n),
            _ => false,
        }
    }

    /// True if the two prefixes share an address: same family, and the shorter holds
    /// the longer's network address.
    pub fn overlaps(&self, o: &Prefix) -> bool {
        if self.len <= o.len {
            self.contains(o.addr)
        } else {
            o.contains(self.addr)
        }
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// A prefix that is not `address/length`, or whose length is too long for its family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixParseError;

impl fmt::Display for PrefixParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a prefix (address/length)")
    }
}

impl std::error::Error for PrefixParseError {}

impl FromStr for Prefix {
    type Err = PrefixParseError;

    /// `198.18.0.0/15` or `2001:2::/48`. Host bits are refused, so a typo is not
    /// silently widened: `198.18.0.1/15` is an error.
    fn from_str(s: &str) -> Result<Prefix, PrefixParseError> {
        let (a, l) = s.split_once('/').ok_or(PrefixParseError)?;
        let addr: IpAddr = a.parse().map_err(|_| PrefixParseError)?;
        if l.is_empty() || l.len() > 3 || !l.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PrefixParseError);
        }
        let len: u8 = l.parse().map_err(|_| PrefixParseError)?;
        let p = Prefix::new(addr, len).ok_or(PrefixParseError)?;
        if p.addr != addr {
            return Err(PrefixParseError);
        }
        Ok(p)
    }
}

/// What a route does with what it matches (Linux `rtm_type`; macOS from `RTF_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    /// Forwarded: to a gateway, or straight out of an interface.
    Unicast,
    /// An address of this machine.
    Local,
    /// A broadcast address.
    Broadcast,
    /// Multicast.
    Multicast,
    /// Dropped silently.
    Blackhole,
    /// Refused (unreachable or prohibited).
    Unreachable,
    /// Another Linux route type, by number.
    Other(u8),
}

/// One entry of the routing table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// What it matches.
    pub dst: Prefix,
    /// The next hop, if it goes through one; `None` for a route straight out of an
    /// interface.
    pub gateway: Option<IpAddr>,
    /// The interface it leaves by (0: none given).
    pub index: u32,
    /// That interface's name, where the table reader looked it up.
    pub ifname: Option<String>,
    /// The Linux routing table (254 is `main`, 255 `local`); 0 on macOS.
    pub table: u32,
    /// What it does.
    pub kind: RouteKind,
    /// The kernel's flags: `rtm_flags` on Linux, `RTF_*` on macOS.
    pub flags: u32,
    /// Who made it (Linux `rtm_protocol`: 2 the kernel, 3 boot, 4 static); 0 on macOS.
    pub protocol: u8,
    /// Its metric (Linux `RTA_PRIORITY`); 0 when none is given, and on macOS.
    pub metric: u32,
}

impl Route {
    /// A route to `dst` with nothing else known, for a parser to fill in.
    pub fn new(dst: Prefix) -> Route {
        Route {
            dst,
            gateway: None,
            index: 0,
            ifname: None,
            table: 0,
            kind: RouteKind::Unicast,
            flags: 0,
            protocol: 0,
            metric: 0,
        }
    }
}

impl fmt::Display for Route {
    /// One line, as `k5net doctor` and `join` print it:
    /// `198.18.0.0/15 via 198.18.0.1 dev eth0 (table 254, unicast)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.dst.is_default() {
            write!(f, "default ({})", self.dst)?;
        } else {
            write!(f, "{}", self.dst)?;
        }
        if let Some(g) = self.gateway {
            write!(f, " via {g}")?;
        }
        match (&self.ifname, self.index) {
            (Some(n), _) => write!(f, " dev {n}")?,
            (None, 0) => {}
            (None, i) => write!(f, " dev #{i}")?,
        }
        let kind = match self.kind {
            RouteKind::Unicast => "unicast".to_string(),
            RouteKind::Local => "local".to_string(),
            RouteKind::Broadcast => "broadcast".to_string(),
            RouteKind::Multicast => "multicast".to_string(),
            RouteKind::Blackhole => "blackhole".to_string(),
            RouteKind::Unreachable => "unreachable".to_string(),
            RouteKind::Other(t) => format!("type {t}"),
        };
        if self.table != 0 {
            write!(f, " (table {}, {kind})", self.table)
        } else {
            write!(f, " ({kind})")
        }
    }
}

/// The routes of `table` that overlap `p`: the clash rule, "`k5net join`
/// refuses if the mesh's range overlaps a route the machine already has".
///
/// - **Overlap** is either way: a route inside `p` (a LAN on part of the range), or a
///   route that holds all of `p` (a wider private route, as a corporate VPN pushes).
///   Both mean traffic for part of the range would have gone elsewhere before k5net.
/// - **Not counted:** default routes (length 0), which hold every prefix and are what
///   any machine has; routes of another family; and routes out of interface `tunnel`,
///   the mesh's own device (its own routes are not a clash with itself).
pub fn overlapping(table: &[Route], p: &Prefix, tunnel: Option<u32>) -> Vec<Route> {
    overlapping_for(table, p, tunnel, &[])
}

/// [`overlapping`], not counting a route that is only one of `own` (the tunnel's own
/// addresses) being this machine's: a host route (`/32`, `/128`) to one of them that is
/// local (`RouteKind::Local`, as macOS puts an interface's own address on `lo0`) or in
/// Linux's `local` table (255, where the kernel keeps each address's own routes). Such
/// a route is the tunnel's address itself, not a route that sends part of the mesh
/// elsewhere. A local route to an address that is not one of `own` still counts: some
/// other interface holds an address in the mesh.
pub fn overlapping_for(
    table: &[Route],
    p: &Prefix,
    tunnel: Option<u32>,
    own: &[IpAddr],
) -> Vec<Route> {
    table
        .iter()
        .filter(|r| !r.dst.is_default())
        .filter(|r| tunnel.is_none_or(|t| r.index != t))
        .filter(|r| r.dst.overlaps(p))
        .filter(|r| !is_own_address(r, own))
        .cloned()
        .collect()
}

/// True if `r` is one of `own`'s own host routes ([`overlapping_for`]).
fn is_own_address(r: &Route, own: &[IpAddr]) -> bool {
    let full = match r.dst.addr() {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    r.dst.length() == full
        && (r.kind == RouteKind::Local || r.table == LOCAL_TABLE)
        && own.contains(&r.dst.addr())
}

/// Linux's `local` routing table.
pub const LOCAL_TABLE: u32 = 255;

/// Why bytes from the kernel were refused. They are treated as untrusted: every
/// parser here refuses what doesn't fit its layout, and never panics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Shorter than its fixed header.
    Short,
    /// A length field that is too small, or runs past the bytes there are.
    Length,
    /// A message version this code doesn't read (`RTM_VERSION` is 5).
    Version(u8),
    /// An attribute or a socket address that doesn't fit its layout.
    Attr,
    /// A prefix length longer than its family's addresses, or a netmask that is not
    /// contiguous ones then zeros.
    Mask,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Short => f.write_str("a message shorter than its header"),
            ParseError::Length => f.write_str("a length field that doesn't fit"),
            ParseError::Version(v) => write!(f, "message version {v}, not 5"),
            ParseError::Attr => f.write_str("an attribute or address that doesn't fit"),
            ParseError::Mask => f.write_str("a prefix length or netmask that is not valid"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Why a route was not added, removed or found.
#[derive(Debug)]
pub enum RouteError {
    /// The route is there already (`EEXIST`).
    Exists,
    /// No such route (`ESRCH`, or `ENOENT`).
    NotFound,
    /// Not allowed: changing routes needs root or `CAP_NET_ADMIN` (`EPERM`, `EACCES`).
    Permission,
    /// No such interface (`ENODEV`, `ENXIO`).
    NoDevice,
    /// The kernel refused it with another error, by number.
    Kernel(i32),
    /// The arguments were refused before anything was sent.
    Invalid(&'static str),
    /// The kernel sent no answer in time.
    NoReply,
    /// The kernel's answer was malformed.
    Malformed(ParseError),
    /// A system call failed before the kernel could answer.
    Io(io::Error),
}

// The errno values, the same on Linux and Darwin (checked against `libc` by tests).
const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
const ENXIO: i32 = 6;
const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const ENODEV: i32 = 19;

impl RouteError {
    /// The error for the kernel's `errno` (positive).
    pub fn from_errno(e: i32) -> RouteError {
        match e {
            EEXIST => RouteError::Exists,
            ESRCH | ENOENT => RouteError::NotFound,
            EPERM | EACCES => RouteError::Permission,
            ENODEV | ENXIO => RouteError::NoDevice,
            e => RouteError::Kernel(e),
        }
    }

    /// The error for a failed system call: its `errno` read as [`RouteError::from_errno`]
    /// if it has one.
    pub fn from_io(e: io::Error) -> RouteError {
        match e.raw_os_error() {
            Some(n) if n != 0 => RouteError::from_errno(n),
            _ => RouteError::Io(e),
        }
    }
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouteError::Exists => f.write_str("the route exists already"),
            RouteError::NotFound => f.write_str("no such route"),
            RouteError::Permission => f.write_str("not permitted (root is needed)"),
            RouteError::NoDevice => f.write_str("no such interface"),
            RouteError::Kernel(e) => write!(
                f,
                "the kernel refused it: {}",
                io::Error::from_raw_os_error(*e)
            ),
            RouteError::Invalid(why) => write!(f, "refused before sending: {why}"),
            RouteError::NoReply => f.write_str("the kernel sent no answer in time"),
            RouteError::Malformed(e) => write!(f, "the kernel's answer was malformed: {e}"),
            RouteError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for RouteError {}

impl From<ParseError> for RouteError {
    fn from(e: ParseError) -> RouteError {
        RouteError::Malformed(e)
    }
}

/// One thing that changed, as an event socket said it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// An address of interface `index` appeared (`present`) or went away.
    Address {
        /// The interface.
        index: u32,
        /// The address.
        addr: IpAddr,
        /// True if it is there now.
        present: bool,
    },
    /// Interface `index` is now up and running, or not (or it went away).
    Link {
        /// The interface.
        index: u32,
        /// True if it is up and running now.
        up: bool,
    },
    /// A default route (length 0) appeared, went away or changed.
    DefaultRoute,
}

impl Change {
    /// True if `o` is about the same thing, so the later one replaces the earlier.
    fn same_subject(&self, o: &Change) -> bool {
        match (self, o) {
            (
                Change::Address {
                    index: a, addr: x, ..
                },
                Change::Address {
                    index: b, addr: y, ..
                },
            ) => a == b && x == y,
            (Change::Link { index: a, .. }, Change::Link { index: b, .. }) => a == b,
            (Change::DefaultRoute, Change::DefaultRoute) => true,
            _ => false,
        }
    }
}

/// The most changes one [`Changes`] holds.
pub const CHANGES_MAX: usize = 32;

/// What changed since the last read of an event socket: a fixed set, never a queue.
///
/// A burst of messages about one thing (an address added, then removed; a link flapping)
/// leaves one entry, with the last state. Past [`CHANGES_MAX`] subjects, or when the
/// kernel dropped messages, [`Changes::lost`] is set: the caller must then treat every
/// local address as possibly changed and read them again. For the path manager that is
/// the same event either way (`spec/k5p-paths-v1.md` §9, "a local address appears or
/// disappears").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Changes {
    list: [Change; CHANGES_MAX],
    n: usize,
    lost: bool,
}

impl Default for Changes {
    fn default() -> Self {
        Changes::new()
    }
}

impl Changes {
    /// None.
    pub const fn new() -> Changes {
        Changes {
            list: [Change::DefaultRoute; CHANGES_MAX],
            n: 0,
            lost: false,
        }
    }

    /// Empties it.
    pub fn clear(&mut self) {
        self.n = 0;
        self.lost = false;
    }

    /// Adds `c`, replacing an earlier change about the same subject; if it is full, sets
    /// [`Changes::lost`] instead.
    pub fn push(&mut self, c: Change) {
        if let Some(e) = self.list[..self.n].iter_mut().find(|e| e.same_subject(&c)) {
            *e = c;
        } else if self.n < CHANGES_MAX {
            self.list[self.n] = c;
            self.n += 1;
        } else {
            self.lost = true;
        }
    }

    /// Marks that some changes were not recorded.
    pub fn lose(&mut self) {
        self.lost = true;
    }

    /// The changes, in the order their subjects first appeared.
    pub fn as_slice(&self) -> &[Change] {
        &self.list[..self.n]
    }

    /// True if some changes were not recorded (module documentation).
    pub fn lost(&self) -> bool {
        self.lost
    }

    /// True if nothing changed and nothing was lost.
    pub fn is_empty(&self) -> bool {
        self.n == 0 && !self.lost
    }

    /// True if the path manager has a `Locals` event to handle: an address or a link
    /// changed, the default route changed, or something was lost.
    pub fn locals_changed(&self) -> bool {
        !self.is_empty()
    }
}

/// Counters of an event socket, since it was opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MonitorStats {
    /// Reads that returned a datagram.
    pub reads: u64,
    /// Messages found in them by their own length headers (refused ones included).
    pub messages: u64,
    /// Changes recorded (before coalescing).
    pub changes: u64,
    /// Messages about the tunnel's own interface, skipped.
    pub own: u64,
    /// Messages refused as malformed. Each is skipped by its own length header, and the
    /// messages after it are still read; the last one is kept ([`Refused`]).
    pub malformed: u64,
    /// Times messages were lost: the kernel dropped some (`ENOBUFS`), a datagram didn't
    /// fit the buffer, or a message's length header was impossible (zero, too small, or
    /// past the end of the read), so the rest of that read could not be found. Each sets
    /// [`Changes::lost`]: the caller then reads every address and link again (the
    /// monitors' `resync`). (A [`Changes`] that was full says so itself.)
    pub lost: u64,
    /// Link messages skipped because they said the state last reported (Linux:).
    pub repeats: u64,
}

/// The most bytes of a refused message [`Refused`] keeps.
pub const REFUSED_KEEP: usize = 512;

/// The last message an event parser refused, with why, kept in a fixed buffer (no
/// allocation) so a caller can print it: `k5net doctor`, and the host tests, which print
/// it in hex. A message longer than [`REFUSED_KEEP`] is kept cut short; [`Refused::len`]
/// is its whole length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    bytes: [u8; REFUSED_KEEP],
    kept: usize,
    len: usize,
    error: Option<ParseError>,
}

impl Default for Refused {
    fn default() -> Self {
        Refused::new()
    }
}

impl Refused {
    /// Nothing refused yet.
    pub const fn new() -> Refused {
        Refused {
            bytes: [0; REFUSED_KEEP],
            kept: 0,
            len: 0,
            error: None,
        }
    }

    /// Keeps `msg`, refused for `error`, in place of the last one.
    pub fn record(&mut self, msg: &[u8], error: ParseError) {
        self.kept = msg.len().min(REFUSED_KEEP);
        self.bytes[..self.kept].copy_from_slice(&msg[..self.kept]);
        self.len = msg.len();
        self.error = Some(error);
    }

    /// Why the last message was refused; `None` if none was.
    pub fn error(&self) -> Option<ParseError> {
        self.error
    }

    /// The bytes kept of the last refused message (at most [`REFUSED_KEEP`]).
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.kept]
    }

    /// The whole length of the last refused message.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if no message was refused.
    pub fn is_empty(&self) -> bool {
        self.error.is_none()
    }

    /// The kept bytes in lower-case hex, two digits a byte, no separators.
    pub fn hex(&self) -> String {
        let mut s = String::with_capacity(2 * self.kept);
        for b in self.bytes() {
            s.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
            s.push(char::from(b"0123456789abcdef"[usize::from(b & 0xf)]));
        }
        s
    }
}

impl fmt::Debug for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.error {
            None => f.write_str("Refused(none)"),
            Some(e) => write!(
                f,
                "Refused({e:?}, {} bytes{}: {})",
                self.len,
                if self.kept < self.len {
                    ", cut short"
                } else {
                    ""
                },
                self.hex()
            ),
        }
    }
}

/// What kind of link an interface is, as the link's own messages say (`RTM_NEWLINK`'s
/// `ifi_type` and `IFF_*` flags on Linux; `RTM_IFINFO`'s `ifi_type` and flags on macOS),
/// for the path manager's local addresses (Paths §7.1: "the addresses of other tunnels and
/// point-to-point interfaces" are no host candidates; a tunnel's are no path's source).
///
/// **What it can't tell:** a tunnel that shows itself as Ethernet (a TAP device, VXLAN, a
/// bridge to one) is `Normal`. The kernel names such links' drivers only in attributes
/// this parser does not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LinkKind {
    /// An ordinary link (Ethernet, Wi-Fi, and what this can't tell apart from them).
    #[default]
    Normal,
    /// A point-to-point link that is no tunnel (PPP: often a real uplink).
    PointToPoint,
    /// Another tunnel: a TUN, WireGuard, an IP-in-IP, SIT or GRE tunnel (Linux); a utun,
    /// an IPsec, GIF or 6to4 interface (macOS).
    Tunnel,
    /// Loopback.
    Loopback,
}

/// The most interfaces whose kind [`LinkKinds`] remembers.
pub const LINK_KINDS_MAX: usize = 64;

/// The kind last read for each interface, in a fixed table (nothing allocated as events
/// come): set by every link message, a repeat of the last state included, and by a full
/// read. Past [`LINK_KINDS_MAX`] interfaces the oldest entry is reused; an interface it
/// forgot is unknown (`None`) until its next link message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkKinds {
    index: [u32; LINK_KINDS_MAX],
    kind: [LinkKind; LINK_KINDS_MAX],
    n: usize,
    next: usize,
}

impl Default for LinkKinds {
    fn default() -> Self {
        LinkKinds::new()
    }
}

impl LinkKinds {
    /// Knowing nothing.
    pub const fn new() -> LinkKinds {
        LinkKinds {
            index: [0; LINK_KINDS_MAX],
            kind: [LinkKind::Normal; LINK_KINDS_MAX],
            n: 0,
            next: 0,
        }
    }

    /// Forgets everything.
    pub fn clear(&mut self) {
        self.n = 0;
        self.next = 0;
    }

    /// The kind last read for interface `index`.
    pub fn get(&self, index: u32) -> Option<LinkKind> {
        let k = self.index[..self.n].iter().position(|i| *i == index)?;
        Some(self.kind[k])
    }

    /// Interface `index` is of kind `kind`.
    pub fn set(&mut self, index: u32, kind: LinkKind) {
        if let Some(k) = self.index[..self.n].iter().position(|i| *i == index) {
            self.kind[k] = kind;
            return;
        }
        let k = if self.n < LINK_KINDS_MAX {
            self.n += 1;
            self.n - 1
        } else {
            let k = self.next;
            self.next = (self.next + 1) % LINK_KINDS_MAX;
            k
        };
        self.index[k] = index;
        self.kind[k] = kind;
    }

    /// Forgets interface `index` (it was deleted).
    pub fn forget(&mut self, index: u32) {
        if let Some(k) = self.index[..self.n].iter().position(|i| *i == index) {
            self.n -= 1;
            self.index[k] = self.index[self.n];
            self.kind[k] = self.kind[self.n];
            if self.next > self.n {
                self.next = 0;
            }
        }
    }

    /// Every interface it knows, with its kind.
    pub fn iter(&self) -> impl Iterator<Item = (u32, LinkKind)> + '_ {
        self.index[..self.n]
            .iter()
            .copied()
            .zip(self.kind[..self.n].iter().copied())
    }
}

/// What a full read of the interfaces found: every link with its state, and every IP
/// address. A monitor's `resync` returns it after messages were lost ([`Changes::lost`]),
/// for the path manager to compare with the local addresses it knows. Read by the same
/// message parsers as the events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Each link: its interface index, and whether it is up and running.
    pub links: Vec<(u32, bool)>,
    /// Each IP address, with its interface's index.
    pub addrs: Vec<(u32, IpAddr)>,
    /// Each link's kind ([`LinkKind`]), for the links of `links`.
    pub kinds: Vec<(u32, LinkKind)>,
    /// Messages of the read that were refused and skipped (none, normally).
    pub malformed: u64,
    /// The last of them.
    pub refused: Refused,
}

impl Snapshot {
    /// Leaves out everything about interface `index` (the tunnel's own).
    pub fn without(&mut self, index: u32) {
        self.links.retain(|(i, _)| *i != index);
        self.addrs.retain(|(i, _)| *i != index);
        self.kinds.retain(|(i, _)| *i != index);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn prefixes_clear_host_bits_and_parse_strictly() {
        let a = Prefix::new("198.18.7.9".parse().unwrap(), 15).unwrap();
        assert_eq!(a.to_string(), "198.18.0.0/15");
        assert_eq!(a, p("198.18.0.0/15"));
        assert_eq!(Prefix::new("198.18.7.9".parse().unwrap(), 33), None);
        assert_eq!(Prefix::new("2001:2::1".parse().unwrap(), 129), None);
        let d = Prefix::new("2001:2:0:7::9".parse().unwrap(), 0).unwrap();
        assert!(d.is_default() && d.addr() == IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(Prefix::host("198.18.0.1".parse().unwrap()).length(), 32);
        for bad in [
            "198.18.0.1/15",
            "198.18.0.0",
            "198.18.0.0/",
            "198.18.0.0/33",
            "198.18.0.0/+1",
            "198.18.0.0/0015",
            "2001:2::/129",
            "x/8",
            "",
        ] {
            assert_eq!(bad.parse::<Prefix>(), Err(PrefixParseError), "{bad}");
        }
        assert_eq!(p("2001:2::/48").to_string(), "2001:2::/48");
        assert_eq!(p("0.0.0.0/0").length(), 0);
    }

    #[test]
    fn overlap_is_either_way_and_never_across_families() {
        let mesh = p("198.18.0.0/15");
        assert!(mesh.overlaps(&p("198.19.4.0/24")), "inside");
        assert!(mesh.overlaps(&p("198.16.0.0/12")), "holds it");
        assert!(mesh.overlaps(&mesh));
        assert!(!mesh.overlaps(&p("198.20.0.0/16")));
        assert!(!mesh.overlaps(&p("198.17.255.0/24")));
        assert!(p("0.0.0.0/0").overlaps(&mesh));
        assert!(!mesh.overlaps(&p("2001:2::/48")));
        assert!(!p("::/0").overlaps(&mesh));
        let six = p("2001:2::/48");
        assert!(six.overlaps(&p("2001:2:0:9::/64")));
        assert!(six.overlaps(&p("2001::/16")));
        assert!(!six.overlaps(&p("2001:3::/48")));
        assert!(six.contains("2001:2::1".parse().unwrap()));
        assert!(!six.contains("198.18.0.1".parse().unwrap()));
    }

    #[test]
    fn the_clash_rule_skips_defaults_other_families_and_the_tunnel() {
        let mk = |s: &str, index: u32| Route {
            index,
            ..Route::new(p(s))
        };
        let table = vec![
            mk("0.0.0.0/0", 2),
            mk("::/0", 2),
            mk("198.18.4.0/24", 3),
            mk("198.16.0.0/12", 4),
            mk("198.19.0.0/16", 9),
            mk("192.0.2.0/24", 3),
            mk("2001:2::/64", 3),
        ];
        let got = overlapping(&table, &p("198.18.0.0/15"), Some(9));
        let dsts: Vec<String> = got.iter().map(|r| r.dst.to_string()).collect();
        assert_eq!(dsts, ["198.18.4.0/24", "198.16.0.0/12"]);
        let got = overlapping(&table, &p("198.18.0.0/15"), None);
        assert_eq!(
            got.len(),
            3,
            "the tunnel's route counts when no tunnel is named"
        );
        let got = overlapping(&table, &p("2001:2::/48"), None);
        assert_eq!(got.len(), 1);
        assert!(overlapping(&table, &p("203.0.113.0/24"), None).is_empty());
    }

    /// The tunnel's own addresses as the kernel lists them: macOS puts each on `lo0` as a
    /// local host route, and Linux keeps them (and a broadcast route) in table 255. None
    /// is a clash; the same kinds of route to an address that is not the tunnel's are,
    /// and so is any route wider than a host.
    #[test]
    fn the_clash_rule_skips_the_tunnels_own_local_routes() {
        let mk = |s: &str, index: u32, kind: RouteKind, table: u32| Route {
            index,
            kind,
            table,
            ..Route::new(p(s))
        };
        let own: [IpAddr; 2] = [
            "198.18.0.1".parse().unwrap(),
            "2001:2:0:5::1".parse().unwrap(),
        ];
        let table = vec![
            // macOS: the tunnel's own addresses on lo0 (index 1), local.
            mk("198.18.0.1/32", 1, RouteKind::Local, 0),
            mk("2001:2:0:5::1/128", 1, RouteKind::Local, 0),
            // Linux: table 255, local and broadcast, out of another index than the tunnel.
            mk("198.18.0.1/32", 7, RouteKind::Local, LOCAL_TABLE),
            mk("2001:2:0:5::1/128", 7, RouteKind::Unicast, LOCAL_TABLE),
            // Not ours: another address of the mesh held by some interface.
            mk("198.18.0.9/32", 1, RouteKind::Local, 0),
            mk("2001:2:0:5::9/128", 7, RouteKind::Local, LOCAL_TABLE),
            // Ours, but a plain unicast host route in the main table: a real route.
            mk("198.18.0.1/32", 3, RouteKind::Unicast, 254),
            // Wider than a host: a clash whatever its kind.
            mk("198.18.0.0/24", 1, RouteKind::Local, LOCAL_TABLE),
        ];
        let got = overlapping_for(&table, &p("198.18.0.0/15"), Some(9), &own);
        let dsts: Vec<String> = got.iter().map(|r| r.to_string()).collect();
        assert_eq!(
            dsts,
            [
                "198.18.0.9/32 dev #1 (local)",
                "198.18.0.1/32 dev #3 (table 254, unicast)",
                "198.18.0.0/24 dev #1 (table 255, local)",
            ]
        );
        let got = overlapping_for(&table, &p("2001:2:0:5::/64"), Some(9), &own);
        let dsts: Vec<String> = got.iter().map(|r| r.dst.to_string()).collect();
        assert_eq!(dsts, ["2001:2:0:5::9/128"]);
        // With no own addresses given, every one of them counts (the old rule).
        assert_eq!(overlapping(&table, &p("198.18.0.0/15"), Some(9)).len(), 5);
        assert_eq!(
            overlapping_for(&table, &p("2001:2:0:5::/64"), Some(9), &[]).len(),
            3
        );
    }

    #[test]
    fn a_route_prints_on_one_line() {
        let mut r = Route::new(p("198.18.0.0/15"));
        r.gateway = Some("198.18.0.1".parse().unwrap());
        r.index = 3;
        r.table = 254;
        assert_eq!(
            r.to_string(),
            "198.18.0.0/15 via 198.18.0.1 dev #3 (table 254, unicast)"
        );
        r.ifname = Some("eth0".into());
        r.table = 0;
        r.kind = RouteKind::Other(9);
        assert_eq!(
            r.to_string(),
            "198.18.0.0/15 via 198.18.0.1 dev eth0 (type 9)"
        );
        let d = Route::new(p("::/0"));
        assert_eq!(d.to_string(), "default (::/0) (unicast)");
    }

    #[test]
    fn errors_map_from_errno() {
        assert!(matches!(RouteError::from_errno(17), RouteError::Exists));
        assert!(matches!(RouteError::from_errno(3), RouteError::NotFound));
        assert!(matches!(RouteError::from_errno(2), RouteError::NotFound));
        assert!(matches!(RouteError::from_errno(1), RouteError::Permission));
        assert!(matches!(RouteError::from_errno(13), RouteError::Permission));
        assert!(matches!(RouteError::from_errno(19), RouteError::NoDevice));
        assert!(matches!(RouteError::from_errno(6), RouteError::NoDevice));
        assert!(matches!(RouteError::from_errno(22), RouteError::Kernel(22)));
        let e = RouteError::from_io(io::Error::from_raw_os_error(1));
        assert!(matches!(e, RouteError::Permission));
        let e = RouteError::from_io(io::ErrorKind::TimedOut.into());
        assert!(matches!(e, RouteError::Io(_)));
    }

    #[cfg(unix)]
    #[test]
    fn the_errno_values_are_this_platforms() {
        assert_eq!(EPERM, libc::EPERM);
        assert_eq!(ENOENT, libc::ENOENT);
        assert_eq!(ESRCH, libc::ESRCH);
        assert_eq!(ENXIO, libc::ENXIO);
        assert_eq!(EACCES, libc::EACCES);
        assert_eq!(EEXIST, libc::EEXIST);
        assert_eq!(ENODEV, libc::ENODEV);
    }

    #[test]
    fn a_refused_message_is_kept_cut_short_and_printed_in_hex() {
        let mut r = Refused::new();
        assert!(r.is_empty() && r.bytes().is_empty() && r.error().is_none());
        assert_eq!(format!("{r:?}"), "Refused(none)");
        r.record(&[0x0a, 0xff, 0x00], ParseError::Attr);
        assert_eq!(
            (r.len(), r.bytes(), r.error()),
            (3, &[0x0a, 0xff, 0][..], Some(ParseError::Attr))
        );
        assert_eq!(r.hex(), "0aff00");
        assert_eq!(format!("{r:?}"), "Refused(Attr, 3 bytes: 0aff00)");
        let long = vec![0x5a; REFUSED_KEEP + 9];
        r.record(&long, ParseError::Length);
        assert_eq!((r.len(), r.bytes().len()), (REFUSED_KEEP + 9, REFUSED_KEEP));
        assert!(format!("{r:?}").contains("cut short"));
        let mut s = Snapshot {
            links: vec![(1, true), (2, false)],
            addrs: vec![
                (1, "198.18.0.1".parse().unwrap()),
                (2, "2001:2::1".parse().unwrap()),
            ],
            ..Snapshot::default()
        };
        s.kinds = vec![(1, LinkKind::Normal), (2, LinkKind::Tunnel)];
        s.without(2);
        assert_eq!((s.links.len(), s.addrs.len()), (1, 1));
        assert_eq!(s.kinds, vec![(1, LinkKind::Normal)]);
    }

    /// The kind table: set, replaced, forgotten, and past its size the oldest reused (an
    /// interface it forgot is unknown, never another's kind).
    #[test]
    fn link_kinds_are_a_fixed_table() {
        let mut k = LinkKinds::new();
        assert_eq!(k.get(3), None);
        k.set(3, LinkKind::Tunnel);
        k.set(4, LinkKind::PointToPoint);
        k.set(3, LinkKind::Loopback);
        assert_eq!(
            (k.get(3), k.get(4)),
            (Some(LinkKind::Loopback), Some(LinkKind::PointToPoint))
        );
        k.forget(3);
        assert_eq!((k.get(3), k.get(4)), (None, Some(LinkKind::PointToPoint)));
        for i in 100..100 + LINK_KINDS_MAX as u32 {
            k.set(i, LinkKind::Tunnel);
        }
        assert_eq!(k.iter().count(), LINK_KINDS_MAX);
        assert_eq!(k.get(4), None, "the oldest was reused");
        assert_eq!(
            k.get(100 + LINK_KINDS_MAX as u32 - 1),
            Some(LinkKind::Tunnel)
        );
        k.clear();
        assert_eq!(k.iter().count(), 0);
    }

    #[test]
    fn changes_coalesce_and_never_grow() {
        let a = |i: u32, present: bool| Change::Address {
            index: i,
            addr: IpAddr::V4(Ipv4Addr::new(198, 18, 0, i as u8)),
            present,
        };
        let mut c = Changes::new();
        assert!(c.is_empty() && !c.locals_changed());
        c.push(a(1, true));
        c.push(Change::Link {
            index: 1,
            up: false,
        });
        c.push(a(1, false));
        c.push(Change::DefaultRoute);
        c.push(Change::Link { index: 1, up: true });
        c.push(Change::DefaultRoute);
        assert_eq!(
            c.as_slice(),
            &[
                a(1, false),
                Change::Link { index: 1, up: true },
                Change::DefaultRoute
            ]
        );
        assert!(!c.lost() && c.locals_changed());
        for i in 0..100 {
            c.push(a(i + 10, true));
        }
        assert_eq!(c.as_slice().len(), CHANGES_MAX);
        assert!(c.lost());
        c.clear();
        assert!(c.is_empty());
        c.lose();
        assert!(!c.is_empty() && c.as_slice().is_empty() && c.locals_changed());
    }
}
