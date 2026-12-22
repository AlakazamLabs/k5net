//! Routes through the utun, the routing table, and network-change events, by a
//! `PF_ROUTE` socket and `sysctl`, never by shelling out. The message layouts are in
//! [`crate::pfroute`]; the shared types in [`crate::route`].
//!
//! - **Changing a route** ([`add_route`], [`delete_route`]): one `RTM_ADD` or
//!   `RTM_DELETE` written to a routing socket of its own. The kernel refuses a bad
//!   request in the write itself (`EEXIST`, `ESRCH`, `EPERM` without root, ...); a
//!   request it takes comes back on the socket, found by `rtm_seq` and `rtm_pid`, with
//!   `RTF_DONE` or an `rtm_errno`. The route's form ([`RouteForm`]) is measured by the
//!   host tests: a utun is point to point, and with a route to the mesh's prefix through
//!   it the device needs no far end.
//! - **Reading the table** ([`table`], [`lookup`], [`clashes`]): `sysctl` with
//!   `NET_RT_DUMP`, or one `RTM_GET`. Neither needs root (measured on a macOS 26.4.1
//!   compute node).
//! - **Events** ([`Monitor`]): a non-blocking routing socket, which the kernel sends
//!   every routing message to: `RTM_NEWADDR`, `RTM_DELADDR`, `RTM_IFINFO` and route
//!   changes carry the facts the path manager needs with libc alone. The design names
//!   `nw_path_monitor` (Network.framework); see, for why this is
//!   used instead and what it does not say.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use libc::c_int;

use super::sys;
use crate::pfroute::{self, Gateway};
use crate::route::{
    Changes, LinkKind, LinkKinds, MonitorStats, ParseError, Prefix, Refused, Route, RouteError,
    Snapshot, overlapping,
};

/// `NET_RT_DUMP`, `<sys/socket.h>`.
const NET_RT_DUMP: c_int = 1;
/// `NET_RT_IFLIST`, `<sys/socket.h>`: every interface (`RTM_IFINFO`) and its addresses
/// (`RTM_NEWADDR`).
const NET_RT_IFLIST: c_int = 3;
/// `NET_RT_IFLIST2`, `<sys/socket.h>`: the same with `RTM_IFINFO2` (64-bit counters).
const NET_RT_IFLIST2: c_int = 6;
/// How long a request waits for the kernel's answer.
const ANSWER_WAIT: Duration = Duration::from_secs(2);
/// The most messages read while waiting for an answer: a routing socket sees every
/// routing message of the machine, so the answer may come after others.
const ANSWER_READS: usize = 4096;

static SEQ: AtomicI32 = AtomicI32::new(1);

fn next_seq() -> i32 {
    SEQ.fetch_add(1, Ordering::Relaxed)
}

fn pid() -> i32 {
    std::process::id() as i32
}

/// How a route through the utun names it. The kernel's acceptance of each is what the
/// host tests measure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteForm {
    /// The gateway is the interface's link address (a `sockaddr_dl` with its index), no
    /// `RTF_GATEWAY`: what `route add -net <dst> -interface utunN` sends. An ordinary
    /// route, for every socket.
    Link,
    /// The same, scoped to the interface (`RTF_IFSCOPE`, `rtm_index`): only sockets
    /// bound to it (`IP_BOUND_IF`) use it.
    IfScope,
}

fn routing_socket() -> io::Result<File> {
    let fd = sys::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC)?;
    sys::set_nonblocking(&fd)?;
    Ok(File::from(fd))
}

/// Writes `msg` (type `ty`, sequence `seq`) and returns the kernel's answer to it.
fn request(msg: &[u8], ty: u8, seq: i32) -> Result<Vec<u8>, RouteError> {
    let mut f = routing_socket().map_err(RouteError::Io)?;
    let n = loop {
        match f.write(msg) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            r => break r.map_err(RouteError::from_io)?,
        }
    };
    if n != msg.len() {
        return Err(RouteError::Io(io::ErrorKind::WriteZero.into()));
    }
    let mut buf = vec![0u8; 8192];
    let deadline = Instant::now() + ANSWER_WAIT;
    for _ in 0..ANSWER_READS {
        let n = match f.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(RouteError::NoReply);
                }
                let ms = left.as_millis().clamp(1, 60_000) as i32;
                sys::poll_readable(&[f.as_fd()], ms).map_err(RouteError::Io)?;
                continue;
            }
            Err(e) => return Err(RouteError::Io(e)),
        };
        for m in pfroute::messages(&buf[..n]) {
            let m = m?;
            if !pfroute::is_reply(m, ty, seq, pid()) {
                continue;
            }
            let r = pfroute::parse_rt(m)?;
            if r.errno != 0 {
                return Err(RouteError::from_errno(r.errno));
            }
            return Ok(m.to_vec());
        }
    }
    Err(RouteError::NoReply)
}

fn change(ty: u8, dst: &Prefix, index: u32, form: RouteForm) -> Result<(), RouteError> {
    if index == 0 {
        return Err(RouteError::Invalid("interface index 0"));
    }
    let seq = next_seq();
    let (flags, scope) = match form {
        RouteForm::Link => (pfroute::RTF_UP | pfroute::RTF_STATIC, 0),
        RouteForm::IfScope => (
            pfroute::RTF_UP | pfroute::RTF_STATIC | pfroute::RTF_IFSCOPE,
            index,
        ),
    };
    let mut msg = [0u8; pfroute::MESSAGE_MAX];
    let n = pfroute::route_message(
        &mut msg,
        ty,
        seq,
        pid(),
        dst,
        Some(Gateway::Link(index)),
        flags,
        scope,
    )
    .ok_or(RouteError::Invalid("an interface index past 16 bits"))?;
    request(&msg[..n], ty, seq).map(|_| ())
}

/// Adds the route to `dst` straight out of interface `index` (the utun's,
/// [`Utun::index`](super::Utun::index)) in `form`. Needs root; an existing route to the
/// same prefix is [`RouteError::Exists`].
pub fn add_route(dst: &Prefix, index: u32, form: RouteForm) -> Result<(), RouteError> {
    change(pfroute::RTM_ADD, dst, index, form)
}

/// Removes the route to `dst` out of interface `index`, given in the form it was added
/// in; none there is [`RouteError::NotFound`].
pub fn delete_route(dst: &Prefix, index: u32, form: RouteForm) -> Result<(), RouteError> {
    change(pfroute::RTM_DELETE, dst, index, form)
}

/// The route the kernel would use to reach `addr` (`route get`), with its interface's
/// name. No route is [`RouteError::NotFound`].
pub fn lookup(addr: IpAddr) -> Result<Route, RouteError> {
    let seq = next_seq();
    let mut msg = [0u8; pfroute::MESSAGE_MAX];
    let n = pfroute::route_message(
        &mut msg,
        pfroute::RTM_GET,
        seq,
        pid(),
        &Prefix::host(addr),
        None,
        0,
        0,
    )
    .ok_or(RouteError::Invalid("the request doesn't fit its buffer"))?;
    let answer = request(&msg[..n], pfroute::RTM_GET, seq)?;
    let m = pfroute::parse_rt(&answer)?;
    let mut r = pfroute::route_of(&m)?.ok_or(RouteError::Malformed(ParseError::Attr))?;
    r.ifname = if_name(r.index).ok();
    Ok(r)
}

/// Every IPv4 and IPv6 route (`sysctl` `NET_RT_DUMP`), each with its interface's name
/// where it has one. Needs no root. Neighbour entries the kernel cloned
/// (`RTF_WASCLONED`, `RTF_LLINFO`) are routes here too, as `netstat -rn` lists them.
pub fn table() -> Result<Vec<Route>, RouteError> {
    let mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, NET_RT_DUMP, 0];
    let dump = sys::sysctl_read(&mib).map_err(RouteError::Io)?;
    let mut routes = Vec::new();
    for m in pfroute::messages(&dump) {
        let m = pfroute::parse_rt(m?)?;
        if let Some(r) = pfroute::route_of(&m)? {
            routes.push(r);
        }
    }
    let mut names: Vec<(u32, Option<String>)> = Vec::new();
    for r in routes.iter_mut().filter(|r| r.index != 0) {
        let name = match names.iter().find(|(i, _)| *i == r.index) {
            Some((_, n)) => n.clone(),
            None => {
                let n = if_name(r.index).ok();
                names.push((r.index, n.clone()));
                n
            }
        };
        r.ifname = name;
    }
    Ok(routes)
}

/// The routes the machine has that overlap `p`, the clash rule
/// ([`overlapping`]): not default routes, not routes out of interface `tunnel` (the
/// mesh's own utun, when it is up).
pub fn clashes(p: &Prefix, tunnel: Option<u32>) -> Result<Vec<Route>, RouteError> {
    Ok(overlapping(&table()?, p, tunnel))
}

/// [`clashes`], not counting the machine's own host routes to `own`, the tunnel's own
/// addresses ([`crate::route::overlapping_for`]).
pub fn clashes_for(
    p: &Prefix,
    tunnel: Option<u32>,
    own: &[std::net::IpAddr],
) -> Result<Vec<Route>, RouteError> {
    Ok(crate::route::overlapping_for(&table()?, p, tunnel, own))
}

/// The bytes of a `sysctl` interface dump: `NET_RT_IFLIST`, or `NET_RT_IFLIST2` if
/// `two`. Its `RTM_IFINFO` and `RTM_NEWADDR` messages are the routing socket's, padded
/// (`rt_msg2`), so a dump is also the source of real kernel messages for the parser's
/// tests. Needs no root.
pub fn interface_dump(two: bool) -> io::Result<Vec<u8>> {
    let which = if two { NET_RT_IFLIST2 } else { NET_RT_IFLIST };
    sys::sysctl_read(&[libc::CTL_NET, libc::PF_ROUTE, 0, 0, which, 0])
}

/// Every link with its state, and every IPv4 and IPv6 address: a `NET_RT_IFLIST` dump,
/// read by the event parsers ([`pfroute::snapshot_dump`]). What the data loop reads after
/// events were lost ([`Monitor::resync`]). Needs no root.
pub fn snapshot() -> Result<Snapshot, RouteError> {
    let dump = interface_dump(false).map_err(RouteError::Io)?;
    let mut snap = Snapshot::default();
    pfroute::snapshot_dump(&dump, &mut snap)?;
    Ok(snap)
}

/// The name of interface `index` (`if_indextoname(3)`).
pub fn if_name(index: u32) -> io::Result<String> {
    sys::if_name(index)
}

/// The bytes of one read of the event socket: one routing message, which is far
/// smaller; a longer one is counted as malformed.
pub const EVENT_BUF: usize = 8 << 10;
/// The most messages one [`Monitor::read`] takes, so a flood can't hold the loop; the
/// socket stays readable for the next poll.
pub const READS_MAX: usize = 256;

/// The event socket: a non-blocking routing socket, for the data loop's poll(2).
pub struct Monitor {
    file: File,
    buf: Box<[u8]>,
    ignore: Option<u32>,
    /// Each interface's kind of link, from every `RTM_IFINFO` (Paths §7.1).
    kinds: LinkKinds,
    changes: Changes,
    stats: MonitorStats,
    refused: Refused,
}

impl Monitor {
    /// Opens the event socket. Needs no root. Its receive buffer is asked for 256 KB,
    /// so a burst is held until the loop reads it.
    pub fn open() -> io::Result<Monitor> {
        let fd = sys::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC)?;
        sys::setsockopt_int(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, 256 << 10)?;
        Monitor::from_fd(fd)
    }

    /// A monitor reading routing messages from `fd`, any datagram socket (for tests, one
    /// end of a Unix datagram pair). Makes it non-blocking.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Monitor> {
        sys::set_nonblocking(&fd)?;
        Ok(Monitor {
            file: File::from(fd),
            buf: vec![0u8; EVENT_BUF].into_boxed_slice(),
            ignore: None,
            kinds: LinkKinds::new(),
            changes: Changes::new(),
            stats: MonitorStats::default(),
            refused: Refused::new(),
        })
    }

    /// Skips every message about interface `index` (the tunnel's own, so changing the
    /// utun doesn't feed back into the loop); `None` skips nothing.
    pub fn set_ignore(&mut self, index: Option<u32>) {
        self.ignore = index;
    }

    /// Reads what is waiting (at most [`READS_MAX`] messages, never blocking) and returns
    /// what changed: empty if nothing did. A burst is one [`Changes`]. A message that
    /// doesn't parse is counted, kept ([`Monitor::last_refused`]) and skipped
    /// ([`pfroute::events`]). `ENOBUFS`, or a length that can't be followed, sets
    /// [`Changes::lost`]; the caller then calls [`Monitor::resync`]. Allocates nothing.
    pub fn read(&mut self) -> io::Result<&Changes> {
        self.changes.clear();
        for _ in 0..READS_MAX {
            match (&self.file).read(&mut self.buf) {
                Ok(0) => break,
                Ok(n) => {
                    self.stats.reads += 1;
                    pfroute::events(
                        &self.buf[..n],
                        self.ignore,
                        &mut self.changes,
                        &mut self.stats,
                        &mut self.refused,
                    );
                    pfroute::link_kinds(&self.buf[..n], self.ignore, &mut self.kinds);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    self.stats.lost += 1;
                    self.changes.lose();
                }
                Err(e) => return Err(e),
            }
        }
        Ok(&self.changes)
    }

    /// The counters.
    pub fn stats(&self) -> MonitorStats {
        self.stats
    }

    /// The last message refused as malformed, with why (for `k5net doctor`, and the host
    /// tests, which print it in hex).
    pub fn last_refused(&self) -> &Refused {
        &self.refused
    }

    /// Reads every link and address in full ([`snapshot`]), for the caller to use after
    /// a read whose [`Changes::lost`] was set, leaving out the tunnel's own interface.
    /// Allocates (it is not the steady state).
    pub fn resync(&mut self) -> Result<Snapshot, RouteError> {
        let mut snap = snapshot()?;
        if let Some(i) = self.ignore {
            snap.without(i);
        }
        self.kinds.clear();
        for (index, kind) in &snap.kinds {
            self.kinds.set(*index, *kind);
        }
        Ok(snap)
    }

    /// The kind of link interface `index` is, as its last `RTM_IFINFO` or the last full
    /// read said (Paths §7.1); `None` if none has said.
    pub fn link_kind(&self, index: u32) -> Option<LinkKind> {
        self.kinds.get(index)
    }
}

impl AsFd for Monitor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl AsRawFd for Monitor {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};
    use std::os::unix::net::UnixDatagram;

    use super::*;
    use crate::route::{Change, RouteKind};

    /// The layouts `crate::pfroute` writes out, against the `libc` crate's structures on
    /// this platform (and so against what the probe's C compiler gave).
    #[test]
    fn the_layouts_are_the_platforms() {
        assert_eq!(size_of::<libc::rt_msghdr>(), pfroute::RT_MSGHDR_LEN);
        assert_eq!(offset_of!(libc::rt_msghdr, rtm_index), 4);
        assert_eq!(offset_of!(libc::rt_msghdr, rtm_flags), 8);
        assert_eq!(offset_of!(libc::rt_msghdr, rtm_addrs), 12);
        assert_eq!(offset_of!(libc::rt_msghdr, rtm_pid), 16);
        assert_eq!(offset_of!(libc::rt_msghdr, rtm_seq), 20);
        assert_eq!(offset_of!(libc::rt_msghdr, rtm_errno), 24);
        assert_eq!(offset_of!(libc::rt_msghdr, rtm_rmx), 36);
        assert_eq!(size_of::<libc::ifa_msghdr>(), pfroute::IFA_MSGHDR_LEN);
        assert_eq!(offset_of!(libc::ifa_msghdr, ifam_addrs), 4);
        assert_eq!(offset_of!(libc::ifa_msghdr, ifam_index), 12);
        assert_eq!(size_of::<libc::if_msghdr>(), pfroute::IF_MSGHDR_LEN);
        assert_eq!(offset_of!(libc::if_msghdr, ifm_flags), 8);
        assert_eq!(offset_of!(libc::if_msghdr, ifm_index), 12);
        assert_eq!(size_of::<libc::sockaddr_dl>(), pfroute::SOCKADDR_DL_LEN);
        assert_eq!(offset_of!(libc::sockaddr_dl, sdl_index), 2);
        assert_eq!(libc::RTM_VERSION, c_int::from(pfroute::RTM_VERSION));
        for (a, b) in [
            (libc::RTM_ADD, pfroute::RTM_ADD),
            (libc::RTM_DELETE, pfroute::RTM_DELETE),
            (libc::RTM_CHANGE, pfroute::RTM_CHANGE),
            (libc::RTM_GET, pfroute::RTM_GET),
            (libc::RTM_NEWADDR, pfroute::RTM_NEWADDR),
            (libc::RTM_DELADDR, pfroute::RTM_DELADDR),
            (libc::RTM_IFINFO, pfroute::RTM_IFINFO),
        ] {
            assert_eq!(a, c_int::from(b));
        }
        for (a, b) in [
            (libc::RTA_DST, pfroute::RTA_DST),
            (libc::RTA_GATEWAY, pfroute::RTA_GATEWAY),
            (libc::RTA_NETMASK, pfroute::RTA_NETMASK),
            (libc::RTA_IFP, pfroute::RTA_IFP),
            (libc::RTA_IFA, pfroute::RTA_IFA),
            (libc::RTF_UP, pfroute::RTF_UP),
            (libc::RTF_GATEWAY, pfroute::RTF_GATEWAY),
            (libc::RTF_HOST, pfroute::RTF_HOST),
            (libc::RTF_DONE, pfroute::RTF_DONE),
            (libc::RTF_STATIC, pfroute::RTF_STATIC),
            (libc::RTF_LLINFO, pfroute::RTF_LLINFO),
            (libc::RTF_WASCLONED, pfroute::RTF_WASCLONED),
            (libc::RTF_IFSCOPE, pfroute::RTF_IFSCOPE),
            (libc::RTF_LOCAL, pfroute::RTF_LOCAL),
            (libc::RTF_BROADCAST, pfroute::RTF_BROADCAST),
            (libc::RTF_MULTICAST, pfroute::RTF_MULTICAST),
            (libc::RTF_BLACKHOLE, pfroute::RTF_BLACKHOLE),
            (libc::RTF_REJECT, pfroute::RTF_REJECT),
            (libc::RTF_DYNAMIC, pfroute::RTF_DYNAMIC),
        ] {
            assert_eq!(a, b);
        }
        assert_eq!(libc::AF_LINK, c_int::from(pfroute::AF_LINK));
        assert_eq!(libc::NET_RT_DUMP, NET_RT_DUMP);
        assert_eq!(libc::NET_RT_IFLIST, NET_RT_IFLIST);
        assert_eq!(libc::NET_RT_IFLIST2, NET_RT_IFLIST2);
    }

    /// The dump needs no root and every message of it parses; it holds the loopback
    /// routes and, if the kernel's lookup of 0.0.0.0 finds a default route (an
    /// `RTM_GET`, a different path in the kernel), a default route.
    #[test]
    fn the_table_is_read_without_root() {
        let t = table().unwrap();
        assert!(!t.is_empty());
        assert!(
            t.iter()
                .any(|r| r.dst == Prefix::host("127.0.0.1".parse().unwrap())
                    && r.ifname.as_deref() == Some("lo0")),
            "no 127.0.0.1 route on lo0"
        );
        let default = match lookup("0.0.0.0".parse().unwrap()) {
            Ok(r) => r.dst.is_default(),
            Err(RouteError::NotFound) => false,
            Err(e) => panic!("RTM_GET of 0.0.0.0: {e}"),
        };
        let found = t.iter().any(|r| r.dst.is_default() && !r.dst.is_ipv6());
        println!(
            "routes: {} (IPv6: {}), a default route by RTM_GET: {default}, in the dump: {found}",
            t.len(),
            t.iter().filter(|r| r.dst.is_ipv6()).count()
        );
        if default {
            assert!(found, "RTM_GET found a default route; the dump didn't");
        }
        let lo = clashes(&"127.0.0.0/8".parse().unwrap(), None).unwrap();
        assert!(
            lo.iter()
                .all(|r| r.dst.overlaps(&"127.0.0.0/8".parse().unwrap()))
        );
        assert!(!lo.is_empty());
    }

    #[test]
    fn a_lookup_of_loopback_goes_out_of_lo0() {
        let r = lookup("127.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(r.ifname.as_deref(), Some("lo0"));
        assert!(r.dst.contains("127.0.0.1".parse().unwrap()));
        assert_eq!(r.kind, RouteKind::Local, "{r}");
        let r6 = lookup("::1".parse().unwrap()).unwrap();
        assert_eq!(r6.ifname.as_deref(), Some("lo0"));
    }

    /// Changing a route without root is refused in the write, typed. With root, the
    /// index (one no interface has) is refused instead. Either way nothing changes.
    #[test]
    fn changing_a_route_is_refused_with_a_typed_error() {
        let p: Prefix = "198.18.255.0/24".parse().unwrap();
        for form in [RouteForm::Link, RouteForm::IfScope] {
            for r in [add_route(&p, 0x7ff0, form), delete_route(&p, 0x7ff0, form)] {
                match (sys::is_root(), r) {
                    (false, Err(RouteError::Permission)) => {}
                    (true, Err(_)) => {}
                    (root, r) => panic!("root={root} {form:?}: {r:?}"),
                }
            }
        }
        assert!(matches!(
            add_route(&p, 0, RouteForm::Link),
            Err(RouteError::Invalid(_))
        ));
        assert!(matches!(
            add_route(&p, 70_000, RouteForm::Link),
            Err(RouteError::Invalid(_))
        ));
    }

    /// The event socket opens without root and sees the kernel's messages: the answer
    /// to a lookup made on another socket, and the echo of a refused change, reach every
    /// routing socket. They change nothing, and parse.
    #[test]
    fn the_event_socket_sees_other_sockets_requests() {
        let mut m = Monitor::open().unwrap();
        lookup("127.0.0.1".parse().unwrap()).unwrap();
        let _ = add_route(&"198.18.255.0/24".parse().unwrap(), 0x7ff0, RouteForm::Link);
        let until = Instant::now() + Duration::from_secs(5);
        while m.stats().messages == 0 && Instant::now() < until {
            sys::poll_readable(&[m.as_fd()], 200).unwrap();
            m.read().unwrap();
        }
        let st = m.stats();
        println!("event socket: {st:?}");
        assert!(st.messages >= 1, "no routing message arrived in 5 s");
        assert_eq!(st.malformed, 0);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    type Facts = (Vec<(u32, bool)>, Vec<(u32, IpAddr)>);

    /// The links and addresses of a `sysctl` interface dump, each message fed alone
    /// through the event parser (`pfroute::events`): every `RTM_IFINFO` and
    /// `RTM_NEWADDR` must parse and give exactly the change it describes. Optionally
    /// prints lo0's messages and the first IPv6 address message of a utun in hex
    /// (fixtures and fuzz seeds).
    fn dump_through_the_event_parser(two: bool, print: bool) -> Facts {
        let lo0 = sys::if_index("lo0").unwrap();
        let dump = interface_dump(two).unwrap();
        let (mut links, mut addrs) = (Vec::new(), Vec::new());
        let mut utun_shown = false;
        let mut kinds = [0usize; 256];
        for msg in pfroute::messages(&dump) {
            let msg = msg.expect("a dump message's length");
            assert_eq!(msg[2], pfroute::RTM_VERSION);
            kinds[usize::from(msg[3])] += 1;
            let mut out = Changes::new();
            let mut st = MonitorStats::default();
            let mut refused = Refused::new();
            pfroute::events(msg, None, &mut out, &mut st, &mut refused);
            assert!(
                st.malformed == 0 && st.lost == 0 && refused.is_empty(),
                "the event parser refused a real kernel message: {st:?} {refused:?}"
            );
            // The index, read here from the fixed header: ifm_index and ifam_index are
            // both at 12 (<net/if.h>).
            let index = u32::from(u16::from_ne_bytes([msg[12], msg[13]]));
            let c = out.as_slice();
            match (msg[3], c) {
                (pfroute::RTM_IFINFO, [Change::Link { index: i, up }]) => {
                    assert_eq!(*i, index);
                    links.push((*i, *up));
                }
                (
                    pfroute::RTM_NEWADDR,
                    [
                        Change::Address {
                            index: i,
                            addr,
                            present: true,
                        },
                    ],
                ) => {
                    assert_eq!(*i, index);
                    addrs.push((*i, *addr));
                    if print
                        && !utun_shown
                        && addr.is_ipv6()
                        && if_name(index).is_ok_and(|n| n.starts_with("utun"))
                    {
                        utun_shown = true;
                        println!("FIXTURE macos utun newaddr {}", hex(msg));
                    }
                }
                (pfroute::RTM_NEWADDR, []) => {} // an address that is not IP
                (pfroute::RTM_IFINFO, _) | (pfroute::RTM_NEWADDR, _) => {
                    panic!("{c:?} from {}", hex(msg))
                }
                (_, []) => {} // RTM_IFINFO2, RTM_NEWMADDR(2): no change
                (t, c) => panic!("type {t}: {c:?} from {}", hex(msg)),
            }
            if print && index == lo0 {
                println!("FIXTURE macos lo0 type {} {}", msg[3], hex(msg));
            }
        }
        let seen: Vec<(usize, usize)> = (0..256)
            .filter(|t| kinds[*t] > 0)
            .map(|t| (t, kinds[t]))
            .collect();
        println!(
            "NET_RT_IFLIST{}: message types and counts {seen:?}",
            if two { "2" } else { "" }
        );
        links.sort_unstable();
        addrs.sort_unstable();
        (links, addrs)
    }

    /// The same facts from getifaddrs(3): each interface (by its index) with up and
    /// running from its flags, and each IPv4 and IPv6 address, with the scope the kernel
    /// embeds in a link-local address cleared as `pfroute::sa_ip` clears it.
    fn from_getifaddrs() -> Facts {
        let (mut links, mut addrs) = (Vec::new(), Vec::new());
        for (name, flags, addr) in sys::interface_entries().unwrap() {
            let Ok(index) = sys::if_index(&name) else {
                continue; // gone since: the comparison is tried again
            };
            let up = flags & 0x41 == 0x41;
            if !links.contains(&(index, up)) {
                links.push((index, up));
            }
            match addr {
                Some(IpAddr::V6(a)) => {
                    let mut sa = [0u8; 28];
                    sa[0] = 28;
                    sa[1] = 30;
                    sa[8..24].copy_from_slice(&a.octets());
                    addrs.push((index, pfroute::sa_ip(&sa).unwrap()));
                }
                Some(a) => addrs.push((index, a)),
                None => {}
            }
        }
        links.sort_unstable();
        addrs.sort_unstable();
        addrs.dedup();
        (links, addrs)
    }

    /// Real kernel messages, without root: `sysctl` `NET_RT_IFLIST` gives `RTM_IFINFO`
    /// and `RTM_NEWADDR` in the routing socket's layout (with the netmasks cut short,
    /// `sa_len` 0 addresses and embedded IPv6 scopes the kernel really sends). Each
    /// parses through the event parser and gives the link or address it describes;
    /// together they are what getifaddrs(3) lists, what `NET_RT_IFLIST2` holds, and what
    /// `snapshot` reads. (Compared up to three times, in case an interface changes.)
    #[test]
    fn real_interface_messages_parse_as_events_and_agree_with_getifaddrs() {
        let (links, addrs) = dump_through_the_event_parser(false, true);
        println!(
            "NET_RT_IFLIST: {} links, {} addresses ({} IPv6)",
            links.len(),
            addrs.len(),
            addrs.iter().filter(|(_, a)| a.is_ipv6()).count()
        );
        let lo0 = sys::if_index("lo0").unwrap();
        assert!(links.contains(&(lo0, true)), "{links:?}");
        for a in ["127.0.0.1", "::1", "fe80::1"] {
            assert!(
                addrs.contains(&(lo0, a.parse().unwrap())),
                "{a} on lo0: {addrs:?}"
            );
        }
        let mut tries = 0;
        loop {
            let one = dump_through_the_event_parser(false, false);
            let two = dump_through_the_event_parser(true, false);
            let listed = from_getifaddrs();
            let snap = snapshot().unwrap();
            assert_eq!(snap.malformed, 0, "{:?}", snap.refused);
            let mut snapped = (snap.links.clone(), snap.addrs.clone());
            snapped.0.sort_unstable();
            snapped.1.sort_unstable();
            if one == listed && one == snapped && one.1 == two.1 {
                break;
            }
            tries += 1;
            assert!(
                tries < 3,
                "the dumps and getifaddrs disagree:\n IFLIST {one:?}\n IFLIST2 {two:?}\n getifaddrs {listed:?}\n snapshot {snapped:?}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// `resync` reads the links and addresses and leaves out the tunnel's interface.
    #[test]
    fn resync_reads_everything_but_the_tunnel() {
        let lo0 = sys::if_index("lo0").unwrap();
        let mut m = Monitor::open().unwrap();
        let all = m.resync().unwrap();
        assert!(all.links.contains(&(lo0, true)), "{all:?}");
        assert!(all.addrs.iter().any(|(i, _)| *i == lo0));
        m.set_ignore(Some(lo0));
        let some = m.resync().unwrap();
        assert!(some.links.iter().all(|(i, _)| *i != lo0));
        assert!(some.addrs.iter().all(|(i, _)| *i != lo0));
    }

    fn ifm(index: u16, flags: i32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&112u16.to_ne_bytes());
        v.extend_from_slice(&[5, pfroute::RTM_IFINFO]);
        v.extend_from_slice(&0i32.to_ne_bytes());
        v.extend_from_slice(&flags.to_ne_bytes());
        v.extend_from_slice(&index.to_ne_bytes());
        v.extend_from_slice(&[0; 98]);
        v
    }

    /// The read path on a stand-in socket: a burst is one `Changes`, the tunnel's
    /// messages are skipped, and an empty socket is an empty read.
    #[test]
    fn a_burst_on_a_stand_in_socket_is_one_read() {
        let (tx, rx) = UnixDatagram::pair().unwrap();
        let mut m = Monitor::from_fd(OwnedFd::from(rx)).unwrap();
        assert!(m.read().unwrap().is_empty());
        for i in 0..10 {
            tx.send(&ifm(4, if i % 2 == 0 { 0x41 } else { 0x1 }))
                .unwrap();
        }
        tx.send(&ifm(9, 0x41)).unwrap();
        m.set_ignore(Some(9));
        let c = *m.read().unwrap();
        assert_eq!(
            c.as_slice(),
            &[Change::Link {
                index: 4,
                up: false
            }]
        );
        assert_eq!(
            (m.stats().own, m.stats().reads, m.stats().messages),
            (1, 11, 11)
        );
        // A message whose length runs past the read: the rest is lost, and says so.
        tx.send(&ifm(4, 0x41)[..50]).unwrap();
        assert!(m.read().unwrap().lost());
        assert_eq!((m.stats().malformed, m.stats().lost), (0, 1));
        assert_eq!(m.last_refused().len(), 50);
        assert!(m.read().unwrap().is_empty());
    }
}
