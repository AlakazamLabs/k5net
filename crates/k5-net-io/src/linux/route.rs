//! Routes through the TUN, the routing table, and network-change events, by rtnetlink
//! (`NETLINK_ROUTE`), never by shelling out. The message layouts are in
//! [`crate::netlink`]; the shared types in [`crate::route`].
//!
//! - **Changing a route** ([`add_route`], [`delete_route`]): one `RTM_NEWROUTE` or
//!   `RTM_DELROUTE` on a socket of its own, then the kernel's acknowledgement, matched by
//!   sequence number; an error in it becomes a [`RouteError`]. Needs `CAP_NET_ADMIN`
//!   (without it the kernel answers `EPERM`: [`RouteError::Permission`]).
//! - **Reading the table** ([`table`], [`lookup`], [`clashes`]): an `RTM_GETROUTE` dump,
//!   or one lookup. Needs no privilege.
//! - **Events** ([`Monitor`]): a non-blocking socket that has joined the groups of
//!   [`netlink::GROUPS`] (links, IPv4 and IPv6 addresses and routes), for the data loop's
//!   poll(2). Joining needs no privilege. Each [`Monitor::read`] drains what is waiting
//!   into one fixed [`Changes`], with no allocation.
//!
//! Addresses and the MTU are still set by ioctl (`Tun::set_ipv4`, `Tun::set_ipv6`): that
//! path sets IPv6 addresses too, and a TUN is `IFF_NOARP`, so the kernel runs no
//! duplicate address detection that netlink's `IFA_F_NODAD` would have to turn off.

use std::fs::File;
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use libc::c_int;

use super::sys::{self, IfReq, IfReqOp};
use crate::netlink::{self, RouteOp};
use crate::route::{
    Changes, LinkKind, LinkKinds, MonitorStats, ParseError, Prefix, Refused, Route, RouteError,
    Snapshot, overlapping,
};

/// `SOL_NETLINK`, `<linux/socket.h>`.
const SOL_NETLINK: c_int = 270;
/// `NETLINK_ADD_MEMBERSHIP`, `<linux/netlink.h>`.
const NETLINK_ADD_MEMBERSHIP: c_int = 1;
/// How long a request waits for the kernel's answer.
const ANSWER_WAIT: Duration = Duration::from_secs(2);
/// How many times a dump that the kernel marks inconsistent (`NLM_F_DUMP_INTR`) is
/// started again before the error is returned.
const DUMP_TRIES: usize = 3;

static SEQ: AtomicU32 = AtomicU32::new(1);

fn next_seq() -> u32 {
    SEQ.fetch_add(1, Ordering::Relaxed)
}

fn open() -> io::Result<File> {
    // NETLINK_ROUTE is protocol 0. Non-blocking and close-on-exec.
    Ok(File::from(sys::socket(libc::AF_NETLINK, libc::SOCK_RAW)?))
}

fn send(f: &mut File, req: &[u8]) -> Result<(), RouteError> {
    // An unconnected netlink socket sends to the kernel, and is given its port id on the
    // first send.
    let n = f.write(req).map_err(RouteError::Io)?;
    if n != req.len() {
        return Err(RouteError::Io(io::ErrorKind::WriteZero.into()));
    }
    Ok(())
}

/// Receives one datagram into `buf`, waiting until `deadline`. A datagram longer than
/// `buf` is an error.
fn recv_until(f: &File, buf: &mut [u8], deadline: Instant) -> Result<usize, RouteError> {
    loop {
        match sys::recv(f, buf, libc::MSG_DONTWAIT | libc::MSG_TRUNC) {
            Ok(n) if n > buf.len() => return Err(RouteError::Malformed(ParseError::Length)),
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(RouteError::NoReply);
                }
                let ms = left.as_millis().clamp(1, 60_000) as i32;
                sys::poll_readable(&[f.as_fd()], ms).map_err(RouteError::Io)?;
            }
            Err(e) => return Err(RouteError::Io(e)),
        }
    }
}

/// The datagram buffer of a request: a dump's datagrams are at most 32 KB (the kernel's
/// cap on a dump's allocation), and an answer to one request is far smaller.
const ANSWER_BUF: usize = 32 << 10;

/// Sends `req` (sequence number `seq`) and waits for its acknowledgement.
fn request_ack(req: &[u8], seq: u32) -> Result<(), RouteError> {
    let mut f = open().map_err(RouteError::Io)?;
    send(&mut f, req)?;
    let mut buf = vec![0u8; ANSWER_BUF];
    let deadline = Instant::now() + ANSWER_WAIT;
    loop {
        let n = recv_until(&f, &mut buf, deadline)?;
        for m in netlink::messages(&buf[..n]) {
            let m = m?;
            if m.seq != seq || m.ty != netlink::NLMSG_ERROR {
                continue;
            }
            return match netlink::error_code(m.payload)? {
                0 => Ok(()),
                e => Err(RouteError::from_errno(e)),
            };
        }
    }
}

fn route_op(op: RouteOp, dst: &Prefix, index: u32, metric: Option<u32>) -> Result<(), RouteError> {
    if index == 0 {
        return Err(RouteError::Invalid("interface index 0"));
    }
    let seq = next_seq();
    let mut req = [0u8; netlink::REQUEST_MAX];
    let n = netlink::route_request(&mut req, op, seq, dst, index, metric)
        .ok_or(RouteError::Invalid("the request doesn't fit its buffer"))?;
    request_ack(&req[..n], seq)
}

/// Puts queueing discipline `kind` at the root of interface `index`, created or
/// replacing what is there (`netlink::qdisc_request`), and waits for the kernel's
/// acknowledgement. Needs `CAP_NET_ADMIN` in the interface's network namespace.
pub fn set_root_qdisc(index: u32, kind: super::tun::Qdisc) -> Result<(), RouteError> {
    if index == 0 {
        return Err(RouteError::Invalid("interface index 0"));
    }
    let seq = next_seq();
    let mut req = [0u8; netlink::REQUEST_MAX];
    let n = netlink::qdisc_request(&mut req, seq, index, kind.name())
        .ok_or(RouteError::Invalid("the request doesn't fit its buffer"))?;
    request_ack(&req[..n], seq)
}

/// Adds the route to `dst` straight out of interface `index` (the TUN's,
/// `Tun::index`), in the main table, with protocol `static` and the kernel's default
/// metric. An existing route to the same prefix is not replaced: [`RouteError::Exists`].
pub fn add_route(dst: &Prefix, index: u32) -> Result<(), RouteError> {
    route_op(RouteOp::Add, dst, index, None)
}

/// [`add_route`] with metric `metric` (`RTA_PRIORITY`; lower is preferred).
pub fn add_route_with_metric(dst: &Prefix, index: u32, metric: u32) -> Result<(), RouteError> {
    route_op(RouteOp::Add, dst, index, Some(metric))
}

/// Removes the route to `dst` out of interface `index` from the main table; none there
/// is [`RouteError::NotFound`].
pub fn delete_route(dst: &Prefix, index: u32) -> Result<(), RouteError> {
    route_op(RouteOp::Delete, dst, index, None)
}

/// The route the kernel would use to reach `addr` (`ip route get`), with its interface's
/// name.
pub fn lookup(addr: IpAddr) -> Result<Route, RouteError> {
    let seq = next_seq();
    let mut req = [0u8; netlink::REQUEST_MAX];
    let n = netlink::get_request(&mut req, seq, addr)
        .ok_or(RouteError::Invalid("the request doesn't fit its buffer"))?;
    let mut f = open().map_err(RouteError::Io)?;
    send(&mut f, &req[..n])?;
    let mut buf = vec![0u8; ANSWER_BUF];
    let deadline = Instant::now() + ANSWER_WAIT;
    loop {
        let n = recv_until(&f, &mut buf, deadline)?;
        for m in netlink::messages(&buf[..n]) {
            let m = m?;
            if m.seq != seq {
                continue;
            }
            match m.ty {
                netlink::NLMSG_ERROR => {
                    return Err(match netlink::error_code(m.payload)? {
                        0 => RouteError::NoReply,
                        e => RouteError::from_errno(e),
                    });
                }
                netlink::RTM_NEWROUTE => {
                    let mut r = netlink::parse_route(m.payload)?
                        .ok_or(RouteError::Malformed(ParseError::Attr))?;
                    r.ifname = if_name(r.index).ok();
                    return Ok(r);
                }
                _ => {}
            }
        }
    }
}

/// Every IPv4 and IPv6 route of every table (an `RTM_GETROUTE` dump), each with its
/// interface's name where it has one. Needs no privilege.
pub fn table() -> Result<Vec<Route>, RouteError> {
    let mut last = RouteError::NoReply;
    for _ in 0..DUMP_TRIES {
        match dump() {
            Ok(Some(mut routes)) => {
                name_all(&mut routes);
                return Ok(routes);
            }
            Ok(None) => last = RouteError::Kernel(libc::EINTR),
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// One dump: `None` if the kernel marked it inconsistent.
fn dump() -> Result<Option<Vec<Route>>, RouteError> {
    let Some((seq, datagrams)) = dump_datagrams(netlink::Dump::Routes)? else {
        return Ok(None);
    };
    let mut routes = Vec::new();
    for d in &datagrams {
        for m in netlink::messages(d) {
            let m = m?;
            if m.seq == seq
                && m.ty == netlink::RTM_NEWROUTE
                && let Some(r) = netlink::parse_route(m.payload)?
            {
                routes.push(r);
            }
        }
    }
    Ok(Some(routes))
}

/// A dump as the kernel sent it: the request's sequence number, and each datagram.
pub type Dumped = (u32, Vec<Vec<u8>>);

/// The datagrams of one dump of `what`, as the kernel sent them, with the request's
/// sequence number: `None` if the kernel marked the dump inconsistent
/// (`NLM_F_DUMP_INTR`). An error message ends it with the error. Needs no privilege.
pub fn dump_datagrams(what: netlink::Dump) -> Result<Option<Dumped>, RouteError> {
    let seq = next_seq();
    let mut req = [0u8; netlink::REQUEST_MAX];
    let n = netlink::dump_request_for(&mut req, what, seq)
        .ok_or(RouteError::Invalid("the request doesn't fit its buffer"))?;
    let mut f = open().map_err(RouteError::Io)?;
    send(&mut f, &req[..n])?;
    let mut buf = vec![0u8; ANSWER_BUF];
    let mut out = Vec::new();
    let mut interrupted = false;
    loop {
        // Each datagram of a dump comes as soon as the last was read.
        let n = recv_until(&f, &mut buf, Instant::now() + ANSWER_WAIT)?;
        let mut done = false;
        for m in netlink::messages(&buf[..n]) {
            let m = m?;
            if m.seq != seq {
                continue;
            }
            if m.flags & netlink::NLM_F_DUMP_INTR != 0 {
                interrupted = true;
            }
            match m.ty {
                netlink::NLMSG_DONE => done = true,
                netlink::NLMSG_ERROR => {
                    return Err(match netlink::error_code(m.payload)? {
                        0 => RouteError::Malformed(ParseError::Attr),
                        e => RouteError::from_errno(e),
                    });
                }
                _ => {}
            }
        }
        out.push(buf[..n].to_vec());
        if done {
            return Ok((!interrupted).then_some((seq, out)));
        }
    }
}

/// Every link with its state, and every IPv4 and IPv6 address: an `RTM_GETLINK` and an
/// `RTM_GETADDR` dump, read by the event parsers ([`netlink::snapshot_datagram`]). What
/// the data loop reads after events were lost ([`Monitor::resync`]). Needs no privilege.
pub fn snapshot() -> Result<Snapshot, RouteError> {
    let mut last = RouteError::NoReply;
    'tries: for _ in 0..DUMP_TRIES {
        let mut snap = Snapshot::default();
        for what in [netlink::Dump::Links, netlink::Dump::Addresses] {
            let Some((seq, datagrams)) = dump_datagrams(what)? else {
                last = RouteError::Kernel(libc::EINTR);
                continue 'tries;
            };
            for d in &datagrams {
                netlink::snapshot_datagram(d, seq, &mut snap)?;
            }
        }
        return Ok(snap);
    }
    Err(last)
}

fn name_all(routes: &mut [Route]) {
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
}

/// The routes the machine has that overlap `p`, the clash rule
/// ([`overlapping`]): not default routes, not routes out of interface `tunnel` (the
/// mesh's own TUN, when it is up).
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

/// The name of interface `index` in this network namespace (`SIOCGIFNAME`).
pub fn if_name(index: u32) -> io::Result<String> {
    let i = c_int::try_from(index).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM)?;
    let mut r = IfReq::new("");
    r.data[..4].copy_from_slice(&i.to_ne_bytes());
    sys::ioctl_ifreq(&s, IfReqOp::GetName, &mut r)?;
    Ok(r.name())
}

/// The bytes of one read of the event socket. The kernel's event messages are far
/// smaller (an `RTM_NEWLINK` with its statistics is about 1.5 KB); a datagram longer
/// than this is counted as lost.
pub const EVENT_BUF: usize = 64 << 10;
/// The most datagrams one [`Monitor::read`] takes, so a flood can't hold the loop; the
/// socket stays readable for the next poll.
pub const READS_MAX: usize = 64;

/// The event socket: a non-blocking netlink socket in the groups of
/// [`netlink::GROUPS`], for the data loop's poll(2).
pub struct Monitor {
    fd: OwnedFd,
    buf: Box<[u8]>,
    ignore: Option<u32>,
    /// Each interface's last reported link state, so a repeat is not reported.
    links: netlink::LinkStates,
    /// Each interface's kind of link, from every link message (Paths §7.1).
    kinds: LinkKinds,
    changes: Changes,
    stats: MonitorStats,
    refused: Refused,
}

impl Monitor {
    /// Opens the event socket, binds it (port id 0: the kernel gives it its own) and
    /// joins the groups. Needs no privilege. The receive buffer is asked for 1 MB (the
    /// kernel caps it at `net.core.rmem_max`), so a burst is held until the loop reads it.
    ///
    /// **The bind is what makes events arrive.** Joining by socket option doesn't bind,
    /// and an unbound socket keeps port id 0, which the kernel's notifications of a change
    /// made by `ioctl` or by a netlink request exclude: it got nothing at all on the first
    /// host run (`do_one_broadcast` in the kernel's `net/netlink/af_netlink.c`).
    pub fn open() -> io::Result<Monitor> {
        let fd = sys::socket(libc::AF_NETLINK, libc::SOCK_RAW)?;
        sys::bind_netlink(&fd)?;
        for g in netlink::GROUPS {
            sys::setsockopt_int(&fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, g as c_int)?;
        }
        sys::setsockopt_int(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, 1 << 20)?;
        Ok(Monitor::from_fd(fd))
    }

    /// A monitor reading rtnetlink datagrams from `fd`, any datagram socket: for tests,
    /// with one end of a Unix datagram pair.
    pub fn from_fd(fd: OwnedFd) -> Monitor {
        Monitor {
            fd,
            buf: vec![0u8; EVENT_BUF].into_boxed_slice(),
            ignore: None,
            links: netlink::LinkStates::new(),
            kinds: LinkKinds::new(),
            changes: Changes::new(),
            stats: MonitorStats::default(),
            refused: Refused::new(),
        }
    }

    /// The socket's netlink port id and its first 32 groups (`getsockname`): the port is
    /// not 0 for a socket from [`Monitor::open`]. An error for a stand-in socket.
    pub fn port(&self) -> io::Result<(u32, u32)> {
        sys::netlink_port(&self.fd)
    }

    /// Skips every message about interface `index` (the tunnel's own, so changing the TUN
    /// doesn't feed back into the loop); `None` skips nothing.
    pub fn set_ignore(&mut self, index: Option<u32>) {
        self.ignore = index;
    }

    /// Reads what is waiting (at most [`READS_MAX`] datagrams, never blocking) and
    /// returns what changed: empty if nothing did. A burst is one [`Changes`]. A message
    /// that doesn't parse is counted, kept ([`Monitor::last_refused`]) and skipped; the
    /// rest of its datagram is still read ([`netlink::events`]). The kernel's report of
    /// dropped messages (`ENOBUFS`), a datagram longer than the buffer, or a length
    /// header that can't be followed sets [`Changes::lost`] and forgets every interface's
    /// last link state, so the next message about each is reported; the caller then
    /// calls [`Monitor::resync`]. A link message that repeats the state last reported is
    /// not a change ([`netlink::LinkStates`]). Allocates nothing.
    pub fn read(&mut self) -> io::Result<&Changes> {
        self.changes.clear();
        for _ in 0..READS_MAX {
            match sys::recv(
                &self.fd,
                &mut self.buf,
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            ) {
                Ok(n) if n > self.buf.len() => {
                    self.stats.reads += 1;
                    self.stats.lost += 1;
                    self.changes.lose();
                    self.links.clear();
                }
                Ok(n) => {
                    self.stats.reads += 1;
                    netlink::events(
                        &self.buf[..n],
                        self.ignore,
                        &mut self.links,
                        &mut self.changes,
                        &mut self.stats,
                        &mut self.refused,
                    );
                    netlink::link_kinds(&self.buf[..n], self.ignore, &mut self.kinds);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    self.stats.lost += 1;
                    self.changes.lose();
                    self.links.clear();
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
    /// a read whose [`Changes::lost`] was set: the link-state table is set from it, so
    /// the next link message is a change only if it is one, and the tunnel's own
    /// interface is left out. Allocates (it is not the steady state).
    pub fn resync(&mut self) -> Result<Snapshot, RouteError> {
        let mut snap = snapshot()?;
        if let Some(i) = self.ignore {
            snap.without(i);
        }
        self.links.clear();
        for (index, up) in &snap.links {
            self.links.changed(*index, *up);
        }
        self.kinds.clear();
        for (index, kind) in &snap.kinds {
            self.kinds.set(*index, *kind);
        }
        Ok(snap)
    }

    /// The kind of link interface `index` is, as its last link message or the last full
    /// read said (Paths §7.1); `None` if none has said.
    pub fn link_kind(&self, index: u32) -> Option<LinkKind> {
        self.kinds.get(index)
    }
}

impl AsFd for Monitor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for Monitor {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::*;
    use crate::route::{Change, RouteKind};

    /// The effective user id, from `/proc/self/status` (no system call needed).
    fn euid() -> u32 {
        let s = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = s.lines().find(|l| l.starts_with("Uid:")).unwrap();
        line.split_whitespace().nth(2).unwrap().parse().unwrap()
    }

    /// The IPv4 routes of the main table as `/proc/net/route` lists them: interface,
    /// destination and mask (little-endian hex), for an oracle the dump doesn't share.
    fn proc_routes() -> Vec<(String, Prefix)> {
        let s = std::fs::read_to_string("/proc/net/route").unwrap();
        s.lines()
            .skip(1)
            .map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let dst = u32::from_str_radix(f[1], 16).unwrap().to_le_bytes();
                let mask = u32::from_str_radix(f[7], 16).unwrap().to_le_bytes();
                let len = u32::from_be_bytes(mask).leading_ones() as u8;
                let p = Prefix::new(IpAddr::from(dst), len).unwrap();
                (f[0].to_string(), p)
            })
            .collect()
    }

    /// The dump needs no privilege, holds every IPv4 route of the main table that
    /// `/proc/net/route` lists (with its interface's name), and so the default route if
    /// there is one; and the local table's route for 127.0.0.0/8 is a clash for that
    /// prefix.
    #[test]
    fn the_table_is_read_without_privilege_and_agrees_with_proc() {
        let t = table().unwrap();
        assert!(!t.is_empty(), "an empty routing table");
        let main: Vec<&Route> = t
            .iter()
            .filter(|r| r.table == u32::from(netlink::RT_TABLE_MAIN) && !r.dst.is_ipv6())
            .collect();
        let proc = proc_routes();
        for (dev, p) in &proc {
            assert!(
                main.iter()
                    .any(|r| r.dst == *p && r.ifname.as_deref() == Some(dev.as_str())),
                "{p} dev {dev} is in /proc/net/route but not in the dump"
            );
        }
        let defaults = proc.iter().filter(|(_, p)| p.is_default()).count();
        println!(
            "routes: {} (main IPv4: {}, /proc/net/route: {}, default routes there: {defaults})",
            t.len(),
            main.len(),
            proc.len()
        );
        if defaults > 0 {
            assert!(
                main.iter().any(|r| r.dst.is_default()),
                "the default route was not found"
            );
        }
        let lo = clashes(&"127.0.0.0/8".parse().unwrap(), None).unwrap();
        assert!(
            lo.iter()
                .any(|r| r.kind == RouteKind::Local && r.ifname.as_deref() == Some("lo")),
            "{lo:?}"
        );
        assert!(t.iter().all(|r| r.to_string().len() > 4));
    }

    #[test]
    fn a_lookup_of_loopback_goes_out_of_lo() {
        let r = lookup("127.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(r.kind, RouteKind::Local);
        assert_eq!(r.ifname.as_deref(), Some("lo"));
        assert!(r.dst.contains("127.0.0.1".parse().unwrap()));
        assert_eq!(if_name(r.index).unwrap(), "lo");
        assert!(if_name(0x7fff_fff0).is_err());
    }

    /// Changing a route is refused, typed: without privilege `EPERM` comes back in the
    /// kernel's acknowledgement before anything else is looked at; as root, the
    /// interface index (one no interface has) is refused. Either way nothing changes.
    #[test]
    fn changing_a_route_is_refused_with_a_typed_error() {
        let p: Prefix = "198.18.255.0/24".parse().unwrap();
        let no_such = 0x7fff_fff0;
        for r in [add_route(&p, no_such), delete_route(&p, no_such)] {
            match (euid(), r) {
                (0, Err(RouteError::NoDevice)) => {}
                (0, Err(RouteError::NotFound)) => {}
                (u, Err(RouteError::Permission)) if u != 0 => {}
                (u, r) => panic!("euid {u}: {r:?}"),
            }
        }
        assert!(matches!(add_route(&p, 0), Err(RouteError::Invalid(_))));
    }

    /// Joining the groups needs no privilege, and what arrives in two seconds (most
    /// likely nothing, on a quiet node) parses.
    #[test]
    fn the_event_socket_opens_without_privilege() {
        let mut m = Monitor::open().unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until {
            sys::poll_readable(&[m.as_fd()], 200).unwrap();
            m.read().unwrap();
        }
        let st = m.stats();
        println!("event socket: {st:?}");
        assert_eq!(st.malformed, 0);
    }

    /// The socket from `Monitor::open` is bound: it has a port of its own, so the
    /// kernel's notifications reach it, and it is in the five groups (`0x551`).
    #[test]
    fn the_event_socket_is_bound_to_a_port_of_its_own() {
        let m = Monitor::open().unwrap();
        let (port, groups) = m.port().unwrap();
        assert_ne!(port, 0, "an unbound event socket gets no notification");
        assert_eq!(groups, 0x551);
        let (_tx, rx) = UnixDatagram::pair().unwrap();
        assert!(Monitor::from_fd(OwnedFd::from(rx)).port().is_err());
    }

    /// Each message of `datagram`, header included, by its own length.
    fn raw_messages(datagram: &[u8]) -> Vec<&[u8]> {
        let mut out = Vec::new();
        let mut rest = datagram;
        while rest.len() >= 16 {
            let len = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
            assert!(
                len >= 16 && len <= rest.len(),
                "a dump message of length {len}"
            );
            out.push(&rest[..len]);
            rest = &rest[(len + 3) & !3..];
        }
        assert!(
            rest.is_empty(),
            "{} bytes after the last message",
            rest.len()
        );
        out
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Links with their states, and addresses, each with its interface's index.
    type Facts = (Vec<(u32, bool)>, Vec<(u32, IpAddr)>);

    /// The links and addresses of one link and address dump, each message fed alone
    /// through the event parser (`netlink::events`): every one must parse and give
    /// exactly the one change it describes. Prints the loopback's messages and one
    /// other interface's IPv4 and IPv6 messages in hex (fixtures and fuzz seeds).
    fn dump_through_the_event_parser(print: bool) -> Facts {
        let lo = crate::linux::link_index("lo").unwrap();
        let (mut links, mut addrs) = (Vec::new(), Vec::new());
        let (mut v4_shown, mut v6_shown) = (false, false);
        for what in [netlink::Dump::Links, netlink::Dump::Addresses] {
            let (seq, datagrams) = dump_datagrams(what).unwrap().expect("a consistent dump");
            for d in &datagrams {
                for msg in raw_messages(d) {
                    let ty = u16::from_ne_bytes([msg[4], msg[5]]);
                    let msg_seq = u32::from_ne_bytes(msg[8..12].try_into().unwrap());
                    assert_eq!(msg_seq, seq);
                    if ty == netlink::NLMSG_DONE {
                        continue;
                    }
                    let want = match what {
                        netlink::Dump::Links => netlink::RTM_NEWLINK,
                        _ => netlink::RTM_NEWADDR,
                    };
                    assert_eq!(ty, want, "a dump of {what:?}");
                    let mut out = Changes::new();
                    let mut st = MonitorStats::default();
                    let mut refused = Refused::new();
                    let mut states = netlink::LinkStates::new();
                    netlink::events(msg, None, &mut states, &mut out, &mut st, &mut refused);
                    assert!(
                        st.malformed == 0 && st.lost == 0 && refused.is_empty(),
                        "the event parser refused a real kernel message: {st:?} {refused:?}"
                    );
                    // The index, read here from the fixed header: ifinfomsg's at 4,
                    // ifaddrmsg's at 4 (<linux/rtnetlink.h>, <linux/if_addr.h>).
                    let index = u32::from_ne_bytes(msg[20..24].try_into().unwrap());
                    let family = msg[16];
                    let c = out.as_slice();
                    match (what, c) {
                        (netlink::Dump::Links, [Change::Link { index: i, up }]) => {
                            assert_eq!(*i, index);
                            links.push((*i, *up));
                        }
                        (
                            netlink::Dump::Addresses,
                            [
                                Change::Address {
                                    index: i,
                                    addr,
                                    present: true,
                                },
                            ],
                        ) => {
                            assert_eq!(*i, index);
                            assert_eq!(addr.is_ipv6(), family == netlink::AF_INET6);
                            addrs.push((*i, *addr));
                            let shown = if addr.is_ipv6() {
                                &mut v6_shown
                            } else {
                                &mut v4_shown
                            };
                            if print && index != lo && !*shown {
                                *shown = true;
                                println!("FIXTURE linux newaddr other {}", hex(msg));
                            }
                        }
                        (netlink::Dump::Addresses, [])
                            if family != netlink::AF_INET && family != netlink::AF_INET6 => {}
                        _ => panic!("{what:?}: {c:?} from {}", hex(msg)),
                    }
                    if print && index == lo {
                        println!("FIXTURE linux lo {what:?} {}", hex(msg));
                    }
                }
            }
        }
        links.sort_unstable();
        addrs.sort_unstable();
        (links, addrs)
    }

    /// The same facts from getifaddrs(3): each interface (by `SIOCGIFINDEX` of its
    /// name) with up-and-running from its flags, and each IPv4 and IPv6 address.
    fn from_getifaddrs() -> Facts {
        let (mut links, mut addrs) = (Vec::new(), Vec::new());
        for (name, flags, addr) in sys::interfaces().unwrap() {
            let Ok(index) = crate::linux::link_index(&name) else {
                continue; // gone since: the comparison below is tried again
            };
            let up = netlink::link_up(flags);
            if !links.contains(&(index, up)) {
                links.push((index, up));
            }
            if let Some(a) = addr {
                addrs.push((index, a));
            }
        }
        links.sort_unstable();
        addrs.sort_unstable();
        addrs.dedup();
        (links, addrs)
    }

    /// Real kernel messages, without privilege: an `RTM_GETLINK` and an `RTM_GETADDR`
    /// dump give `RTM_NEWLINK` and `RTM_NEWADDR` messages in the layout the event groups
    /// carry. Each parses through the event parser and gives the link or address it
    /// describes; together they are what getifaddrs(3) lists, and what `snapshot` reads.
    /// (Compared up to three times, in case an interface of the node changes meanwhile.)
    #[test]
    fn real_link_and_address_messages_parse_as_events_and_agree_with_getifaddrs() {
        let (links, addrs) = dump_through_the_event_parser(true);
        println!(
            "dump: {} links, {} addresses ({} IPv6)",
            links.len(),
            addrs.len(),
            addrs.iter().filter(|(_, a)| a.is_ipv6()).count()
        );
        assert!(links.iter().any(|(_, up)| *up), "no link up: {links:?}");
        assert!(
            addrs.contains(&(
                crate::linux::link_index("lo").unwrap(),
                IpAddr::from([127, 0, 0, 1])
            )),
            "{addrs:?}"
        );
        let mut tries = 0;
        loop {
            let dumped = dump_through_the_event_parser(false);
            let listed = from_getifaddrs();
            let snap = snapshot().unwrap();
            let mut snapped = (snap.links.clone(), snap.addrs.clone());
            snapped.0.sort_unstable();
            snapped.1.sort_unstable();
            assert_eq!(snap.malformed, 0, "{:?}", snap.refused);
            if dumped == listed && dumped == snapped {
                break;
            }
            tries += 1;
            assert!(
                tries < 3,
                "the dump and getifaddrs disagree:\n dump {dumped:?}\n getifaddrs {listed:?}\n snapshot {snapped:?}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// `resync` reads the links and addresses, leaves out the tunnel's interface, and
    /// sets the link-state table from what it read.
    #[test]
    fn resync_reads_everything_but_the_tunnel() {
        let lo = crate::linux::link_index("lo").unwrap();
        let mut m = Monitor::open().unwrap();
        let all = m.resync().unwrap();
        assert!(all.links.contains(&(lo, true)), "{all:?}");
        assert!(all.addrs.iter().any(|(i, _)| *i == lo));
        assert_eq!(m.links.get(lo), Some(true));
        m.set_ignore(Some(lo));
        let some = m.resync().unwrap();
        assert!(some.links.iter().all(|(i, _)| *i != lo));
        assert!(some.addrs.iter().all(|(i, _)| *i != lo));
        assert!(m.links.get(lo).is_none());
    }

    fn nl(ty: u16, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
        v.extend_from_slice(&ty.to_ne_bytes());
        v.extend_from_slice(&[0; 10]);
        v.extend_from_slice(body);
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
        v
    }

    fn newaddr(index: u32, a: [u8; 4]) -> Vec<u8> {
        let mut b = vec![2, 24, 0, 0];
        b.extend_from_slice(&index.to_ne_bytes());
        b.extend_from_slice(&[8, 0, 2, 0]); // IFA_LOCAL
        b.extend_from_slice(&a);
        nl(netlink::RTM_NEWADDR, &b)
    }

    /// The read path on a stand-in socket: a burst of datagrams is one `Changes`, the
    /// tunnel's are skipped, a datagram longer than the buffer is lost and counted, and
    /// an empty socket is an empty read.
    #[test]
    fn a_burst_on_a_stand_in_socket_is_one_read() {
        let (tx, rx) = UnixDatagram::pair().unwrap();
        let mut m = Monitor::from_fd(OwnedFd::from(rx));
        assert!(m.read().unwrap().is_empty());
        for i in 0..10u8 {
            tx.send(&newaddr(3, [198, 18, 0, i % 2])).unwrap();
        }
        tx.send(&newaddr(9, [198, 18, 9, 1])).unwrap();
        m.set_ignore(Some(9));
        let c = *m.read().unwrap();
        assert_eq!(c.as_slice().len(), 2, "{c:?}");
        assert_eq!(
            c.as_slice()[0],
            Change::Address {
                index: 3,
                addr: "198.18.0.0".parse().unwrap(),
                present: true
            }
        );
        assert_eq!(m.stats().own, 1);
        tx.send(&vec![0u8; EVENT_BUF + 1]).unwrap();
        let c = *m.read().unwrap();
        assert!(c.lost() && c.as_slice().is_empty());
        assert_eq!(m.stats().lost, 1);
        assert!(m.read().unwrap().is_empty());
        assert_eq!(m.stats().reads, 12);
    }
}
