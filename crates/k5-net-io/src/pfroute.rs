//! `PF_ROUTE` messages, the macOS (and BSD) interface to the routing table, as plain code
//! that builds on every platform (the tests and the fuzz targets run it on Linux too).
//!
//! The layouts are Darwin's, in host byte order (little-endian on every Mac k5net builds
//! for), except the addresses inside socket addresses, which are in network order:
//!
//! - `<net/route.h>`: `struct rt_msghdr`, 92 bytes: `u_short rtm_msglen` (0), `u_char
//!   rtm_version` (2, [`RTM_VERSION`] = 5), `u_char rtm_type` (3), `u_short rtm_index`
//!   (4), `int rtm_flags` (8), `int rtm_addrs` (12), `pid_t rtm_pid` (16), `int rtm_seq`
//!   (20), `int rtm_errno` (24), `int rtm_use` (28), `u_int32_t rtm_inits` (32), `struct
//!   rt_metrics rtm_rmx` (36, 56 bytes).
//! - `<net/if.h>`: `struct ifa_msghdr`, 20 bytes: length, version, type, `int
//!   ifam_addrs` (4), `int ifam_flags` (8), `u_short ifam_index` (12), `int ifam_metric`
//!   (16); `struct if_msghdr`, 112 bytes: length, version, type, `int ifm_addrs` (4),
//!   `int ifm_flags` (8), `u_short ifm_index` (12), `struct if_data ifm_data` (16, 96
//!   bytes).
//! - `<net/if_dl.h>`: `struct sockaddr_dl`, 20 bytes: `sdl_len` (0), `sdl_family` (1,
//!   `AF_LINK` = 18), `u_short sdl_index` (2), `sdl_type` (4), `sdl_nlen` (5), `sdl_alen`
//!   (6), `sdl_slen` (7), `sdl_data[12]` (8).
//!
//! These sizes and offsets are what the C compiler gave on a macOS 26.4.1 arm64 compute
//! node (this job's probe), and a macOS test checks them against the `libc` crate.
//!
//! After the header come the socket addresses its `addrs` bits name, in bit order
//! (`RTA_DST`, `RTA_GATEWAY`, `RTA_NETMASK`, `RTA_GENMASK`, `RTA_IFP`, `RTA_IFA`,
//! `RTA_AUTHOR`, `RTA_BRD`), each taking its `sa_len` rounded up to 4 bytes, and 4 bytes
//! when `sa_len` is 0 (XNU's `ROUNDUP32`; measured: a default route's netmask has `sa_len`
//! 0 and takes 4 bytes). A netmask may be cut short after its last non-zero byte, and its
//! family byte is not reliable: it is read by the family of the destination.
//!
//! IPv6 link-local and interface- or link-local multicast addresses carry the
//! interface's index in their bytes 2 and 3 inside the kernel (KAME's embedded scope);
//! the parser clears it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::bsd::{AF_INET, AF_INET6, SOCKADDR_IN_LEN, SOCKADDR_IN6_LEN};
use crate::route::{
    Change, Changes, LinkKind, LinkKinds, MonitorStats, ParseError, Prefix, Refused, Route,
    RouteKind, Snapshot,
};

/// `RTM_VERSION`.
pub const RTM_VERSION: u8 = 5;
/// `RTM_ADD`.
pub const RTM_ADD: u8 = 1;
/// `RTM_DELETE`.
pub const RTM_DELETE: u8 = 2;
/// `RTM_CHANGE`.
pub const RTM_CHANGE: u8 = 3;
/// `RTM_GET`.
pub const RTM_GET: u8 = 4;
/// `RTM_NEWADDR`.
pub const RTM_NEWADDR: u8 = 12;
/// `RTM_DELADDR`.
pub const RTM_DELADDR: u8 = 13;
/// `RTM_IFINFO`.
pub const RTM_IFINFO: u8 = 14;

/// `RTA_DST`.
pub const RTA_DST: i32 = 0x1;
/// `RTA_GATEWAY`.
pub const RTA_GATEWAY: i32 = 0x2;
/// `RTA_NETMASK`.
pub const RTA_NETMASK: i32 = 0x4;
/// `RTA_IFP`.
pub const RTA_IFP: i32 = 0x10;
/// `RTA_IFA`.
pub const RTA_IFA: i32 = 0x20;
/// `RTAX_MAX`: the socket addresses a message may carry.
pub const RTAX_MAX: usize = 8;
const RTAX_DST: usize = 0;
const RTAX_GATEWAY: usize = 1;
const RTAX_NETMASK: usize = 2;
const RTAX_IFA: usize = 5;

/// `RTF_UP`.
pub const RTF_UP: i32 = 0x1;
/// `RTF_GATEWAY`: the route goes through a next hop.
pub const RTF_GATEWAY: i32 = 0x2;
/// `RTF_HOST`: a route to one address (no netmask).
pub const RTF_HOST: i32 = 0x4;
/// `RTF_REJECT`.
pub const RTF_REJECT: i32 = 0x8;
/// `RTF_DONE`: the kernel did what was asked.
pub const RTF_DONE: i32 = 0x40;
/// `RTF_LLINFO`: a neighbour's link-layer entry.
pub const RTF_LLINFO: i32 = 0x400;
/// `RTF_STATIC`: made by hand, not by the kernel.
pub const RTF_STATIC: i32 = 0x800;
/// `RTF_BLACKHOLE`.
pub const RTF_BLACKHOLE: i32 = 0x1000;
/// `RTF_DYNAMIC`: made by a redirect.
pub const RTF_DYNAMIC: i32 = 0x10;
/// `RTF_WASCLONED`: cloned by the kernel from another route (a neighbour, a cache).
pub const RTF_WASCLONED: i32 = 0x20000;
/// `RTF_LOCAL`.
pub const RTF_LOCAL: i32 = 0x20_0000;
/// `RTF_BROADCAST`.
pub const RTF_BROADCAST: i32 = 0x40_0000;
/// `RTF_MULTICAST`.
pub const RTF_MULTICAST: i32 = 0x80_0000;
/// `RTF_IFSCOPE`: a route scoped to the interface in `rtm_index`.
pub const RTF_IFSCOPE: i32 = 0x100_0000;

/// `sizeof(struct rt_msghdr)`.
pub const RT_MSGHDR_LEN: usize = 92;
/// `sizeof(struct ifa_msghdr)`.
pub const IFA_MSGHDR_LEN: usize = 20;
/// `sizeof(struct if_msghdr)`.
pub const IF_MSGHDR_LEN: usize = 112;
/// `sizeof(struct sockaddr_dl)`.
pub const SOCKADDR_DL_LEN: usize = 20;
/// `AF_LINK` on Darwin.
pub const AF_LINK: u8 = 18;
const IFF_UP: i32 = 0x1;
const IFF_RUNNING: i32 = 0x40;
/// `IFF_LOOPBACK`.
pub const IFF_LOOPBACK: i32 = 0x8;
/// `IFF_POINTOPOINT`.
pub const IFF_POINTOPOINT: i32 = 0x10;
/// `IFT_OTHER` (`<net/if_types.h>`): a utun and an IPsec interface are of this type.
pub const IFT_OTHER: u8 = 0x01;
/// `IFT_PPP`.
pub const IFT_PPP: u8 = 0x17;
/// `IFT_LOOP`.
pub const IFT_LOOP: u8 = 0x18;
/// `IFT_GIF`: a generic IP-in-IP tunnel.
pub const IFT_GIF: u8 = 0x37;
/// `IFT_STF`: 6to4.
pub const IFT_STF: u8 = 0x39;
/// Where `ifm_data.ifi_type` is in `struct if_msghdr` (`ifm_data` follows `ifm_index`,
/// aligned to 4).
pub const IFM_TYPE_AT: usize = 16;

/// The room a message built here can need: the header and three socket addresses of at
/// most 28 bytes.
pub const MESSAGE_MAX: usize = RT_MSGHDR_LEN + 3 * SOCKADDR_IN6_LEN;

/// The space a socket address of `sa_len` bytes takes in a message.
pub const fn roundup(sa_len: usize) -> usize {
    if sa_len == 0 { 4 } else { (sa_len + 3) & !3 }
}

/// A route's next hop, as a request gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gateway {
    /// Straight out of interface `index`: a `sockaddr_dl` with only its index set, as
    /// `route add -interface` sends the interface's link address.
    Link(u32),
    /// A next hop address.
    Addr(IpAddr),
}

fn put_ip(b: &mut [u8], a: IpAddr) -> usize {
    match a {
        IpAddr::V4(a) => {
            b[..SOCKADDR_IN_LEN].fill(0);
            b[0] = SOCKADDR_IN_LEN as u8;
            b[1] = AF_INET as u8;
            b[4..8].copy_from_slice(&a.octets());
            SOCKADDR_IN_LEN
        }
        IpAddr::V6(a) => {
            b[..SOCKADDR_IN6_LEN].fill(0);
            b[0] = SOCKADDR_IN6_LEN as u8;
            b[1] = AF_INET6 as u8;
            b[8..24].copy_from_slice(&a.octets());
            SOCKADDR_IN6_LEN
        }
    }
}

fn mask_of(p: &Prefix) -> IpAddr {
    let l = u32::from(p.length());
    if p.is_ipv6() {
        IpAddr::V6(Ipv6Addr::from(u128::MAX.checked_shl(128 - l).unwrap_or(0)))
    } else {
        IpAddr::V4(Ipv4Addr::from(u32::MAX.checked_shl(32 - l).unwrap_or(0)))
    }
}

/// A route message for request type `ty` (`RTM_ADD`, `RTM_DELETE` or `RTM_GET`), with
/// sequence number `seq` and process id `pid`, for `dst`:
///
/// - `RTA_DST`, then `RTA_GATEWAY` if `gateway` is given, then `RTA_NETMASK` unless
///   `dst` is a single address (then `RTF_HOST` is set) or `ty` is `RTM_GET`;
/// - `flags` (`RTF_*`) and `index` (`rtm_index`, the interface of an `RTF_IFSCOPE`
///   route) as given.
///
/// Returns the length, or `None` if `buf` is too small or `index` doesn't fit 16 bits.
#[allow(clippy::too_many_arguments)]
pub fn route_message(
    buf: &mut [u8],
    ty: u8,
    seq: i32,
    pid: i32,
    dst: &Prefix,
    gateway: Option<Gateway>,
    flags: i32,
    index: u32,
) -> Option<usize> {
    let index = u16::try_from(index).ok()?;
    if buf.len() < MESSAGE_MAX {
        return None;
    }
    let full = if dst.is_ipv6() { 128 } else { 32 };
    let host = dst.length() == full;
    let mask = !host && ty != RTM_GET;
    let mut addrs = RTA_DST;
    let mut flags = flags;
    if host {
        flags |= RTF_HOST;
    }
    let mut at = RT_MSGHDR_LEN;
    buf[..MESSAGE_MAX].fill(0);
    at += roundup(put_ip(&mut buf[at..], dst.addr()));
    match gateway {
        Some(Gateway::Link(i)) => {
            let i = u16::try_from(i).ok()?;
            addrs |= RTA_GATEWAY;
            buf[at] = SOCKADDR_DL_LEN as u8;
            buf[at + 1] = AF_LINK;
            buf[at + 2..at + 4].copy_from_slice(&i.to_ne_bytes());
            at += roundup(SOCKADDR_DL_LEN);
        }
        Some(Gateway::Addr(a)) => {
            if a.is_ipv6() != dst.is_ipv6() {
                return None;
            }
            addrs |= RTA_GATEWAY;
            at += roundup(put_ip(&mut buf[at..], a));
        }
        None => {}
    }
    if mask {
        addrs |= RTA_NETMASK;
        at += roundup(put_ip(&mut buf[at..], mask_of(dst)));
    }
    let len = u16::try_from(at).ok()?;
    buf[0..2].copy_from_slice(&len.to_ne_bytes());
    buf[2] = RTM_VERSION;
    buf[3] = ty;
    buf[4..6].copy_from_slice(&index.to_ne_bytes());
    buf[8..12].copy_from_slice(&flags.to_ne_bytes());
    buf[12..16].copy_from_slice(&addrs.to_ne_bytes());
    buf[16..20].copy_from_slice(&pid.to_ne_bytes());
    buf[20..24].copy_from_slice(&seq.to_ne_bytes());
    Some(at)
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([b[at], b[at + 1]])
}

fn i32_at(b: &[u8], at: usize) -> i32 {
    i32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// The messages in `buf` (a read from a routing socket, or a `sysctl` dump), each as the
/// bytes its `msglen` covers; after the first error, nothing more.
pub struct Messages<'a> {
    rest: &'a [u8],
}

/// The messages in `buf`.
pub fn messages(buf: &[u8]) -> Messages<'_> {
    Messages { rest: buf }
}

impl<'a> Iterator for Messages<'a> {
    type Item = Result<&'a [u8], ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        let b = self.rest;
        if b.is_empty() {
            return None;
        }
        if b.len() < 4 {
            self.rest = &[];
            return Some(Err(ParseError::Short));
        }
        let len = usize::from(u16_at(b, 0));
        if len < 4 || len > b.len() {
            self.rest = &[];
            return Some(Err(ParseError::Length));
        }
        self.rest = &b[len..];
        Some(Ok(&b[..len]))
    }
}

/// The socket addresses that follow a header, by `RTAX_*` index; an empty slice for each
/// one `addrs` doesn't name. Each slice is the `sa_len` bytes of its address.
///
/// Each address takes its `sa_len` rounded up to 4 bytes (4 when `sa_len` is 0), **except
/// the last of a message from a routing socket**, which XNU's `rt_msg1` ends at its
/// `sa_len` with no padding: the message length is the offset of the last address plus
/// its `sa_len` (`len = off + dlen; off += ROUNDUP32(dlen)`, `bsd/net/rtsock.c`). So a
/// last address may end short of its padding, and one of `sa_len` 0 there takes no
/// bytes at all (an IPv6 address of a point-to-point interface given no far end has
/// such an `RTA_BRD`). A `sysctl` dump (`rt_msg2`) pads every address. Both are read.
pub fn sockaddrs(area: &[u8], addrs: i32) -> Result<[&[u8]; RTAX_MAX], ParseError> {
    if addrs as u32 >> RTAX_MAX != 0 {
        return Err(ParseError::Attr);
    }
    let mut out: [&[u8]; RTAX_MAX] = [&[]; RTAX_MAX];
    let mut at = 0;
    for (i, o) in out.iter_mut().enumerate() {
        if addrs & (1 << i) == 0 {
            continue;
        }
        if at == area.len() {
            // A last address of sa_len 0, with no bytes (rt_msg1); so is every one after
            // it, which can only be the same.
            continue;
        }
        let sa_len = usize::from(area[at]);
        if at + sa_len > area.len() {
            return Err(ParseError::Attr);
        }
        *o = &area[at..at + sa_len];
        at = (at + roundup(sa_len)).min(area.len());
    }
    Ok(out)
}

/// A route message (`rt_msghdr` and its socket addresses).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtMsg<'a> {
    /// `rtm_type`.
    pub ty: u8,
    /// `rtm_index`.
    pub index: u16,
    /// `rtm_flags`.
    pub flags: i32,
    /// `rtm_addrs`.
    pub addrs: i32,
    /// `rtm_pid`.
    pub pid: i32,
    /// `rtm_seq`.
    pub seq: i32,
    /// `rtm_errno`.
    pub errno: i32,
    /// The socket addresses, by `RTAX_*` index.
    pub sa: [&'a [u8]; RTAX_MAX],
}

/// Parses one message (as [`messages`] gives it) that carries a `struct rt_msghdr`.
pub fn parse_rt(msg: &[u8]) -> Result<RtMsg<'_>, ParseError> {
    if msg.len() < RT_MSGHDR_LEN {
        return Err(ParseError::Short);
    }
    if usize::from(u16_at(msg, 0)) != msg.len() {
        return Err(ParseError::Length);
    }
    if msg[2] != RTM_VERSION {
        return Err(ParseError::Version(msg[2]));
    }
    let addrs = i32_at(msg, 12);
    Ok(RtMsg {
        ty: msg[3],
        index: u16_at(msg, 4),
        flags: i32_at(msg, 8),
        addrs,
        pid: i32_at(msg, 16),
        seq: i32_at(msg, 20),
        errno: i32_at(msg, 24),
        sa: sockaddrs(&msg[RT_MSGHDR_LEN..], addrs)?,
    })
}

/// True if `msg` is the kernel's answer of type `ty` to the request with `seq` and
/// `pid`. Only types that carry a `struct rt_msghdr` can be.
pub fn is_reply(msg: &[u8], ty: u8, seq: i32, pid: i32) -> bool {
    msg.len() >= RT_MSGHDR_LEN
        && msg[2] == RTM_VERSION
        && msg[3] == ty
        && i32_at(msg, 16) == pid
        && i32_at(msg, 20) == seq
}

/// The IP address of a socket address, if it is `AF_INET` or `AF_INET6` and long enough,
/// with any embedded scope cleared (module documentation).
pub fn sa_ip(sa: &[u8]) -> Option<IpAddr> {
    match u32::from(*sa.get(1)?) {
        AF_INET if sa.len() >= 8 => Some(IpAddr::V4(Ipv4Addr::new(sa[4], sa[5], sa[6], sa[7]))),
        AF_INET6 if sa.len() >= 24 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&sa[8..24]);
            let link_local = a[0] == 0xfe && a[1] & 0xc0 == 0x80;
            let scoped_mc = a[0] == 0xff && matches!(a[1] & 0x0f, 1 | 2);
            if link_local || scoped_mc {
                a[2] = 0;
                a[3] = 0;
            }
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

/// The prefix length of a netmask socket address, read by the destination's family:
/// its bytes from where the address starts (4 for IPv4, 8 for IPv6), the missing ones
/// zero. Refuses a mask that is not ones then zeros.
pub fn mask_len(sa: &[u8], v6: bool) -> Result<u8, ParseError> {
    let (off, n) = if v6 { (8, 16) } else { (4, 4) };
    let mut m = [0u8; 16];
    let have = sa.get(off..).unwrap_or(&[]);
    let k = have.len().min(n);
    m[..k].copy_from_slice(&have[..k]);
    let bits = u128::from_be_bytes(m);
    let len = bits.leading_ones();
    let want = u128::MAX.checked_shl(128 - len).unwrap_or(0);
    if bits != want || len > n as u32 * 8 {
        return Err(ParseError::Mask);
    }
    Ok(len as u8)
}

fn kind_of(flags: i32) -> RouteKind {
    if flags & RTF_LOCAL != 0 {
        RouteKind::Local
    } else if flags & RTF_BROADCAST != 0 {
        RouteKind::Broadcast
    } else if flags & RTF_MULTICAST != 0 {
        RouteKind::Multicast
    } else if flags & RTF_BLACKHOLE != 0 {
        RouteKind::Blackhole
    } else if flags & RTF_REJECT != 0 {
        RouteKind::Unreachable
    } else {
        RouteKind::Unicast
    }
}

/// The route a message describes; `Ok(None)` if its destination is not an IP address
/// (or there is none). With no netmask the route is to one address (the kernel keeps a
/// host route with none). A gateway that is a link address gives no gateway, and its
/// interface index when `rtm_index` is 0.
pub fn route_of(m: &RtMsg<'_>) -> Result<Option<Route>, ParseError> {
    let Some(dst) = sa_ip(m.sa[RTAX_DST]) else {
        return Ok(None);
    };
    let v6 = dst.is_ipv6();
    let len = if m.addrs & RTA_NETMASK != 0 {
        mask_len(m.sa[RTAX_NETMASK], v6)?
    } else if v6 {
        128
    } else {
        32
    };
    let mut r = Route::new(Prefix::new(dst, len).ok_or(ParseError::Mask)?);
    r.index = u32::from(m.index);
    let gw = m.sa[RTAX_GATEWAY];
    match gw.get(1) {
        Some(&AF_LINK) => {
            if r.index == 0 && gw.len() >= 4 {
                r.index = u32::from(u16_at(gw, 2));
            }
        }
        Some(_) => r.gateway = sa_ip(gw).filter(|g| g.is_ipv6() == v6),
        None => {}
    }
    r.kind = kind_of(m.flags);
    r.flags = m.flags as u32;
    Ok(Some(r))
}

/// The interface index and whether it is up and running, of an `RTM_IFINFO` message
/// (`struct if_msghdr`): up if `IFF_UP` and `IFF_RUNNING`.
pub fn ifinfo(msg: &[u8]) -> Result<(u32, bool), ParseError> {
    if msg.len() < IF_MSGHDR_LEN {
        return Err(ParseError::Short);
    }
    let flags = i32_at(msg, 8);
    let index = u32::from(u16_at(msg, 12));
    Ok((index, flags & IFF_UP != 0 && flags & IFF_RUNNING != 0))
}

/// The kind of a link of type `ty` (`ifi_type`, an `IFT_*`) with `IFF_*` flags
/// ([`LinkKind`]): loopback by its flag or type; a tunnel by a tunnel's type (GIF, 6to4),
/// or `IFT_OTHER` with `IFF_POINTOPOINT` (a utun or IPsec interface: another VPN's);
/// point-to-point by `IFF_POINTOPOINT` or PPP; else normal.
pub fn link_kind(ty: u8, flags: i32) -> LinkKind {
    let p2p = flags & IFF_POINTOPOINT != 0;
    if flags & IFF_LOOPBACK != 0 || ty == IFT_LOOP {
        LinkKind::Loopback
    } else if matches!(ty, IFT_GIF | IFT_STF) || (ty == IFT_OTHER && p2p) {
        LinkKind::Tunnel
    } else if p2p || ty == IFT_PPP {
        LinkKind::PointToPoint
    } else {
        LinkKind::Normal
    }
}

/// The interface index and [`LinkKind`] of an `RTM_IFINFO` message.
pub fn ifinfo_kind(msg: &[u8]) -> Result<(u32, LinkKind), ParseError> {
    if msg.len() < IF_MSGHDR_LEN {
        return Err(ParseError::Short);
    }
    Ok((
        u32::from(u16_at(msg, 12)),
        link_kind(msg[IFM_TYPE_AT], i32_at(msg, 8)),
    ))
}

/// Records in `kinds` the kind of every link an event read names (each `RTM_IFINFO` of
/// this version), but interface `ignore`'s. A second, read-only pass over what
/// [`events`] read: a message it can't parse is skipped here (`events` counts it).
pub fn link_kinds(buf: &[u8], ignore: Option<u32>, kinds: &mut LinkKinds) {
    for msg in messages(buf) {
        let Ok(msg) = msg else {
            return;
        };
        if msg[2] == RTM_VERSION
            && msg[3] == RTM_IFINFO
            && let Ok((index, kind)) = ifinfo_kind(msg)
            && ignore != Some(index)
        {
            kinds.set(index, kind);
        }
    }
}

/// The interface index and IP address (`RTA_IFA`) of an `RTM_NEWADDR` or `RTM_DELADDR`
/// message (`struct ifa_msghdr` and its socket addresses); `None` for an address that is
/// not IPv4 or IPv6.
pub fn ifaddr(msg: &[u8]) -> Result<Option<(u32, IpAddr)>, ParseError> {
    if msg.len() < IFA_MSGHDR_LEN {
        return Err(ParseError::Short);
    }
    let index = u32::from(u16_at(msg, 12));
    let sa = sockaddrs(&msg[IFA_MSGHDR_LEN..], i32_at(msg, 4))?;
    Ok(sa_ip(sa[RTAX_IFA]).map(|a| (index, a)))
}

/// What one message says: a change about an interface (its index first), or nothing.
fn fact(msg: &[u8]) -> Result<Option<(u32, Change)>, ParseError> {
    if msg[2] != RTM_VERSION {
        return Err(ParseError::Version(msg[2]));
    }
    Ok(match msg[3] {
        RTM_NEWADDR | RTM_DELADDR => ifaddr(msg)?.map(|(index, addr)| {
            (
                index,
                Change::Address {
                    index,
                    addr,
                    present: msg[3] == RTM_NEWADDR,
                },
            )
        }),
        RTM_IFINFO => {
            let (index, up) = ifinfo(msg)?;
            Some((index, Change::Link { index, up }))
        }
        RTM_ADD | RTM_DELETE | RTM_CHANGE => {
            let m = parse_rt(msg)?;
            match route_of(&m)? {
                Some(r) if m.errno == 0 && r.dst.is_default() => {
                    Some((r.index, Change::DefaultRoute))
                }
                _ => None,
            }
        }
        _ => None,
    })
}

/// Records in `out` every change that `buf`, read from a routing socket, says, and counts
/// what it saw in `stats`. Messages about interface `ignore` (the tunnel) are counted and
/// skipped.
///
/// - `RTM_NEWADDR` / `RTM_DELADDR` with an IP address in `RTA_IFA`: [`Change::Address`].
/// - `RTM_IFINFO`: [`Change::Link`], up if `IFF_UP` and `IFF_RUNNING`.
/// - `RTM_ADD` / `RTM_DELETE` / `RTM_CHANGE` of a route of length 0 that the kernel
///   carried out (`rtm_errno` 0): [`Change::DefaultRoute`].
/// - Everything else (`RTM_GET` answers, neighbour misses and resolutions, multicast
///   memberships) changes no local address and is only counted.
///
/// **Never the rest of a read dropped for one bad message.** A message that doesn't
/// parse (another version included) is counted (`malformed`), kept in `refused`, and
/// skipped by its own `rtm_msglen`. Only a length that is itself impossible (less than
/// the 4 bytes of length, version and type, or past the end of the read) stops the read:
/// it counts as `lost` and sets [`Changes::lost`] (the caller reads every address and
/// link again).
pub fn events(
    buf: &[u8],
    ignore: Option<u32>,
    out: &mut Changes,
    stats: &mut MonitorStats,
    refused: &mut Refused,
) {
    let mut rest = buf;
    while !rest.is_empty() {
        let len = if rest.len() < 4 {
            None
        } else {
            Some(usize::from(u16_at(rest, 0))).filter(|l| *l >= 4 && *l <= rest.len())
        };
        let Some(len) = len else {
            stats.lost += 1;
            refused.record(
                rest,
                if rest.len() < 4 {
                    ParseError::Short
                } else {
                    ParseError::Length
                },
            );
            out.lose();
            return;
        };
        let msg = &rest[..len];
        rest = &rest[len..];
        stats.messages += 1;
        match fact(msg) {
            Err(e) => {
                stats.malformed += 1;
                refused.record(msg, e);
            }
            Ok(None) => {}
            Ok(Some((index, c))) => {
                if ignore == Some(index) {
                    stats.own += 1;
                } else {
                    stats.changes += 1;
                    out.push(c);
                }
            }
        }
    }
}

/// Adds what a `sysctl` `NET_RT_IFLIST` dump holds to `snap`, by the event parsers: each
/// `RTM_IFINFO` as a link and its state, each `RTM_NEWADDR` of IPv4 or IPv6 as an address.
/// Other messages are skipped (`NET_RT_IFLIST2`'s `RTM_IFINFO2` among them); one that
/// doesn't parse is counted in `snap` and skipped by its length. An impossible length is
/// an error: nothing after it can be found.
pub fn snapshot_dump(dump: &[u8], snap: &mut Snapshot) -> Result<(), ParseError> {
    for msg in messages(dump) {
        let msg = msg?;
        let r = match msg[3] {
            _ if msg[2] != RTM_VERSION => Err(ParseError::Version(msg[2])),
            RTM_IFINFO => ifinfo(msg).and_then(|l| {
                let k = ifinfo_kind(msg)?;
                snap.links.push(l);
                snap.kinds.push(k);
                Ok(())
            }),
            RTM_NEWADDR => ifaddr(msg).map(|a| snap.addrs.extend(a)),
            _ => Ok(()),
        };
        if let Err(e) = r {
            snap.malformed += 1;
            snap.refused.record(msg, e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    /// `struct rt_msghdr` written out field by field (`<net/route.h>`), little-endian,
    /// with the socket addresses after it.
    fn rt(ty: u8, index: u16, flags: i32, addrs: i32, seq: i32, errno: i32, sas: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&((92 + sas.len()) as u16).to_le_bytes()); // rtm_msglen
        v.push(5); // rtm_version
        v.push(ty); // rtm_type
        v.extend_from_slice(&index.to_le_bytes()); // rtm_index
        v.extend_from_slice(&[0, 0]); // padding before the int
        v.extend_from_slice(&flags.to_le_bytes()); // rtm_flags
        v.extend_from_slice(&addrs.to_le_bytes()); // rtm_addrs
        v.extend_from_slice(&77i32.to_le_bytes()); // rtm_pid
        v.extend_from_slice(&seq.to_le_bytes()); // rtm_seq
        v.extend_from_slice(&errno.to_le_bytes()); // rtm_errno
        v.extend_from_slice(&0i32.to_le_bytes()); // rtm_use
        v.extend_from_slice(&0u32.to_le_bytes()); // rtm_inits
        v.extend_from_slice(&[0; 56]); // rtm_rmx
        assert_eq!(v.len(), 92);
        v.extend_from_slice(sas);
        v
    }

    /// `struct sockaddr_in`: len 16, AF_INET, port, address, zero.
    fn sin(a: [u8; 4]) -> Vec<u8> {
        let mut v = vec![16, 2, 0, 0];
        v.extend_from_slice(&a);
        v.extend_from_slice(&[0; 8]);
        v
    }

    /// `struct sockaddr_in6`: len 28, AF_INET6 (30), port, flow, address, scope.
    fn sin6(a: &str) -> Vec<u8> {
        let a: Ipv6Addr = a.parse().unwrap();
        let mut v = vec![28, 30, 0, 0, 0, 0, 0, 0];
        v.extend_from_slice(&a.octets());
        v.extend_from_slice(&[0; 4]);
        v
    }

    /// `struct sockaddr_dl` with only its index.
    fn sdl(index: u16) -> Vec<u8> {
        let mut v = vec![20, 18];
        v.extend_from_slice(&index.to_le_bytes());
        v.extend_from_slice(&[0; 16]);
        v
    }

    #[test]
    fn an_add_through_a_link_has_the_layout_route_sends() {
        let mut b = [0u8; MESSAGE_MAX];
        let n = route_message(
            &mut b,
            RTM_ADD,
            9,
            77,
            &p("198.18.4.0/24"),
            Some(Gateway::Link(12)),
            RTF_UP | RTF_STATIC,
            0,
        )
        .unwrap();
        let mut sas = sin([198, 18, 4, 0]);
        sas.extend_from_slice(&sdl(12));
        sas.extend_from_slice(&sin([255, 255, 255, 0]));
        let want = rt(
            RTM_ADD,
            0,
            RTF_UP | RTF_STATIC,
            RTA_DST | RTA_GATEWAY | RTA_NETMASK,
            9,
            0,
            &sas,
        );
        assert_eq!(&b[..n], &want[..]);
        assert_eq!(n, 92 + 16 + 20 + 16);
        // It parses back to what was asked.
        let m = parse_rt(&b[..n]).unwrap();
        assert_eq!((m.ty, m.seq, m.pid, m.index), (RTM_ADD, 9, 77, 0));
        let r = route_of(&m).unwrap().unwrap();
        assert_eq!((r.dst, r.index, r.gateway), (p("198.18.4.0/24"), 12, None));
        assert!(is_reply(&b[..n], RTM_ADD, 9, 77));
        assert!(!is_reply(&b[..n], RTM_ADD, 9, 78));
        assert!(!is_reply(&b[..n], RTM_GET, 9, 77));
    }

    #[test]
    fn ipv6_ifscope_host_and_get_messages() {
        let mut b = [0u8; MESSAGE_MAX];
        // Scoped, IPv6, a next hop address.
        let n = route_message(
            &mut b,
            RTM_DELETE,
            3,
            77,
            &p("2001:2:0:9::/64"),
            Some(Gateway::Addr("2001:2::1".parse().unwrap())),
            RTF_UP | RTF_GATEWAY | RTF_IFSCOPE,
            12,
        )
        .unwrap();
        assert_eq!(n, 92 + 28 * 3);
        let m = parse_rt(&b[..n]).unwrap();
        assert_eq!(m.index, 12);
        assert_eq!(m.flags, RTF_UP | RTF_GATEWAY | RTF_IFSCOPE);
        let r = route_of(&m).unwrap().unwrap();
        assert_eq!(r.dst, p("2001:2:0:9::/64"));
        assert_eq!(r.gateway, Some("2001:2::1".parse().unwrap()));
        assert_eq!(&b[92..120], &sin6("2001:2:0:9::")[..]);
        // A host route: no netmask, RTF_HOST.
        let n = route_message(
            &mut b,
            RTM_ADD,
            4,
            77,
            &p("198.18.4.7/32"),
            Some(Gateway::Link(3)),
            RTF_UP,
            0,
        )
        .unwrap();
        let m = parse_rt(&b[..n]).unwrap();
        assert_eq!(m.addrs, RTA_DST | RTA_GATEWAY);
        assert_ne!(m.flags & RTF_HOST, 0);
        assert_eq!(route_of(&m).unwrap().unwrap().dst, p("198.18.4.7/32"));
        // A lookup: the destination alone.
        let n = route_message(
            &mut b,
            RTM_GET,
            5,
            77,
            &Prefix::host("127.0.0.1".parse().unwrap()),
            None,
            0,
            0,
        )
        .unwrap();
        assert_eq!(n, 108, "as the probe's RTM_GET");
        assert_eq!(parse_rt(&b[..n]).unwrap().addrs, RTA_DST);
        // Refused: a gateway of the other family, an index past 16 bits, a small buffer.
        assert_eq!(
            route_message(
                &mut b,
                RTM_ADD,
                1,
                1,
                &p("198.18.4.0/24"),
                Some(Gateway::Addr("::1".parse().unwrap())),
                0,
                0
            ),
            None
        );
        assert_eq!(
            route_message(&mut b, RTM_ADD, 1, 1, &p("198.18.4.0/24"), None, 0, 70_000),
            None
        );
        assert_eq!(
            route_message(
                &mut b,
                RTM_ADD,
                1,
                1,
                &p("198.18.4.0/24"),
                Some(Gateway::Link(70_000)),
                0,
                0
            ),
            None
        );
        assert_eq!(
            route_message(
                &mut b[..100],
                RTM_ADD,
                1,
                1,
                &p("198.18.4.0/24"),
                None,
                0,
                0
            ),
            None
        );
    }

    /// A dump entry as the probe saw the default route: DST, GATEWAY, a NETMASK with
    /// `sa_len` 0 taking 4 bytes, and IFA; 144 bytes.
    #[test]
    fn a_default_route_with_an_empty_netmask_parses() {
        let mut sas = sin([0, 0, 0, 0]);
        sas.extend_from_slice(&sin([192, 0, 2, 1]));
        sas.extend_from_slice(&[0, 0, 0, 0]); // the netmask: sa_len 0
        sas.extend_from_slice(&sin([192, 0, 2, 9]));
        let flags = 0x4001_0803; // as the probe saw it
        let msg = rt(RTM_GET, 12, flags, 0x27, 0, 0, &sas);
        assert_eq!(msg.len(), 144, "as the probe measured");
        let m = parse_rt(&msg).unwrap();
        let r = route_of(&m).unwrap().unwrap();
        assert!(r.dst.is_default());
        assert_eq!(
            (r.index, r.gateway),
            (12, Some("192.0.2.1".parse().unwrap()))
        );
        assert_eq!(r.kind, RouteKind::Unicast);
        assert_eq!(m.sa[RTAX_IFA], &sin([192, 0, 2, 9])[..]);
    }

    #[test]
    fn netmasks_cut_short_and_scoped_addresses_read_right() {
        assert_eq!(mask_len(&[], false), Ok(0));
        assert_eq!(mask_len(&[5, 0, 0, 0, 255], false), Ok(8));
        assert_eq!(mask_len(&[7, 2, 0, 0, 255, 255, 240], false), Ok(20));
        assert_eq!(mask_len(&sin([255, 255, 255, 255]), false), Ok(32));
        assert_eq!(
            mask_len(&[6, 0, 0, 0, 255, 0x0f], false),
            Err(ParseError::Mask)
        );
        let mut m6 = vec![14, 30, 0, 0, 0, 0, 0, 0];
        m6.extend_from_slice(&[255; 6]);
        assert_eq!(mask_len(&m6, true), Ok(48));
        assert_eq!(mask_len(&sin6("ffff:ffff:ffff:ffff::"), true), Ok(64));
        assert_eq!(mask_len(&sin6("ffff::1"), true), Err(ParseError::Mask));
        // fe80:5::1 inside the kernel is fe80::1 on interface 5.
        assert_eq!(sa_ip(&sin6("fe80:5::1")), Some("fe80::1".parse().unwrap()));
        assert_eq!(sa_ip(&sin6("ff02:5::1")), Some("ff02::1".parse().unwrap()));
        assert_eq!(
            sa_ip(&sin6("2001:2::1")),
            Some("2001:2::1".parse().unwrap())
        );
        assert_eq!(sa_ip(&sin6("2001:2::1")[..23]), None);
        assert_eq!(sa_ip(&sin([1, 2, 3, 4])[..7]), None);
        assert_eq!(sa_ip(&sdl(3)), None);
        assert_eq!(sa_ip(&[]), None);
    }

    #[test]
    fn malformed_messages_are_refused() {
        let ok = rt(RTM_GET, 1, 0, RTA_DST, 0, 0, &sin([127, 0, 0, 1]));
        assert!(parse_rt(&ok).is_ok());
        assert_eq!(parse_rt(&ok[..91]), Err(ParseError::Short));
        assert_eq!(
            parse_rt(&ok[..100]),
            Err(ParseError::Length),
            "msglen says 108"
        );
        let mut v = ok.clone();
        v[2] = 4;
        assert_eq!(parse_rt(&v), Err(ParseError::Version(4)));
        // A bit past RTAX_MAX, a sockaddr longer than its room. (An address named but
        // with no bytes at the end is one of sa_len 0, as rt_msg1 sends it: read as
        // empty.)
        let v = rt(
            RTM_GET,
            1,
            0,
            RTA_DST | RTA_GATEWAY,
            0,
            0,
            &sin([127, 0, 0, 1]),
        );
        assert_eq!(parse_rt(&v).unwrap().sa[RTAX_GATEWAY], &[] as &[u8]);
        let v = rt(RTM_GET, 1, 0, 0x100, 0, 0, &[]);
        assert_eq!(parse_rt(&v), Err(ParseError::Attr));
        let mut sa = sin([127, 0, 0, 1]);
        sa[0] = 17;
        let v = rt(RTM_GET, 1, 0, RTA_DST, 0, 0, &sa);
        assert_eq!(parse_rt(&v), Err(ParseError::Attr));
        // A bad netmask.
        let mut sas = sin([198, 18, 0, 0]);
        sas.extend_from_slice(&sin([255, 0, 255, 0]));
        let v = rt(RTM_ADD, 1, 0, RTA_DST | RTA_NETMASK, 0, 0, &sas);
        assert_eq!(route_of(&parse_rt(&v).unwrap()), Err(ParseError::Mask));
        // A destination that is no IP address is no route, and no error.
        let v = rt(RTM_GET, 1, 0, RTA_DST, 0, 0, &sdl(4));
        assert_eq!(route_of(&parse_rt(&v).unwrap()), Ok(None));
        // The message stream: msglen 0, past the end, short.
        assert_eq!(
            messages(&[0, 0, 5, 1]).collect::<Vec<_>>(),
            [Err(ParseError::Length)]
        );
        assert_eq!(
            messages(&[200, 0, 5, 1]).collect::<Vec<_>>(),
            [Err(ParseError::Length)]
        );
        assert_eq!(
            messages(&[8, 0]).collect::<Vec<_>>(),
            [Err(ParseError::Short)]
        );
        let mut two = ok.clone();
        two.extend_from_slice(&ok);
        assert_eq!(messages(&two).count(), 2);
    }

    /// `struct ifa_msghdr` and `struct if_msghdr`, little-endian (`<net/if.h>`).
    fn ifa(ty: u8, index: u16, addrs: i32, sas: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&((20 + sas.len()) as u16).to_le_bytes());
        v.extend_from_slice(&[5, ty]);
        v.extend_from_slice(&addrs.to_le_bytes()); // ifam_addrs
        v.extend_from_slice(&0i32.to_le_bytes()); // ifam_flags
        v.extend_from_slice(&index.to_le_bytes()); // ifam_index
        v.extend_from_slice(&[0, 0]);
        v.extend_from_slice(&0i32.to_le_bytes()); // ifam_metric
        v.extend_from_slice(sas);
        v
    }

    fn ifm(index: u16, flags: i32) -> Vec<u8> {
        ifm_of(6, index, flags) // IFT_ETHER
    }

    /// [`ifm`] of interface type `ty` (`ifm_data.ifi_type`).
    fn ifm_of(ty: u8, index: u16, flags: i32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&112u16.to_le_bytes());
        v.extend_from_slice(&[5, RTM_IFINFO]);
        v.extend_from_slice(&0i32.to_le_bytes()); // ifm_addrs
        v.extend_from_slice(&flags.to_le_bytes()); // ifm_flags
        v.extend_from_slice(&index.to_le_bytes()); // ifm_index
        v.extend_from_slice(&[0, 0]);
        v.push(ty); // ifm_data.ifi_type
        v.extend_from_slice(&[0; 95]); // the rest of ifm_data
        v
    }

    /// Paths §7.1's kinds of link from `RTM_IFINFO` (job 72a): loopback,
    /// another VPN's utun or IPsec interface (`IFT_OTHER`, point-to-point), GIF and 6to4
    /// tunnels, PPP and any other point-to-point link, and the rest; from events and from
    /// a full read.
    #[test]
    fn ifinfo_gives_each_links_kind() {
        const IFT_ETHER: u8 = 6;
        let up = IFF_UP | IFF_RUNNING;
        for (ty, flags, want) in [
            (IFT_ETHER, up, LinkKind::Normal),
            (IFT_LOOP, up | IFF_LOOPBACK, LinkKind::Loopback),
            (IFT_ETHER, up | IFF_LOOPBACK, LinkKind::Loopback),
            (IFT_OTHER, up | IFF_POINTOPOINT, LinkKind::Tunnel),
            (IFT_GIF, up | IFF_POINTOPOINT, LinkKind::Tunnel),
            (IFT_STF, up, LinkKind::Tunnel),
            (IFT_PPP, up | IFF_POINTOPOINT, LinkKind::PointToPoint),
            (IFT_ETHER, up | IFF_POINTOPOINT, LinkKind::PointToPoint),
            (IFT_OTHER, up, LinkKind::Normal),
        ] {
            assert_eq!(link_kind(ty, flags), want, "type {ty}, flags {flags:#x}");
            assert_eq!(
                ifinfo_kind(&ifm_of(ty, 9, flags)),
                Ok((9, want)),
                "type {ty}"
            );
        }
        assert_eq!(ifinfo_kind(&ifm(9, 0)[..111]), Err(ParseError::Short));
        let mut buf = ifm_of(IFT_OTHER, 4, up | IFF_POINTOPOINT);
        buf.extend_from_slice(&ifm_of(IFT_ETHER, 5, up));
        buf.extend_from_slice(&ifm_of(IFT_OTHER, 7, up | IFF_POINTOPOINT));
        let mut k = LinkKinds::new();
        link_kinds(&buf, Some(7), &mut k);
        assert_eq!(
            (k.get(4), k.get(5), k.get(7)),
            (Some(LinkKind::Tunnel), Some(LinkKind::Normal), None)
        );
        let mut snap = Snapshot::default();
        snapshot_dump(&ifm_of(IFT_PPP, 3, IFF_POINTOPOINT), &mut snap).unwrap();
        assert_eq!(snap.kinds, vec![(3, LinkKind::PointToPoint)]);
        assert_eq!(snap.links, vec![(3, false)]);
    }

    #[test]
    fn events_coalesce_and_skip_the_tunnel() {
        // RTM_NEWADDR: NETMASK, IFP, IFA, as the kernel sends them.
        let mut sas = sin([255, 255, 255, 0]);
        sas.extend_from_slice(&sdl(7));
        sas.extend_from_slice(&sin([198, 18, 4, 1]));
        let add = ifa(RTM_NEWADDR, 7, RTA_NETMASK | RTA_IFP | RTA_IFA, &sas);
        let mut sas6 = sin6("ffff:ffff:ffff:ffff::");
        sas6.extend_from_slice(&sdl(8));
        sas6.extend_from_slice(&sin6("2001:2:0:4::1"));
        let del6 = ifa(RTM_DELADDR, 8, RTA_NETMASK | RTA_IFP | RTA_IFA, &sas6);
        let mut dsas = sin([0, 0, 0, 0]);
        dsas.extend_from_slice(&sin([192, 0, 2, 1]));
        dsas.extend_from_slice(&[0, 0, 0, 0]);
        let def = rt(
            RTM_ADD,
            4,
            RTF_UP | RTF_GATEWAY | RTF_DONE,
            0x7,
            0,
            0,
            &dsas,
        );
        let failed = rt(RTM_ADD, 4, RTF_UP, 0x7, 0, 17, &dsas);
        let get = rt(RTM_GET, 4, RTF_UP, 0x7, 0, 0, &dsas);
        let mut out = Changes::new();
        let mut st = MonitorStats::default();
        for m in [
            &add,
            &ifm(7, 0x41),
            &del6,
            &def,
            &failed,
            &get,
            &ifm(7, 0x1),
        ] {
            events(m, None, &mut out, &mut st, &mut Refused::new());
        }
        assert_eq!(
            out.as_slice(),
            &[
                Change::Address {
                    index: 7,
                    addr: "198.18.4.1".parse().unwrap(),
                    present: true
                },
                Change::Link {
                    index: 7,
                    up: false
                },
                Change::Address {
                    index: 8,
                    addr: "2001:2:0:4::1".parse().unwrap(),
                    present: false
                },
                Change::DefaultRoute,
            ]
        );
        assert_eq!(
            (st.messages, st.changes, st.own, st.malformed),
            (7, 5, 0, 0)
        );
        let mut out = Changes::new();
        let mut st = MonitorStats::default();
        for m in [&add, &ifm(7, 0x41), &del6, &def] {
            events(m, Some(7), &mut out, &mut st, &mut Refused::new());
        }
        assert_eq!(out.as_slice().len(), 2);
        assert_eq!(st.own, 2);
        // Malformed bodies: counted, kept, nothing recorded from them, and the read goes
        // on past each by its length.
        let mut out = Changes::new();
        let mut st = MonitorStats::default();
        let mut refused = Refused::new();
        let mut v = add.clone();
        v[2] = 3;
        let short_ifa = ifa(RTM_NEWADDR, 7, RTA_IFA, &[16, 2, 0]);
        let mut both = v.clone();
        both.extend_from_slice(&short_ifa);
        both.extend_from_slice(&ifm(9, 0x41));
        events(&both, None, &mut out, &mut st, &mut refused);
        assert_eq!(out.as_slice(), &[Change::Link { index: 9, up: true }]);
        assert_eq!((st.messages, st.malformed, st.lost), (3, 2, 0));
        assert_eq!(refused.error(), Some(ParseError::Attr));
        assert_eq!(refused.bytes(), &short_ifa[..]);
        assert!(!out.lost());
        // Impossible lengths: the rest of the read is lost, and says so.
        for bad in [&ifm(7, 0x41)[..100], &[1, 0, 5][..], &[0, 0, 5, 14][..]] {
            let mut d = ifm(4, 0x41);
            d.extend_from_slice(bad);
            let mut out = Changes::new();
            let mut st = MonitorStats::default();
            let mut refused = Refused::new();
            events(&d, None, &mut out, &mut st, &mut refused);
            assert_eq!(out.as_slice(), &[Change::Link { index: 4, up: true }]);
            assert!(out.lost());
            assert_eq!((st.messages, st.malformed, st.lost), (1, 0, 1));
            assert_eq!(refused.bytes(), bad);
        }
    }

    /// The forms only a routing socket sends (XNU's `rt_msg1`: the last socket address
    /// ends at its `sa_len`, unpadded), built by that rule from what the first lent Mac
    /// run saw: an IPv6 address of a utun given no far end has an `RTA_BRD` of `sa_len` 0
    /// last, which takes no bytes; a route whose cut-short netmask is last ends inside
    /// its padding.
    #[test]
    fn a_last_address_without_its_padding_is_read() {
        // RTM_NEWADDR, IPv6: NETMASK (a /64, cut to 16 bytes), IFP, IFA, BRD (sa_len 0).
        let mut sas = vec![
            16, 30, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255,
        ];
        sas.extend_from_slice(&sdl(23));
        sas.extend_from_slice(&sin6("2001:2:0:63::1"));
        let m = ifa(
            RTM_NEWADDR,
            23,
            RTA_NETMASK | RTA_IFP | RTA_IFA | 0x80,
            &sas,
        );
        assert_eq!(m.len(), 20 + 16 + 20 + 28, "nothing for the empty RTA_BRD");
        assert_eq!(
            ifaddr(&m),
            Ok(Some((23, "2001:2:0:63::1".parse().unwrap())))
        );
        let mut out = Changes::new();
        let mut st = MonitorStats::default();
        events(&m, None, &mut out, &mut st, &mut Refused::new());
        assert_eq!(
            out.as_slice(),
            &[Change::Address {
                index: 23,
                addr: "2001:2:0:63::1".parse().unwrap(),
                present: true
            }]
        );
        assert_eq!(st.malformed, 0);
        // The same padded, as a sysctl dump has it: read the same.
        let mut padded = m.clone();
        padded.extend_from_slice(&[0; 4]);
        let len = padded.len() as u16;
        padded[..2].copy_from_slice(&len.to_le_bytes());
        assert_eq!(ifaddr(&padded), ifaddr(&m));
        // RTM_ADD of 198.18.63.0/24 with its netmask (sa_len 7) last and unpadded.
        let mut sas = sin([198, 18, 63, 0]);
        sas.extend_from_slice(&sdl(23));
        sas.extend_from_slice(&[7, 2, 0, 0, 255, 255, 255]);
        let r = rt(
            RTM_ADD,
            23,
            RTF_UP | RTF_DONE,
            RTA_DST | RTA_GATEWAY | RTA_NETMASK,
            0,
            0,
            &sas,
        );
        assert_eq!(r.len(), 92 + 16 + 20 + 7);
        let got = route_of(&parse_rt(&r).unwrap()).unwrap().unwrap();
        assert_eq!((got.dst, got.index), (p("198.18.63.0/24"), 23));
        // Still refused: a last address whose sa_len runs past the end.
        let mut cut = r.clone();
        cut.truncate(r.len() - 1);
        let len = cut.len() as u16;
        cut[..2].copy_from_slice(&len.to_le_bytes());
        assert_eq!(parse_rt(&cut), Err(ParseError::Attr));
    }

    /// Real kernel messages (`crate::fixtures::macos`, from a `NET_RT_IFLIST` dump on a
    /// macOS 26.4.1 node), and the routing socket's form of one (derived by `rt_msg1`'s
    /// rule): each parses through the event parser to what it describes, with the
    /// embedded scope of a link-local address cleared.
    #[test]
    fn real_kernel_messages_parse_as_events() {
        use crate::fixtures::{bytes, macos as fx};
        let addr = |index: u32, a: &str| Change::Address {
            index,
            addr: a.parse().unwrap(),
            present: true,
        };
        for (hex, want) in [
            (fx::LO0_IFINFO, Change::Link { index: 1, up: true }),
            (fx::LO0_NEWADDR_V4, addr(1, "127.0.0.1")),
            (fx::LO0_NEWADDR_V6, addr(1, "::1")),
            (fx::LO0_NEWADDR_LINK_LOCAL, addr(1, "fe80::1")),
            (fx::UTUN_NEWADDR_LINK_LOCAL, addr(14, "fe80::63")),
            (fx::UTUN_NEWADDR_LINK_LOCAL_SOCKET, addr(14, "fe80::63")),
        ] {
            let m = bytes(hex);
            assert_eq!(usize::from(u16_at(&m, 0)), m.len());
            let mut out = Changes::new();
            let mut st = MonitorStats::default();
            let mut refused = Refused::new();
            events(&m, None, &mut out, &mut st, &mut refused);
            assert_eq!(out.as_slice(), &[want], "{refused:?}");
            assert_eq!((st.messages, st.malformed, st.lost), (1, 0, 0));
        }
        // The netmask of 127.0.0.1 is cut short (sa_len 5) and still reads as /8; the
        // utun's RTA_BRD is empty in both forms.
        let v4 = bytes(fx::LO0_NEWADDR_V4);
        let sa = sockaddrs(&v4[IFA_MSGHDR_LEN..], i32_at(&v4, 4)).unwrap();
        assert_eq!(sa[RTAX_NETMASK].len(), 5);
        assert_eq!(mask_len(sa[RTAX_NETMASK], false), Ok(8));
        for hex in [
            fx::UTUN_NEWADDR_LINK_LOCAL,
            fx::UTUN_NEWADDR_LINK_LOCAL_SOCKET,
        ] {
            let m = bytes(hex);
            let sa = sockaddrs(&m[IFA_MSGHDR_LEN..], i32_at(&m, 4)).unwrap();
            assert_eq!(i32_at(&m, 4) & 0x80, 0x80, "RTA_BRD is named");
            assert!(sa[7].is_empty());
        }
        // A sysctl dump of all of them reads into a snapshot.
        let mut d = Vec::new();
        for hex in [
            fx::LO0_IFINFO,
            fx::LO0_NEWADDR_V4,
            fx::LO0_NEWADDR_V6,
            fx::LO0_NEWADDR_LINK_LOCAL,
            fx::UTUN_NEWADDR_LINK_LOCAL,
        ] {
            d.extend_from_slice(&bytes(hex));
        }
        let mut snap = Snapshot::default();
        snapshot_dump(&d, &mut snap).unwrap();
        assert_eq!(snap.links, [(1, true)]);
        assert_eq!(snap.kinds, [(1, LinkKind::Loopback)], "a real lo0 message");
        assert_eq!(snap.addrs.len(), 4);
        assert_eq!(snap.malformed, 0);
    }

    /// A sysctl interface dump read into a snapshot: links and addresses, other types
    /// skipped, a bad message counted and passed, an impossible length an error.
    #[test]
    fn an_interface_dump_reads_into_a_snapshot() {
        let mut sas = sin([255, 255, 255, 0]);
        sas.extend_from_slice(&sdl(7));
        sas.extend_from_slice(&sin([198, 18, 4, 1]));
        let mut d = ifm(7, 0x41);
        d.extend_from_slice(&ifa(RTM_NEWADDR, 7, RTA_NETMASK | RTA_IFP | RTA_IFA, &sas));
        d.extend_from_slice(&ifa(RTM_NEWADDR, 7, RTA_IFA, &[16, 2, 0, 0]));
        let mut other = ifm(8, 0x1);
        other[3] = 18; // RTM_IFINFO2: skipped
        d.extend_from_slice(&other);
        let mut snap = Snapshot::default();
        snapshot_dump(&d, &mut snap).unwrap();
        assert_eq!(snap.links, [(7, true)]);
        assert_eq!(snap.addrs, [(7, "198.18.4.1".parse().unwrap())]);
        assert_eq!(snap.malformed, 1);
        assert_eq!(snapshot_dump(&d[..100], &mut snap), Err(ParseError::Length));
    }
}
