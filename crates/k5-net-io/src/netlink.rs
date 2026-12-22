//! rtnetlink messages, Linux's interface to its routing table, as plain code that builds
//! on every platform (the tests and the fuzz targets run it on macOS too).
//!
//! The layouts are those of the kernel's UAPI headers, all in host byte order (both
//! platforms k5net builds for are little-endian; the tests write the bytes out):
//!
//! - `<linux/netlink.h>`: `struct nlmsghdr` (16 bytes: `u32` length, `u16` type, `u16`
//!   flags, `u32` sequence, `u32` port id), messages padded to 4 bytes
//!   (`NLMSG_ALIGN`); `struct nlmsgerr` (an `int` error, negative, then the request's
//!   header).
//! - `<linux/rtnetlink.h>`: `struct rtmsg` (12 bytes: family, destination length,
//!   source length, TOS, table, protocol, scope, type, then `u32` flags); `struct rtattr`
//!   (4 bytes: `u16` length, `u16` type), attributes padded to 4 (`RTA_ALIGN`);
//!   `struct rtnexthop` (8 bytes: `u16` length, flags, hops, `int` interface index).
//! - `<linux/if_addr.h>`: `struct ifaddrmsg` (8 bytes: family, prefix length, flags,
//!   scope, `u32` index).
//! - `<linux/rtnetlink.h>` / `<linux/if_link.h>`: `struct ifinfomsg` (16 bytes: family,
//!   pad, `u16` type, `int` index, `u32` flags, `u32` change).
//!
//! The sizes were also read from the C compiler on a Linux compute node (this job's
//! probe: `nlmsghdr=16 rtmsg=12 ifaddrmsg=8 ifinfomsg=16 rtattr=4 nlmsgerr=20
//! rtnexthop=8`).
//!
//! Builders write into a caller's buffer and return the length, or `None` if it is too
//! small. Parsers take untrusted bytes and refuse anything that doesn't fit, without
//! panicking and without allocating.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::route::{
    Change, Changes, LinkKind, LinkKinds, MonitorStats, ParseError, Prefix, Refused, Route,
    RouteError, RouteKind, Snapshot,
};

/// `NLMSG_HDRLEN`.
pub const NLMSG_HDRLEN: usize = 16;
/// `NLMSG_NOOP`.
pub const NLMSG_NOOP: u16 = 1;
/// `NLMSG_ERROR`: an error, or with error 0 an acknowledgement.
pub const NLMSG_ERROR: u16 = 2;
/// `NLMSG_DONE`: the end of a dump.
pub const NLMSG_DONE: u16 = 3;
/// `RTM_NEWLINK`.
pub const RTM_NEWLINK: u16 = 16;
/// `RTM_DELLINK`.
pub const RTM_DELLINK: u16 = 17;
/// `RTM_NEWADDR`.
pub const RTM_NEWADDR: u16 = 20;
/// `RTM_DELADDR`.
pub const RTM_DELADDR: u16 = 21;
/// `RTM_NEWROUTE`.
pub const RTM_NEWROUTE: u16 = 24;
/// `RTM_DELROUTE`.
pub const RTM_DELROUTE: u16 = 25;
/// `RTM_GETROUTE`.
pub const RTM_GETROUTE: u16 = 26;

/// `NLM_F_REQUEST`.
pub const NLM_F_REQUEST: u16 = 0x1;
/// `NLM_F_MULTI`: one of several messages of a dump.
pub const NLM_F_MULTI: u16 = 0x2;
/// `NLM_F_ACK`.
pub const NLM_F_ACK: u16 = 0x4;
/// `NLM_F_DUMP_INTR`: the table changed during the dump, so it may be inconsistent.
pub const NLM_F_DUMP_INTR: u16 = 0x10;
/// `NLM_F_DUMP` (`NLM_F_ROOT | NLM_F_MATCH`).
pub const NLM_F_DUMP: u16 = 0x300;
/// `NLM_F_EXCL`: refuse to replace a route that exists.
pub const NLM_F_EXCL: u16 = 0x200;
/// `NLM_F_CREATE`.
pub const NLM_F_CREATE: u16 = 0x400;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
/// The flag bits of an attribute's type (`NLA_F_NESTED`, `NLA_F_NET_BYTEORDER`).
const NLA_TYPE_MASK: u16 = 0x3fff;

/// Linux's `AF_INET`.
pub const AF_INET: u8 = 2;
/// Linux's `AF_INET6` (10; Darwin's is 30).
pub const AF_INET6: u8 = 10;
/// `RT_TABLE_MAIN`.
pub const RT_TABLE_MAIN: u8 = 254;
/// `RT_TABLE_LOCAL`.
pub const RT_TABLE_LOCAL: u8 = 255;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_NOWHERE: u8 = 255;
const RTN_UNICAST: u8 = 1;

/// The multicast groups an event socket joins (`RTNLGRP_*`, joined one by one with
/// `NETLINK_ADD_MEMBERSHIP`): `LINK` (1), `IPV4_IFADDR` (5), `IPV4_ROUTE` (7),
/// `IPV6_IFADDR` (9), `IPV6_ROUTE` (11). They are the bits of `RTMGRP_LINK |
/// RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE` =
/// `0x551`, counted from 1.
pub const GROUPS: [u32; 5] = [1, 5, 7, 9, 11];

/// `IFF_UP`.
pub const IFF_UP: u32 = 0x1;
/// `IFF_RUNNING`: the link is operationally up (RFC 2863).
pub const IFF_RUNNING: u32 = 0x40;

/// The room a request built here can need: a header, a `struct rtmsg` and three
/// attributes of at most 16 bytes of data each.
pub const REQUEST_MAX: usize = NLMSG_HDRLEN + 12 + 3 * 20;

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// A writer into a caller's buffer that remembers when it ran out of room.
struct W<'a> {
    b: &'a mut [u8],
    at: usize,
    full: bool,
}

impl W<'_> {
    fn put(&mut self, bytes: &[u8]) {
        match self.b.get_mut(self.at..self.at + bytes.len()) {
            Some(d) if !self.full => {
                d.copy_from_slice(bytes);
                self.at += bytes.len();
            }
            _ => self.full = true,
        }
    }

    fn pad(&mut self) {
        let n = align4(self.at) - self.at;
        self.put(&[0; 3][..n]);
    }

    fn attr(&mut self, ty: u16, data: &[u8]) {
        self.put(&((4 + data.len()) as u16).to_ne_bytes());
        self.put(&ty.to_ne_bytes());
        self.put(data);
        self.pad();
    }

    /// Writes the message length into the header and returns it.
    fn finish(self) -> Option<usize> {
        if self.full {
            return None;
        }
        let len = self.at as u32;
        self.b[..4].copy_from_slice(&len.to_ne_bytes());
        Some(self.at)
    }
}

fn header(b: &mut [u8], ty: u16, flags: u16, seq: u32) -> W<'_> {
    let mut w = W {
        b,
        at: 0,
        full: false,
    };
    w.put(&0u32.to_ne_bytes()); // the length, written by `finish`
    w.put(&ty.to_ne_bytes());
    w.put(&flags.to_ne_bytes());
    w.put(&seq.to_ne_bytes());
    w.put(&0u32.to_ne_bytes()); // port id 0: the kernel fills in ours
    w
}

fn octets(a: IpAddr) -> ([u8; 16], usize, u8) {
    match a {
        IpAddr::V4(a) => {
            let mut b = [0; 16];
            b[..4].copy_from_slice(&a.octets());
            (b, 4, AF_INET)
        }
        IpAddr::V6(a) => (a.octets(), 16, AF_INET6),
    }
}

/// Adding or removing a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteOp {
    /// `RTM_NEWROUTE` with `NLM_F_CREATE | NLM_F_EXCL`: refused with `EEXIST` if it is
    /// there.
    Add,
    /// `RTM_DELROUTE`: refused with `ESRCH` if it is not there.
    Delete,
}

/// A request to add or remove the route to `dst` straight out of interface `oif` (no
/// gateway) in the main table, acknowledged (`NLM_F_ACK`). As `ip route add <dst> dev
/// <oif>` builds it: protocol `static`, type unicast, scope `link` for IPv4 and
/// `universe` for IPv6 on an add; on a delete, protocol unset and scope `nowhere`, which
/// match any.
pub fn route_request(
    buf: &mut [u8],
    op: RouteOp,
    seq: u32,
    dst: &Prefix,
    oif: u32,
    metric: Option<u32>,
) -> Option<usize> {
    let (ty, flags) = match op {
        RouteOp::Add => (
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        ),
        RouteOp::Delete => (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK),
    };
    let (addr, alen, family) = octets(dst.addr());
    let (protocol, scope) = match (op, family) {
        (RouteOp::Add, AF_INET) => (RTPROT_STATIC, RT_SCOPE_LINK),
        (RouteOp::Add, _) => (RTPROT_STATIC, RT_SCOPE_UNIVERSE),
        (RouteOp::Delete, _) => (0, RT_SCOPE_NOWHERE),
    };
    let mut w = header(buf, ty, flags, seq);
    w.put(&[
        family,
        dst.length(),
        0,
        0,
        RT_TABLE_MAIN,
        protocol,
        scope,
        RTN_UNICAST,
    ]);
    w.put(&0u32.to_ne_bytes());
    if dst.length() > 0 {
        w.attr(RTA_DST, &addr[..alen]);
    }
    w.attr(RTA_OIF, &oif.to_ne_bytes());
    if let Some(m) = metric {
        w.attr(RTA_PRIORITY, &m.to_ne_bytes());
    }
    w.finish()
}

/// `RTM_NEWQDISC`.
pub const RTM_NEWQDISC: u16 = 36;
/// `NLM_F_REPLACE`.
pub const NLM_F_REPLACE: u16 = 0x100;
/// `TCA_KIND`.
const TCA_KIND: u16 = 1;
/// `TC_H_ROOT`.
const TC_H_ROOT: u32 = 0xffff_ffff;

/// A request to put queueing discipline `kind` (its `TCA_KIND` name, such as
/// `fq_codel`) at the root of interface `ifindex`, creating it or replacing what is
/// there, with the kernel's defaults for it, acknowledged: what `tc qdisc replace dev
/// <dev> root <kind>` sends. A `struct tcmsg` of family `AF_UNSPEC`, handle 0 (the
/// kernel picks one) and parent `TC_H_ROOT`, then `TCA_KIND`. `None` if `kind` is empty,
/// longer than 15 bytes or holds a zero byte.
pub fn qdisc_request(buf: &mut [u8], seq: u32, ifindex: u32, kind: &str) -> Option<usize> {
    if kind.is_empty() || kind.len() > 15 || kind.as_bytes().contains(&0) || ifindex == 0 {
        return None;
    }
    let mut w = header(
        buf,
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    w.put(&[0u8, 0, 0, 0]);
    w.put(&(ifindex as i32).to_ne_bytes());
    w.put(&0u32.to_ne_bytes());
    w.put(&TC_H_ROOT.to_ne_bytes());
    w.put(&0u32.to_ne_bytes());
    let mut name = [0u8; 16];
    name[..kind.len()].copy_from_slice(kind.as_bytes());
    w.attr(TCA_KIND, &name[..=kind.len()]);
    w.finish()
}

/// A request for a dump of every route of every family and table (`RTM_GETROUTE` with
/// `NLM_F_DUMP` and an all-zero `struct rtmsg`): 28 bytes.
pub fn dump_request(buf: &mut [u8], seq: u32) -> Option<usize> {
    dump_request_for(buf, Dump::Routes, seq)
}

/// A request for the route the kernel would use to reach `addr` (`RTM_GETROUTE` with
/// `RTA_DST`, no dump): the answer is one `RTM_NEWROUTE`, or an error.
pub fn get_request(buf: &mut [u8], seq: u32, addr: IpAddr) -> Option<usize> {
    let (a, alen, family) = octets(addr);
    let mut w = header(buf, RTM_GETROUTE, NLM_F_REQUEST, seq);
    w.put(&[family, (alen * 8) as u8, 0, 0, 0, 0, 0, 0]);
    w.put(&0u32.to_ne_bytes());
    w.attr(RTA_DST, &a[..alen]);
    w.finish()
}

/// One message of a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msg<'a> {
    /// `nlmsg_type`.
    pub ty: u16,
    /// `nlmsg_flags`.
    pub flags: u16,
    /// `nlmsg_seq`.
    pub seq: u32,
    /// `nlmsg_pid`.
    pub pid: u32,
    /// The bytes after the header, as long as `nlmsg_len` says.
    pub payload: &'a [u8],
}

/// The messages of a datagram, in order; after the first error, nothing more.
pub struct Msgs<'a> {
    rest: &'a [u8],
}

/// The messages of `datagram`.
pub fn messages(datagram: &[u8]) -> Msgs<'_> {
    Msgs { rest: datagram }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl<'a> Iterator for Msgs<'a> {
    type Item = Result<Msg<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        let b = self.rest;
        if b.is_empty() {
            return None;
        }
        if b.len() < NLMSG_HDRLEN {
            self.rest = &[];
            return Some(Err(ParseError::Short));
        }
        let len = u32_at(b, 0) as usize;
        if len < NLMSG_HDRLEN || len > b.len() {
            self.rest = &[];
            return Some(Err(ParseError::Length));
        }
        let m = Msg {
            ty: u16_at(b, 4),
            flags: u16_at(b, 6),
            seq: u32_at(b, 8),
            pid: u32_at(b, 12),
            payload: &b[NLMSG_HDRLEN..len],
        };
        self.rest = &b[align4(len).min(b.len())..];
        Some(Ok(m))
    }
}

/// The `errno` of an `NLMSG_ERROR` payload (positive), or 0 for an acknowledgement. The
/// payload must hold the error and the request's header (20 bytes), and the error must
/// not be positive.
pub fn error_code(payload: &[u8]) -> Result<i32, ParseError> {
    if payload.len() < 4 + NLMSG_HDRLEN {
        return Err(ParseError::Short);
    }
    let e = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
    if e > 0 || e == i32::MIN {
        return Err(ParseError::Attr);
    }
    Ok(-e)
}

/// The attributes in `b`, as (type without its flag bits, data); after the first error,
/// nothing more.
struct Attrs<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Attrs<'a> {
    type Item = Result<(u16, &'a [u8]), ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        let b = self.rest;
        if b.is_empty() {
            return None;
        }
        if b.len() < 4 {
            self.rest = &[];
            return Some(Err(ParseError::Attr));
        }
        let len = usize::from(u16_at(b, 0));
        if len < 4 || len > b.len() {
            self.rest = &[];
            return Some(Err(ParseError::Attr));
        }
        let item = (u16_at(b, 2) & NLA_TYPE_MASK, &b[4..len]);
        self.rest = &b[align4(len).min(b.len())..];
        Some(Ok(item))
    }
}

fn ip_of(data: &[u8], family: u8) -> Result<IpAddr, ParseError> {
    match (family, data.len()) {
        (AF_INET, 4) => Ok(IpAddr::V4(Ipv4Addr::new(
            data[0], data[1], data[2], data[3],
        ))),
        (AF_INET6, 16) => {
            let mut a = [0u8; 16];
            a.copy_from_slice(data);
            Ok(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => Err(ParseError::Attr),
    }
}

fn u32_of(data: &[u8]) -> Result<u32, ParseError> {
    match data {
        [a, b, c, d] => Ok(u32::from_ne_bytes([*a, *b, *c, *d])),
        _ => Err(ParseError::Attr),
    }
}

fn kind_of(t: u8) -> RouteKind {
    match t {
        1 => RouteKind::Unicast,
        2 => RouteKind::Local,
        3 => RouteKind::Broadcast,
        5 => RouteKind::Multicast,
        6 => RouteKind::Blackhole,
        7 | 8 => RouteKind::Unreachable,
        t => RouteKind::Other(t),
    }
}

/// The route in an `RTM_NEWROUTE` or `RTM_DELROUTE` payload; `Ok(None)` for a family
/// other than IPv4 and IPv6 (a dump of every family includes others). The interface is
/// `RTA_OIF`, or the first next hop's of `RTA_MULTIPATH`; the table is `RTA_TABLE`, or
/// `rtm_table`.
pub fn parse_route(payload: &[u8]) -> Result<Option<Route>, ParseError> {
    if payload.len() < 12 {
        return Err(ParseError::Short);
    }
    let family = payload[0];
    let dst_len = payload[1];
    let max = match family {
        AF_INET => 32,
        AF_INET6 => 128,
        _ => return Ok(None),
    };
    if dst_len > max {
        return Err(ParseError::Mask);
    }
    let zero = if family == AF_INET {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let mut dst = zero;
    let mut r = Route::new(Prefix::new(zero, 0).ok_or(ParseError::Mask)?);
    r.table = u32::from(payload[4]);
    r.protocol = payload[5];
    r.kind = kind_of(payload[7]);
    r.flags = u32_at(payload, 8);
    let mut oif = None;
    let mut first_hop = None;
    for a in (Attrs {
        rest: &payload[12..],
    }) {
        let (ty, data) = a?;
        match ty {
            RTA_DST => dst = ip_of(data, family)?,
            RTA_GATEWAY => r.gateway = Some(ip_of(data, family)?),
            RTA_OIF => oif = Some(u32_of(data)?),
            RTA_PRIORITY => r.metric = u32_of(data)?,
            RTA_TABLE => r.table = u32_of(data)?,
            RTA_MULTIPATH => first_hop = Some(first_next_hop(data, family)?),
            _ => {}
        }
    }
    r.dst = Prefix::new(dst, dst_len).ok_or(ParseError::Mask)?;
    match (oif, first_hop) {
        (Some(i), _) => r.index = i,
        (None, Some((i, gw))) => {
            r.index = i;
            if r.gateway.is_none() {
                r.gateway = gw;
            }
        }
        (None, None) => {}
    }
    Ok(Some(r))
}

/// The interface and gateway of the first `struct rtnexthop` of an `RTA_MULTIPATH`.
fn first_next_hop(data: &[u8], family: u8) -> Result<(u32, Option<IpAddr>), ParseError> {
    if data.len() < 8 {
        return Err(ParseError::Attr);
    }
    let len = usize::from(u16_at(data, 0));
    if len < 8 || len > data.len() {
        return Err(ParseError::Attr);
    }
    let index = u32_at(data, 4);
    let mut gw = None;
    for a in (Attrs {
        rest: &data[8..len],
    }) {
        let (ty, d) = a?;
        if ty == RTA_GATEWAY {
            gw = Some(ip_of(d, family)?);
        }
    }
    Ok((index, gw))
}

/// The interface and address of an `RTM_NEWADDR` or `RTM_DELADDR` payload: `IFA_LOCAL`
/// if there is one (on a point-to-point link `IFA_ADDRESS` is the far end), else
/// `IFA_ADDRESS`. `Ok(None)` for a family other than IPv4 and IPv6.
pub fn parse_addr(payload: &[u8]) -> Result<Option<(u32, IpAddr)>, ParseError> {
    if payload.len() < 8 {
        return Err(ParseError::Short);
    }
    let family = payload[0];
    if family != AF_INET && family != AF_INET6 {
        return Ok(None);
    }
    if payload[1] > if family == AF_INET { 32 } else { 128 } {
        return Err(ParseError::Mask);
    }
    let index = u32_at(payload, 4);
    let (mut local, mut address) = (None, None);
    for a in (Attrs {
        rest: &payload[8..],
    }) {
        let (ty, data) = a?;
        match ty {
            IFA_LOCAL => local = Some(ip_of(data, family)?),
            IFA_ADDRESS => address = Some(ip_of(data, family)?),
            _ => {}
        }
    }
    let addr = local.or(address).ok_or(ParseError::Attr)?;
    Ok(Some((index, addr)))
}

/// The interface index and `IFF_*` flags of an `RTM_NEWLINK` or `RTM_DELLINK` payload.
pub fn parse_link(payload: &[u8]) -> Result<(u32, u32), ParseError> {
    if payload.len() < 16 {
        return Err(ParseError::Short);
    }
    Ok((u32_at(payload, 4), u32_at(payload, 8)))
}

/// `IFF_LOOPBACK`.
pub const IFF_LOOPBACK: u32 = 0x8;
/// `IFF_POINTOPOINT`.
pub const IFF_POINTOPOINT: u32 = 0x10;
/// `ARPHRD_PPP`.
pub const ARPHRD_PPP: u16 = 512;
/// `ARPHRD_TUNNEL` (IP-in-IP).
pub const ARPHRD_TUNNEL: u16 = 768;
/// `ARPHRD_TUNNEL6` (IP-in-IPv6).
pub const ARPHRD_TUNNEL6: u16 = 769;
/// `ARPHRD_LOOPBACK`.
pub const ARPHRD_LOOPBACK: u16 = 772;
/// `ARPHRD_SIT` (IPv6-in-IPv4).
pub const ARPHRD_SIT: u16 = 776;
/// `ARPHRD_IPGRE`.
pub const ARPHRD_IPGRE: u16 = 778;
/// `ARPHRD_IP6GRE`.
pub const ARPHRD_IP6GRE: u16 = 823;
/// `ARPHRD_NONE`: a link with no link layer (a TUN, WireGuard).
pub const ARPHRD_NONE: u16 = 0xfffe;

/// The kind of a link with hardware type `ty` (`ifi_type`, an `ARPHRD_*`) and `IFF_*`
/// flags ([`LinkKind`]): loopback by its flag or type; a tunnel by a type no physical link
/// has (`ARPHRD_NONE`, the IP tunnels); point-to-point by `IFF_POINTOPOINT` (PPP among
/// them); else normal.
pub fn link_kind(ty: u16, flags: u32) -> LinkKind {
    if flags & IFF_LOOPBACK != 0 || ty == ARPHRD_LOOPBACK {
        LinkKind::Loopback
    } else if matches!(
        ty,
        ARPHRD_NONE | ARPHRD_TUNNEL | ARPHRD_TUNNEL6 | ARPHRD_SIT | ARPHRD_IPGRE | ARPHRD_IP6GRE
    ) {
        LinkKind::Tunnel
    } else if flags & IFF_POINTOPOINT != 0 || ty == ARPHRD_PPP {
        LinkKind::PointToPoint
    } else {
        LinkKind::Normal
    }
}

/// The interface index and [`LinkKind`] of an `RTM_NEWLINK` payload (`struct ifinfomsg`:
/// `ifi_type` at 2, `ifi_index` at 4, `ifi_flags` at 8).
pub fn parse_link_kind(payload: &[u8]) -> Result<(u32, LinkKind), ParseError> {
    if payload.len() < 16 {
        return Err(ParseError::Short);
    }
    Ok((
        u32_at(payload, 4),
        link_kind(u16_at(payload, 2), u32_at(payload, 8)),
    ))
}

/// Records in `kinds` the kind of every link an event datagram names (each
/// `RTM_NEWLINK`, a repeat of the last state included; an `RTM_DELLINK` forgets its
/// interface), but interface `ignore`'s. A second, read-only pass over what [`events`]
/// read: a message it can't parse is skipped here (`events` counts it).
pub fn link_kinds(datagram: &[u8], ignore: Option<u32>, kinds: &mut LinkKinds) {
    for m in messages(datagram) {
        let Ok(m) = m else {
            return;
        };
        match m.ty {
            RTM_NEWLINK => {
                if let Ok((index, kind)) = parse_link_kind(m.payload)
                    && ignore != Some(index)
                {
                    kinds.set(index, kind);
                }
            }
            RTM_DELLINK => {
                if let Ok((index, _)) = parse_link(m.payload) {
                    kinds.forget(index);
                }
            }
            _ => {}
        }
    }
}

/// True if a link with these `IFF_*` flags is up and running.
pub fn link_up(flags: u32) -> bool {
    flags & IFF_UP != 0 && flags & IFF_RUNNING != 0
}

/// The most interfaces whose last link state [`LinkStates`] remembers.
pub const LINKS_MAX: usize = 64;

/// The link state last reported for each interface, in a fixed table.
/// `RTM_NEWLINK` is sent for many reasons (flags, MTU, carrier, name, statistics); a
/// message whose state (up and running, or not) is the one last reported for its
/// interface is not a change, and is skipped.
///
/// The first message about an interface is always reported. Past [`LINKS_MAX`]
/// interfaces the oldest entry is reused, so an interface it forgot is reported again
/// once: never a change missed, at worst a repeat. After messages were lost the caller
/// clears it ([`LinkStates::clear`]), so the next message about each interface is
/// reported. An interface that is deleted is forgotten.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkStates {
    index: [u32; LINKS_MAX],
    up: [bool; LINKS_MAX],
    n: usize,
    next: usize,
}

impl Default for LinkStates {
    fn default() -> Self {
        LinkStates::new()
    }
}

impl LinkStates {
    /// Remembering nothing.
    pub const fn new() -> LinkStates {
        LinkStates {
            index: [0; LINKS_MAX],
            up: [false; LINKS_MAX],
            n: 0,
            next: 0,
        }
    }

    /// Forgets everything.
    pub fn clear(&mut self) {
        self.n = 0;
        self.next = 0;
    }

    /// The state last reported for interface `index`.
    pub fn get(&self, index: u32) -> Option<bool> {
        let k = self.index[..self.n].iter().position(|i| *i == index)?;
        Some(self.up[k])
    }

    /// Records that interface `index` is `up`; true if that is a change from the state
    /// last reported for it (or there was none).
    pub fn changed(&mut self, index: u32, up: bool) -> bool {
        if let Some(k) = self.index[..self.n].iter().position(|i| *i == index) {
            let was = self.up[k];
            self.up[k] = up;
            return was != up;
        }
        let k = if self.n < LINKS_MAX {
            self.n += 1;
            self.n - 1
        } else {
            let k = self.next;
            self.next = (self.next + 1) % LINKS_MAX;
            k
        };
        self.index[k] = index;
        self.up[k] = up;
        true
    }

    /// Forgets interface `index` (it was deleted).
    pub fn forget(&mut self, index: u32) {
        if let Some(k) = self.index[..self.n].iter().position(|i| *i == index) {
            self.n -= 1;
            self.index[k] = self.index[self.n];
            self.up[k] = self.up[self.n];
            if self.next > self.n {
                self.next = 0;
            }
        }
    }
}

/// What one message of an event read is, before the tunnel filter.
enum Fact {
    Change(u32, Change),
    /// A link message whose state is the one last reported.
    Repeat,
    Nothing,
}

/// The fact in one message of type `ty` with `payload`, updating `links` for a link
/// message about any interface but `ignore`.
fn fact(
    ty: u16,
    payload: &[u8],
    ignore: Option<u32>,
    links: &mut LinkStates,
) -> Result<Fact, ParseError> {
    Ok(match ty {
        RTM_NEWADDR | RTM_DELADDR => match parse_addr(payload)? {
            Some((index, addr)) => Fact::Change(
                index,
                Change::Address {
                    index,
                    addr,
                    present: ty == RTM_NEWADDR,
                },
            ),
            None => Fact::Nothing,
        },
        RTM_NEWLINK | RTM_DELLINK => {
            let (index, flags) = parse_link(payload)?;
            let up = ty == RTM_NEWLINK && link_up(flags);
            // The tunnel's own: counted and skipped by the caller, never recorded.
            let changed = ignore == Some(index) || links.changed(index, up);
            if ty == RTM_DELLINK && ignore != Some(index) {
                links.forget(index);
            }
            if changed {
                Fact::Change(index, Change::Link { index, up })
            } else {
                Fact::Repeat
            }
        }
        RTM_NEWROUTE | RTM_DELROUTE => match parse_route(payload)? {
            Some(r)
                if r.dst.is_default()
                    && r.kind == RouteKind::Unicast
                    && r.table != u32::from(RT_TABLE_LOCAL) =>
            {
                Fact::Change(r.index, Change::DefaultRoute)
            }
            _ => Fact::Nothing,
        },
        _ => Fact::Nothing,
    })
}

/// Records in `out` every change that `datagram`, read from an event socket, says, and
/// counts what it saw in `stats`. Messages about interface `ignore` (the tunnel) are
/// counted and skipped.
///
/// - `RTM_NEWADDR` / `RTM_DELADDR`: [`Change::Address`].
/// - `RTM_NEWLINK`: [`Change::Link`], up if `IFF_UP` and `IFF_RUNNING`, only if that is
///   not the state `links` last recorded for the interface (counted as a repeat if it
///   is); `RTM_DELLINK`: down, the same way, and the interface is forgotten.
/// - `RTM_NEWROUTE` / `RTM_DELROUTE` of a unicast route of length 0 in any table but
///   `local`: [`Change::DefaultRoute`]. Other routes change no local address.
///
/// **Never the rest of a read dropped for one bad message.** A message whose body
/// doesn't parse is counted (`malformed`), kept in `refused`, and skipped by its own
/// `nlmsg_len`; the messages after it are read. Only a length header that is itself
/// impossible (less than a header, or past the end of the datagram) stops the read: then
/// where the next message starts is unknown, so it counts as `lost`, sets
/// [`Changes::lost`] and forgets every link state in `links` (the caller reads every
/// address and link again).
pub fn events(
    datagram: &[u8],
    ignore: Option<u32>,
    links: &mut LinkStates,
    out: &mut Changes,
    stats: &mut MonitorStats,
    refused: &mut Refused,
) {
    let mut rest = datagram;
    while !rest.is_empty() {
        let len = if rest.len() < NLMSG_HDRLEN {
            None
        } else {
            Some(u32_at(rest, 0) as usize).filter(|l| *l >= NLMSG_HDRLEN && *l <= rest.len())
        };
        let Some(len) = len else {
            stats.lost += 1;
            refused.record(
                rest,
                if rest.len() < NLMSG_HDRLEN {
                    ParseError::Short
                } else {
                    ParseError::Length
                },
            );
            out.lose();
            links.clear();
            return;
        };
        let msg = &rest[..len];
        rest = &rest[align4(len).min(rest.len())..];
        stats.messages += 1;
        match fact(u16_at(msg, 4), &msg[NLMSG_HDRLEN..], ignore, links) {
            Err(e) => {
                stats.malformed += 1;
                refused.record(msg, e);
            }
            Ok(Fact::Repeat) => stats.repeats += 1,
            Ok(Fact::Nothing) => {}
            Ok(Fact::Change(index, c)) => {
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

/// What a dump request asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dump {
    /// Every route (`RTM_GETROUTE`, an all-zero `struct rtmsg`).
    Routes,
    /// Every link (`RTM_GETLINK`, an all-zero `struct ifinfomsg`): `RTM_NEWLINK` answers.
    Links,
    /// Every address (`RTM_GETADDR`, an all-zero `struct ifaddrmsg`): `RTM_NEWADDR`
    /// answers.
    Addresses,
}

/// `RTM_GETLINK`.
pub const RTM_GETLINK: u16 = 18;
/// `RTM_GETADDR`.
pub const RTM_GETADDR: u16 = 22;

/// A dump request (`NLM_F_DUMP`) for `what`, of every family: 28, 32 or 24 bytes. The
/// answers of a link or address dump are `RTM_NEWLINK` and `RTM_NEWADDR` messages in the
/// very layout the event groups carry, so a dump is also the source of real kernel
/// messages for the parser's tests (no privilege needed).
pub fn dump_request_for(buf: &mut [u8], what: Dump, seq: u32) -> Option<usize> {
    let (ty, body) = match what {
        Dump::Routes => (RTM_GETROUTE, 12),
        Dump::Links => (RTM_GETLINK, 16),
        Dump::Addresses => (RTM_GETADDR, 8),
    };
    let mut w = header(buf, ty, NLM_F_REQUEST | NLM_F_DUMP, seq);
    w.put(&[0; 16][..body]);
    w.finish()
}

/// Adds what one datagram of a link or address dump holds to `snap`, by the event
/// parsers: each `RTM_NEWLINK` as a link and its state, each `RTM_NEWADDR` of IPv4 or
/// IPv6 as an address. Messages other than those of sequence `seq` are skipped; a body
/// that doesn't parse is counted in `snap` and skipped by its length. Returns true at
/// the dump's end (`NLMSG_DONE`); an error for the kernel's error message, or a length
/// header that doesn't fit (a dump's messages can't be found past it).
pub fn snapshot_datagram(
    datagram: &[u8],
    seq: u32,
    snap: &mut Snapshot,
) -> Result<bool, RouteError> {
    for m in messages(datagram) {
        let m = m?;
        if m.seq != seq {
            continue;
        }
        match m.ty {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                return Err(match error_code(m.payload)? {
                    0 => RouteError::Malformed(ParseError::Attr),
                    e => RouteError::from_errno(e),
                });
            }
            RTM_NEWLINK => match parse_link(m.payload) {
                Ok((index, flags)) => {
                    snap.links.push((index, link_up(flags)));
                    snap.kinds
                        .push((index, link_kind(u16_at(m.payload, 2), flags)));
                }
                Err(e) => {
                    snap.malformed += 1;
                    snap.refused.record(m.payload, e);
                }
            },
            RTM_NEWADDR => match parse_addr(m.payload) {
                Ok(Some(a)) => snap.addrs.push(a),
                Ok(None) => {}
                Err(e) => {
                    snap.malformed += 1;
                    snap.refused.record(m.payload, e);
                }
            },
            _ => {}
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    /// The bytes of a message, written out field by field from the structures of
    /// `<linux/netlink.h>` and `<linux/rtnetlink.h>`, little-endian.
    fn msg(ty: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&((16 + body.len()) as u32).to_le_bytes()); // nlmsg_len
        v.extend_from_slice(&ty.to_le_bytes()); // nlmsg_type
        v.extend_from_slice(&flags.to_le_bytes()); // nlmsg_flags
        v.extend_from_slice(&seq.to_le_bytes()); // nlmsg_seq
        v.extend_from_slice(&4242u32.to_le_bytes()); // nlmsg_pid
        v.extend_from_slice(body);
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
        v
    }

    fn rta(ty: u16, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&((4 + data.len()) as u16).to_le_bytes()); // rta_len
        v.extend_from_slice(&ty.to_le_bytes()); // rta_type
        v.extend_from_slice(data);
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
        v
    }

    /// struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags.
    fn rtmsg(family: u8, dst_len: u8, table: u8, ty: u8) -> Vec<u8> {
        let mut v = vec![family, dst_len, 0, 0, table, 4, 0, ty];
        v.extend_from_slice(&0u32.to_le_bytes());
        v
    }

    /// struct ifaddrmsg: family, prefixlen, flags, scope, index.
    fn ifaddrmsg(family: u8, plen: u8, index: u32) -> Vec<u8> {
        let mut v = vec![family, plen, 0, 0];
        v.extend_from_slice(&index.to_le_bytes());
        v
    }

    /// struct ifinfomsg: family, pad, type, index, flags, change.
    fn ifinfomsg(index: u32, flags: u32) -> Vec<u8> {
        ifinfomsg_of(ARPHRD_NONE, index, flags)
    }

    /// [`ifinfomsg`] of hardware type `ty`.
    fn ifinfomsg_of(ty: u16, index: u32, flags: u32) -> Vec<u8> {
        let mut v = vec![0, 0];
        v.extend_from_slice(&ty.to_ne_bytes());
        v.extend_from_slice(&index.to_ne_bytes());
        v.extend_from_slice(&flags.to_ne_bytes());
        v.extend_from_slice(&0xffff_ffffu32.to_ne_bytes());
        v
    }

    /// Paths §7.1's kinds of link from `RTM_NEWLINK` (job 72a): loopback,
    /// another tunnel (a TUN or WireGuard has no link layer; the IP tunnels), PPP and any
    /// `IFF_POINTOPOINT` link, and the rest; read on every link message, a repeat of the
    /// state included, and forgotten with `RTM_DELLINK`; a full read gives them too.
    #[test]
    fn link_messages_give_each_links_kind() {
        const ETHER: u16 = 1;
        let up = IFF_UP | IFF_RUNNING;
        for (ty, flags, want) in [
            (ETHER, up, LinkKind::Normal),
            (ARPHRD_LOOPBACK, up | IFF_LOOPBACK, LinkKind::Loopback),
            (ETHER, up | IFF_LOOPBACK, LinkKind::Loopback),
            (ARPHRD_NONE, up | IFF_POINTOPOINT, LinkKind::Tunnel),
            (ARPHRD_NONE, up, LinkKind::Tunnel),
            (ARPHRD_TUNNEL, up, LinkKind::Tunnel),
            (ARPHRD_TUNNEL6, up, LinkKind::Tunnel),
            (ARPHRD_SIT, up, LinkKind::Tunnel),
            (ARPHRD_IPGRE, up, LinkKind::Tunnel),
            (ARPHRD_IP6GRE, up, LinkKind::Tunnel),
            (ARPHRD_PPP, up | IFF_POINTOPOINT, LinkKind::PointToPoint),
            (ETHER, up | IFF_POINTOPOINT, LinkKind::PointToPoint),
        ] {
            assert_eq!(link_kind(ty, flags), want, "type {ty}, flags {flags:#x}");
            assert_eq!(
                parse_link_kind(&ifinfomsg_of(ty, 9, flags)),
                Ok((9, want)),
                "type {ty}"
            );
        }
        assert_eq!(parse_link_kind(&[0; 15]), Err(ParseError::Short));
        // Events: the kind is read from every link message, the repeat included; the
        // tunnel's own interface is skipped; a deletion forgets.
        let mut d = msg(
            RTM_NEWLINK,
            0,
            0,
            &ifinfomsg_of(ETHER, 4, IFF_UP | IFF_RUNNING),
        );
        d.extend_from_slice(&msg(
            RTM_NEWLINK,
            0,
            0,
            &ifinfomsg_of(ARPHRD_NONE, 5, IFF_UP | IFF_RUNNING),
        ));
        d.extend_from_slice(&msg(
            RTM_NEWLINK,
            0,
            0,
            &ifinfomsg_of(ARPHRD_NONE, 7, IFF_UP),
        ));
        let mut k = LinkKinds::new();
        link_kinds(&d, Some(7), &mut k);
        assert_eq!(
            (k.get(4), k.get(5), k.get(7)),
            (Some(LinkKind::Normal), Some(LinkKind::Tunnel), None)
        );
        link_kinds(
            &msg(
                RTM_NEWLINK,
                0,
                0,
                &ifinfomsg_of(ARPHRD_PPP, 4, IFF_UP | IFF_RUNNING),
            ),
            None,
            &mut k,
        );
        assert_eq!(
            k.get(4),
            Some(LinkKind::PointToPoint),
            "a repeat of the state, a new kind"
        );
        link_kinds(
            &msg(RTM_DELLINK, 0, 0, &ifinfomsg_of(ARPHRD_NONE, 5, 0)),
            None,
            &mut k,
        );
        assert_eq!(k.get(5), None);
        // A dump.
        let mut snap = Snapshot::default();
        let mut dump = msg(RTM_NEWLINK, 0, 3, &ifinfomsg_of(ARPHRD_SIT, 6, IFF_UP));
        dump.extend_from_slice(&msg(NLMSG_DONE, 0, 3, &[0; 4]));
        assert!(snapshot_datagram(&dump, 3, &mut snap).unwrap());
        assert_eq!(snap.kinds, vec![(6, LinkKind::Tunnel)]);
        assert_eq!(snap.links, vec![(6, false)]);
    }

    #[test]
    fn a_route_add_has_the_layout_ip_route_sends() {
        let mut b = [0u8; REQUEST_MAX];
        let n = route_request(&mut b, RouteOp::Add, 7, &p("198.18.4.0/24"), 5, None).unwrap();
        let mut want = msg(
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            7,
            &[],
        );
        want[12..16].copy_from_slice(&0u32.to_le_bytes()); // port id 0
        // rtmsg: AF_INET, /24, table main, RTPROT_STATIC, RT_SCOPE_LINK, RTN_UNICAST.
        want.extend_from_slice(&[2, 24, 0, 0, 254, 4, 253, 1, 0, 0, 0, 0]);
        want.extend_from_slice(&rta(1, &[198, 18, 4, 0])); // RTA_DST
        want.extend_from_slice(&rta(4, &5u32.to_le_bytes())); // RTA_OIF
        let len = want.len() as u32;
        want[..4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(&b[..n], &want[..]);
        assert_eq!(n, 44, "as the probe's hand-built request");
        // IPv6, a delete, with a metric: scope nowhere, protocol unset, no NLM_F_CREATE.
        let n = route_request(
            &mut b,
            RouteOp::Delete,
            8,
            &p("2001:2:0:9::/64"),
            5,
            Some(100),
        )
        .unwrap();
        assert_eq!(u16::from_le_bytes([b[4], b[5]]), RTM_DELROUTE);
        assert_eq!(u16::from_le_bytes([b[6], b[7]]), NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(&b[16..24], &[10, 64, 0, 0, 254, 0, 255, 1]);
        assert_eq!(n, 16 + 12 + 20 + 8 + 8);
        assert_eq!(&b[28..32], &[20, 0, 1, 0]);
        assert_eq!(&b[32..40], &[0x20, 0x01, 0, 2, 0, 0, 0, 9]);
        assert_eq!(&b[48..52], &[8, 0, 4, 0]);
        assert_eq!(&b[56..60], &[8, 0, 6, 0]);
        assert_eq!(&b[60..64], &100u32.to_le_bytes());
        // A default route has no RTA_DST; too small a buffer is refused.
        let n = route_request(&mut b, RouteOp::Add, 9, &p("0.0.0.0/0"), 5, None).unwrap();
        assert_eq!(n, 16 + 12 + 8);
        assert_eq!(
            route_request(&mut b[..40], RouteOp::Add, 9, &p("198.18.4.0/24"), 5, None),
            None
        );
    }

    #[test]
    fn dump_and_get_requests_have_their_layouts() {
        let mut b = [0u8; REQUEST_MAX];
        let n = dump_request(&mut b, 3).unwrap();
        assert_eq!(n, 28, "as the probe's dump request");
        let mut want = msg(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 3, &[0; 12]);
        want[12..16].copy_from_slice(&[0; 4]);
        assert_eq!(&b[..n], &want[..]);
        let n = get_request(&mut b, 4, "2001:2::1".parse().unwrap()).unwrap();
        assert_eq!(n, 16 + 12 + 20);
        assert_eq!(&b[16..20], &[10, 128, 0, 0]);
        assert_eq!(u16::from_le_bytes([b[6], b[7]]), NLM_F_REQUEST);
        assert_eq!(dump_request(&mut b[..27], 3), None);
    }

    #[test]
    fn messages_split_a_datagram_and_refuse_bad_lengths() {
        let mut d = msg(RTM_NEWROUTE, NLM_F_MULTI, 1, &[1, 2, 3]);
        d.extend_from_slice(&msg(NLMSG_DONE, NLM_F_MULTI, 1, &[0; 4]));
        let all: Vec<_> = messages(&d).collect();
        assert_eq!(all.len(), 2);
        let m0 = all[0].unwrap();
        assert_eq!(
            (m0.ty, m0.flags, m0.seq, m0.pid, m0.payload),
            (24, 2, 1, 4242, &[1, 2, 3][..])
        );
        assert_eq!(all[1].unwrap().ty, NLMSG_DONE);
        // Short, too small a length, past the end: one error, then nothing.
        assert_eq!(
            messages(&d[..15]).collect::<Vec<_>>(),
            [Err(ParseError::Short)]
        );
        let mut bad = d.clone();
        bad[..4].copy_from_slice(&15u32.to_le_bytes());
        assert_eq!(
            messages(&bad).collect::<Vec<_>>(),
            [Err(ParseError::Length)]
        );
        bad[..4].copy_from_slice(&999u32.to_le_bytes());
        assert_eq!(
            messages(&bad).collect::<Vec<_>>(),
            [Err(ParseError::Length)]
        );
        // The last message may end without its padding.
        let one = msg(NLMSG_NOOP, 0, 0, &[9]);
        assert_eq!(messages(&one[..17]).count(), 1);
        assert_eq!(messages(&[]).count(), 0);
    }

    #[test]
    fn an_error_message_reads_as_its_errno() {
        // struct nlmsgerr: int error, then the request's nlmsghdr.
        let mut body = (-1i32).to_le_bytes().to_vec();
        body.extend_from_slice(&[0; 16]);
        assert_eq!(error_code(&body), Ok(1));
        body[..4].copy_from_slice(&0i32.to_le_bytes());
        assert_eq!(error_code(&body), Ok(0), "an acknowledgement");
        body[..4].copy_from_slice(&5i32.to_le_bytes());
        assert_eq!(error_code(&body), Err(ParseError::Attr));
        body[..4].copy_from_slice(&i32::MIN.to_le_bytes());
        assert_eq!(error_code(&body), Err(ParseError::Attr));
        assert_eq!(error_code(&body[..19]), Err(ParseError::Short));
    }

    /// The bytes `tc qdisc replace dev <index 7> root fq_codel` sends: the header, a
    /// `struct tcmsg` (family 0, ifindex 7, handle 0, parent TC_H_ROOT, info 0) and
    /// `TCA_KIND` "fq_codel" with its zero byte, padded to 4.
    #[test]
    fn a_qdisc_request_is_what_tc_sends() {
        let mut buf = [0u8; REQUEST_MAX];
        let n = qdisc_request(&mut buf, 9, 7, "fq_codel").unwrap();
        let mut want = Vec::new();
        want.extend_from_slice(&52u32.to_le_bytes()); // nlmsg_len
        want.extend_from_slice(&RTM_NEWQDISC.to_le_bytes());
        want.extend_from_slice(&0x0505u16.to_le_bytes()); // REQUEST|ACK|CREATE|REPLACE
        want.extend_from_slice(&9u32.to_le_bytes()); // seq
        want.extend_from_slice(&0u32.to_le_bytes()); // pid
        want.extend_from_slice(&[0, 0, 0, 0]);
        want.extend_from_slice(&7i32.to_le_bytes());
        want.extend_from_slice(&0u32.to_le_bytes());
        want.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        want.extend_from_slice(&0u32.to_le_bytes());
        want.extend_from_slice(&rta(TCA_KIND, b"fq_codel\0"));
        assert_eq!(&buf[..n], &want[..]);
        assert_eq!(n, 52);
        assert!(qdisc_request(&mut buf, 1, 7, "").is_none());
        assert!(qdisc_request(&mut buf, 1, 7, "a_name_too_long_").is_none());
        assert!(qdisc_request(&mut buf, 1, 7, "nul\0").is_none());
        assert!(qdisc_request(&mut buf, 1, 0, "cake").is_none());
        assert!(qdisc_request(&mut buf[..20], 1, 7, "cake").is_none());
    }

    #[test]
    fn routes_parse_with_every_attribute() {
        let mut body = rtmsg(AF_INET, 24, RT_TABLE_MAIN, 1);
        body.extend_from_slice(&rta(RTA_DST, &[198, 18, 4, 0]));
        body.extend_from_slice(&rta(RTA_GATEWAY, &[198, 18, 4, 1]));
        body.extend_from_slice(&rta(RTA_OIF, &3u32.to_le_bytes()));
        body.extend_from_slice(&rta(RTA_PRIORITY, &100u32.to_le_bytes()));
        body.extend_from_slice(&rta(RTA_TABLE, &254u32.to_le_bytes()));
        body.extend_from_slice(&rta(99, &[1, 2, 3])); // unknown: skipped
        let r = parse_route(&body).unwrap().unwrap();
        assert_eq!(r.dst, p("198.18.4.0/24"));
        assert_eq!(r.gateway, Some("198.18.4.1".parse().unwrap()));
        assert_eq!((r.index, r.metric, r.table, r.protocol), (3, 100, 254, 4));
        assert_eq!(r.kind, RouteKind::Unicast);
        // A default route: no RTA_DST. A table past 255: RTA_TABLE wins.
        let mut body = rtmsg(AF_INET6, 0, 252, 1);
        body.extend_from_slice(&rta(RTA_TABLE, &1000u32.to_le_bytes()));
        let r = parse_route(&body).unwrap().unwrap();
        assert!(r.dst.is_default() && r.dst.is_ipv6());
        assert_eq!(r.table, 1000);
        // Multipath: the first hop's interface and gateway.
        let mut hop = 0u16.to_le_bytes().to_vec(); // rtnh_len, below
        hop.extend_from_slice(&[0, 0]); // rtnh_flags, rtnh_hops
        hop.extend_from_slice(&7i32.to_le_bytes()); // rtnh_ifindex
        hop.extend_from_slice(&rta(
            RTA_GATEWAY,
            &[0x20, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ));
        let hl = hop.len() as u16;
        hop[..2].copy_from_slice(&hl.to_le_bytes());
        let mut body = rtmsg(AF_INET6, 48, RT_TABLE_MAIN, 1);
        body.extend_from_slice(&rta(
            RTA_DST,
            &[0x20, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ));
        body.extend_from_slice(&rta(RTA_MULTIPATH, &hop));
        let r = parse_route(&body).unwrap().unwrap();
        assert_eq!((r.dst, r.index), (p("2001:2::/48"), 7));
        assert_eq!(r.gateway, Some("2001:2::1".parse().unwrap()));
        // Another family is no route, and no error.
        assert_eq!(parse_route(&rtmsg(28, 20, 254, 1)), Ok(None));
    }

    #[test]
    fn malformed_routes_are_refused() {
        assert_eq!(parse_route(&[2; 11]), Err(ParseError::Short));
        assert_eq!(
            parse_route(&rtmsg(AF_INET, 33, 254, 1)),
            Err(ParseError::Mask)
        );
        let mut b = rtmsg(AF_INET, 24, 254, 1);
        b.extend_from_slice(&rta(RTA_DST, &[198, 18, 4])); // 3 bytes for IPv4
        assert_eq!(parse_route(&b), Err(ParseError::Attr));
        let mut b = rtmsg(AF_INET6, 24, 254, 1);
        b.extend_from_slice(&rta(RTA_DST, &[198, 18, 4, 0])); // 4 bytes for IPv6
        assert_eq!(parse_route(&b), Err(ParseError::Attr));
        let mut b = rtmsg(AF_INET, 24, 254, 1);
        b.extend_from_slice(&[9, 0, 1, 0, 1]); // rta_len 9, past the end
        assert_eq!(parse_route(&b), Err(ParseError::Attr));
        let mut b = rtmsg(AF_INET, 24, 254, 1);
        b.extend_from_slice(&[3, 0, 1, 0]); // rta_len 3
        assert_eq!(parse_route(&b), Err(ParseError::Attr));
        let mut b = rtmsg(AF_INET, 24, 254, 1);
        b.extend_from_slice(&rta(RTA_OIF, &[1, 2]));
        assert_eq!(parse_route(&b), Err(ParseError::Attr));
        let mut b = rtmsg(AF_INET, 24, 254, 1);
        b.extend_from_slice(&rta(RTA_MULTIPATH, &[4, 0, 0, 0]));
        assert_eq!(parse_route(&b), Err(ParseError::Attr));
    }

    #[test]
    fn addresses_and_links_parse() {
        let mut b = ifaddrmsg(AF_INET, 24, 4);
        b.extend_from_slice(&rta(IFA_ADDRESS, &[198, 18, 4, 2]));
        b.extend_from_slice(&rta(IFA_LOCAL, &[198, 18, 4, 1]));
        assert_eq!(parse_addr(&b), Ok(Some((4, "198.18.4.1".parse().unwrap()))));
        let mut b = ifaddrmsg(AF_INET6, 64, 4);
        b.extend_from_slice(&rta(
            IFA_ADDRESS,
            &[0x20, 1, 0, 2, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1],
        ));
        assert_eq!(
            parse_addr(&b),
            Ok(Some((4, "2001:2:0:4::1".parse().unwrap())))
        );
        assert_eq!(
            parse_addr(&ifaddrmsg(AF_INET, 24, 4)),
            Err(ParseError::Attr),
            "no address"
        );
        assert_eq!(
            parse_addr(&ifaddrmsg(AF_INET, 40, 4)),
            Err(ParseError::Mask)
        );
        assert_eq!(parse_addr(&ifaddrmsg(17, 0, 4)), Ok(None));
        assert_eq!(parse_addr(&[2; 7]), Err(ParseError::Short));
        assert_eq!(parse_link(&ifinfomsg(9, 0x1043)), Ok((9, 0x1043)));
        assert_eq!(parse_link(&[0; 15]), Err(ParseError::Short));
        assert!(link_up(IFF_UP | IFF_RUNNING) && !link_up(IFF_UP) && !link_up(IFF_RUNNING));
    }

    #[test]
    fn events_coalesce_and_skip_the_tunnel() {
        let mut d = Vec::new();
        let mut a = ifaddrmsg(AF_INET, 24, 4);
        a.extend_from_slice(&rta(IFA_LOCAL, &[198, 18, 4, 1]));
        d.extend_from_slice(&msg(RTM_NEWADDR, 0, 0, &a));
        d.extend_from_slice(&msg(RTM_NEWLINK, 0, 0, &ifinfomsg(4, IFF_UP | IFF_RUNNING)));
        d.extend_from_slice(&msg(RTM_DELADDR, 0, 0, &a));
        let mut def = rtmsg(AF_INET, 0, RT_TABLE_MAIN, 1);
        def.extend_from_slice(&rta(RTA_OIF, &4u32.to_le_bytes()));
        d.extend_from_slice(&msg(RTM_NEWROUTE, 0, 0, &def));
        let mut other = rtmsg(AF_INET, 24, RT_TABLE_MAIN, 1);
        other.extend_from_slice(&rta(RTA_DST, &[198, 18, 4, 0]));
        d.extend_from_slice(&msg(RTM_NEWROUTE, 0, 0, &other)); // not a default: nothing
        let local = rtmsg(AF_INET, 0, RT_TABLE_LOCAL, 1);
        d.extend_from_slice(&msg(RTM_NEWROUTE, 0, 0, &local)); // the local table: nothing
        d.extend_from_slice(&msg(RTM_DELLINK, 0, 0, &ifinfomsg(9, IFF_UP | IFF_RUNNING)));
        let mut out = Changes::new();
        let mut st = MonitorStats::default();
        events(
            &d,
            None,
            &mut LinkStates::new(),
            &mut out,
            &mut st,
            &mut Refused::new(),
        );
        let addr = "198.18.4.1".parse().unwrap();
        assert_eq!(
            out.as_slice(),
            &[
                Change::Address {
                    index: 4,
                    addr,
                    present: false
                },
                Change::Link { index: 4, up: true },
                Change::DefaultRoute,
                Change::Link {
                    index: 9,
                    up: false
                },
            ]
        );
        assert_eq!(
            (st.messages, st.changes, st.own, st.malformed),
            (7, 5, 0, 0)
        );
        // The same with interface 4 the tunnel: only interface 9 is left.
        let mut out = Changes::new();
        let mut st = MonitorStats::default();
        events(
            &d,
            Some(4),
            &mut LinkStates::new(),
            &mut out,
            &mut st,
            &mut Refused::new(),
        );
        assert_eq!(
            out.as_slice(),
            &[Change::Link {
                index: 9,
                up: false
            }]
        );
        assert_eq!((st.own, st.changes), (4, 1));
        // A malformed body is counted, kept and skipped by its length; the messages after
        // it are still read.
        let mut bad = msg(RTM_NEWLINK, 0, 0, &ifinfomsg(5, 0));
        let short_addr = msg(RTM_NEWADDR, 0, 0, &[2, 24, 0, 0]);
        bad.extend_from_slice(&short_addr);
        bad.extend_from_slice(&msg(RTM_NEWLINK, 0, 0, &ifinfomsg(6, 0)));
        let mut out = Changes::new();
        let mut st = MonitorStats::default();
        let mut refused = Refused::new();
        events(
            &bad,
            None,
            &mut LinkStates::new(),
            &mut out,
            &mut st,
            &mut refused,
        );
        assert_eq!(
            out.as_slice(),
            &[
                Change::Link {
                    index: 5,
                    up: false
                },
                Change::Link {
                    index: 6,
                    up: false
                }
            ]
        );
        assert_eq!((st.messages, st.malformed, st.lost), (3, 1, 0));
        assert!(!out.lost());
        assert_eq!(refused.error(), Some(ParseError::Short));
        assert_eq!(refused.bytes(), &short_addr[..20]);
        assert_eq!(refused.len(), 20);
    }

    /// A length header that is impossible (zero, less than a header, past the end, or a
    /// tail shorter than a header) stops the read: what came before stays, the rest is
    /// lost, `Changes::lost` is set and the link states are forgotten.
    #[test]
    fn an_impossible_length_loses_the_rest_of_the_read() {
        let first = msg(RTM_NEWLINK, 0, 0, &ifinfomsg(5, IFF_UP | IFF_RUNNING));
        let after = msg(RTM_NEWLINK, 0, 0, &ifinfomsg(6, 0));
        for (len, cut) in [(0u32, None), (15, None), (999, None), (16, Some(10))] {
            let mut d = first.clone();
            let mut second = after.clone();
            second[..4].copy_from_slice(&len.to_le_bytes());
            if let Some(c) = cut {
                second.truncate(c);
            }
            d.extend_from_slice(&second);
            let mut links = LinkStates::new();
            let mut out = Changes::new();
            let mut st = MonitorStats::default();
            let mut refused = Refused::new();
            events(&d, None, &mut links, &mut out, &mut st, &mut refused);
            assert_eq!(
                out.as_slice(),
                &[Change::Link { index: 5, up: true }],
                "length {len}"
            );
            assert!(out.lost(), "length {len}");
            assert_eq!((st.messages, st.lost, st.malformed), (1, 1, 0));
            assert_eq!(links.get(5), None, "forgotten after a loss");
            assert_eq!(refused.bytes(), &second[..]);
            let want = if cut.is_some() {
                ParseError::Short
            } else {
                ParseError::Length
            };
            assert_eq!(refused.error(), Some(want));
        }
    }

    #[test]
    fn dump_requests_have_their_layouts() {
        let mut b = [0u8; REQUEST_MAX];
        for (what, ty, body) in [
            (Dump::Routes, RTM_GETROUTE, 12),
            (Dump::Links, RTM_GETLINK, 16),
            (Dump::Addresses, RTM_GETADDR, 8),
        ] {
            let n = dump_request_for(&mut b, what, 5).unwrap();
            let mut want = msg(ty, NLM_F_REQUEST | NLM_F_DUMP, 5, &vec![0; body]);
            want[12..16].copy_from_slice(&[0; 4]); // port id 0
            assert_eq!(&b[..n], &want[..], "{what:?}");
            assert_eq!(dump_request_for(&mut b[..n - 1], what, 5), None);
        }
    }

    /// A link and address dump read into a snapshot by the event parsers: other
    /// sequence numbers skipped, a bad body counted, the end found, an error typed.
    #[test]
    fn a_dump_reads_into_a_snapshot() {
        let mut a = ifaddrmsg(AF_INET6, 64, 4);
        a.extend_from_slice(&rta(
            IFA_ADDRESS,
            &[0x20, 1, 0, 2, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1],
        ));
        let mut d = msg(
            RTM_NEWLINK,
            NLM_F_MULTI,
            9,
            &ifinfomsg(4, IFF_UP | IFF_RUNNING),
        );
        d.extend_from_slice(&msg(RTM_NEWLINK, NLM_F_MULTI, 8, &ifinfomsg(7, 0)));
        d.extend_from_slice(&msg(RTM_NEWADDR, NLM_F_MULTI, 9, &a));
        d.extend_from_slice(&msg(RTM_NEWADDR, NLM_F_MULTI, 9, &[2, 24, 0, 0]));
        let mut snap = Snapshot::default();
        assert!(matches!(snapshot_datagram(&d, 9, &mut snap), Ok(false)));
        assert_eq!(snap.links, [(4, true)]);
        assert_eq!(snap.addrs, [(4, "2001:2:0:4::1".parse().unwrap())]);
        assert_eq!(snap.malformed, 1);
        assert_eq!(snap.refused.error(), Some(ParseError::Short));
        let done = msg(NLMSG_DONE, NLM_F_MULTI, 9, &[0; 4]);
        assert!(matches!(snapshot_datagram(&done, 9, &mut snap), Ok(true)));
        let mut err = (-1i32).to_le_bytes().to_vec();
        err.extend_from_slice(&[0; 16]);
        let err = msg(NLMSG_ERROR, 0, 9, &err);
        assert!(matches!(
            snapshot_datagram(&err, 9, &mut snap),
            Err(RouteError::Permission)
        ));
        assert!(matches!(
            snapshot_datagram(&done[..10], 9, &mut snap),
            Err(RouteError::Malformed(ParseError::Short))
        ));
        snap.without(4);
        assert!(snap.links.is_empty() && snap.addrs.is_empty());
    }

    /// Real kernel messages (`crate::fixtures::linux`, from a dump on an Ubuntu 24.04
    /// node): each parses through the event parser to what it describes, alone and all
    /// in one datagram; with one of them corrupted in the middle, the others still come
    /// through.
    #[test]
    fn real_kernel_messages_parse_as_events() {
        use crate::fixtures::{bytes, linux as fx};
        let lo4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let lo6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let cases = [
            (fx::LO_NEWLINK, Change::Link { index: 1, up: true }),
            (
                fx::LO_NEWADDR_V4,
                Change::Address {
                    index: 1,
                    addr: lo4,
                    present: true,
                },
            ),
            (
                fx::NEWADDR_V4,
                Change::Address {
                    index: 2,
                    addr: "198.18.35.106".parse().unwrap(),
                    present: true,
                },
            ),
            (
                fx::LO_NEWADDR_V6,
                Change::Address {
                    index: 1,
                    addr: lo6,
                    present: true,
                },
            ),
            (
                fx::NEWADDR_V6,
                Change::Address {
                    index: 2,
                    addr: "2001:2:0:3d6a::".parse().unwrap(),
                    present: true,
                },
            ),
        ];
        let mut all = Vec::new();
        for (hex, want) in cases {
            let m = bytes(hex);
            assert_eq!(u32_at(&m, 0) as usize, m.len());
            let mut out = Changes::new();
            let mut st = MonitorStats::default();
            let mut refused = Refused::new();
            events(
                &m,
                None,
                &mut LinkStates::new(),
                &mut out,
                &mut st,
                &mut refused,
            );
            assert_eq!(out.as_slice(), &[want], "{refused:?}");
            assert_eq!((st.messages, st.malformed, st.lost), (1, 0, 0));
            all.extend_from_slice(&m);
            while !all.len().is_multiple_of(4) {
                all.push(0);
            }
        }
        let mut out = Changes::new();
        let mut st = MonitorStats::default();
        events(
            &all,
            None,
            &mut LinkStates::new(),
            &mut out,
            &mut st,
            &mut Refused::new(),
        );
        assert_eq!(out.as_slice().len(), 5);
        assert_eq!((st.messages, st.malformed), (5, 0));
        // The IPv4 address of index 2 with its IFA_ADDRESS cut to 3 bytes (rta_len 7): that
        // message is refused and skipped, the four others come through.
        let mut bad = bytes(fx::NEWADDR_V4);
        assert_eq!(&bad[24..28], &[8, 0, 1, 0], "IFA_ADDRESS first");
        bad[24] = 7;
        let mut d = bytes(fx::LO_NEWLINK);
        d.extend_from_slice(&bad);
        d.extend_from_slice(&bytes(fx::LO_NEWADDR_V6));
        let mut out = Changes::new();
        let mut st = MonitorStats::default();
        let mut refused = Refused::new();
        events(
            &d,
            None,
            &mut LinkStates::new(),
            &mut out,
            &mut st,
            &mut refused,
        );
        assert_eq!(out.as_slice().len(), 2, "{out:?}");
        assert_eq!((st.messages, st.malformed, st.lost), (3, 1, 0));
        assert_eq!(refused.bytes(), &bad[..]);
        assert_eq!(refused.error(), Some(ParseError::Attr));
    }

    /// A link message that says the state last reported is skipped and counted;
    /// a real change, a first message, and the first after a deletion or a loss are
    /// reported.
    #[test]
    fn link_messages_report_only_real_changes() {
        let up = || msg(RTM_NEWLINK, 0, 0, &ifinfomsg(4, IFF_UP | IFF_RUNNING));
        let down = || msg(RTM_NEWLINK, 0, 0, &ifinfomsg(4, IFF_UP));
        let mut links = LinkStates::new();
        let mut st = MonitorStats::default();
        let read = |d: &[u8], links: &mut LinkStates, st: &mut MonitorStats| {
            let mut out = Changes::new();
            events(d, None, links, &mut out, st, &mut Refused::new());
            out.as_slice().to_vec()
        };
        let mut d = up();
        d.extend_from_slice(&up());
        assert_eq!(
            read(&d, &mut links, &mut st),
            [Change::Link { index: 4, up: true }]
        );
        assert_eq!(st.repeats, 1);
        assert_eq!(read(&up(), &mut links, &mut st), []);
        assert_eq!(st.repeats, 2);
        assert_eq!(
            read(&down(), &mut links, &mut st),
            [Change::Link {
                index: 4,
                up: false
            }]
        );
        assert_eq!(links.get(4), Some(false));
        // Deleted while down: not a change of state, and forgotten.
        let del = msg(RTM_DELLINK, 0, 0, &ifinfomsg(4, 0));
        assert_eq!(read(&del, &mut links, &mut st), []);
        assert_eq!(links.get(4), None);
        // So the next message about it is reported, whatever it says.
        assert_eq!(
            read(&down(), &mut links, &mut st),
            [Change::Link {
                index: 4,
                up: false
            }]
        );
        // After a loss the caller clears the table: reported again.
        links.clear();
        assert_eq!(
            read(&down(), &mut links, &mut st),
            [Change::Link {
                index: 4,
                up: false
            }]
        );
        // The tunnel's own messages are never recorded.
        let mut out = Changes::new();
        events(
            &up(),
            Some(4),
            &mut links,
            &mut out,
            &mut st,
            &mut Refused::new(),
        );
        assert!(out.is_empty());
        assert_eq!(links.get(4), Some(false));
        // Past LINKS_MAX interfaces the oldest is reused: reported again, never missed.
        let mut t = LinkStates::new();
        for i in 0..LINKS_MAX as u32 {
            assert!(t.changed(100 + i, true));
        }
        assert!(!t.changed(100, true));
        assert!(t.changed(999, true), "a new interface is a change");
        assert_eq!(t.get(100), None, "the oldest went");
        assert!(t.changed(100, true));
        assert_eq!(t.get(999), Some(true));
    }
}
