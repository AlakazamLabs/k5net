//! §3.1, the form of a packet: a total parser.
//!
//! [`parse`] takes any bytes and either says what the packet is or why it is dropped
//! ([`Drop`], one reason, the first step that fails in §3.1's order). It never panics and
//! never reads outside the slice: every read goes through `get` and `be16`, which
//! give `None` past the end, and every offset is checked before it is used.
//!
//! Steps, as §3.1 numbers them:
//! 1. the IP header and lengths (IPv4 without options; the bytes past the stated length
//!    are K5P's padding and are not looked at);
//! 2. the addresses: in, the source is the peer's and the destination this machine's;
//!    out, the mirror;
//! 3. IPv6's extension headers, at most 8, hop-by-hop only first, at most one fragment
//!    header, no routing header, each wholly inside the payload;
//! 4. TCP, UDP or ICMP (1 on IPv4, 58 on IPv6), nothing else;
//! 5. fragments: a first fragment must hold the header chain and the first 20 bytes of
//!    TCP or 8 of UDP and ICMP; a later fragment skips steps 4, 6 and 7 (its walk stops at
//!    the fragment header);
//! 6. TCP at least 20 bytes past the IP headers, UDP and ICMP at least 8;
//! 7. ICMP: echo request and reply, and the errors (IPv4 3, 11, 12; IPv6 1 to 4).

/// Which way a packet goes: in is toward the tunnel interface, out is from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Dir {
    /// From the peer, toward the tunnel interface.
    In,
    /// From the tunnel interface, to the peer.
    Out,
}

/// An inner address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ip {
    /// IPv4.
    V4([u8; 4]),
    /// IPv6.
    V6([u8; 16]),
}

/// A carried protocol (§0).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    /// TCP (6).
    Tcp,
    /// UDP (17).
    Udp,
    /// ICMP (1 on IPv4, 58 on IPv6).
    Icmp,
}

impl Proto {
    /// The IP protocol number, for the version.
    pub fn number(self, v6: bool) -> u8 {
        match self {
            Proto::Tcp => 6,
            Proto::Udp => 17,
            Proto::Icmp if v6 => 58,
            Proto::Icmp => 1,
        }
    }
}

/// The addresses step 2 checks against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Addrs {
    /// The peer's `v4`.
    pub peer_v4: [u8; 4],
    /// The peer's `v6`: its /64 is the peer's.
    pub peer_v6: [u8; 16],
    /// This machine's `v4`.
    pub my_v4: [u8; 4],
    /// This machine's `v6`: its /64 is this machine's.
    pub my_v6: [u8; 16],
}

/// Why a packet is dropped by §3.1. Each is counted by reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Drop {
    /// Step 1: shorter than an IP header.
    Truncated,
    /// Step 1: neither version 4 nor version 6.
    Version,
    /// Step 1: an IPv4 header length other than 20 (options, or too short).
    V4HeaderLength,
    /// Step 1: an IPv4 total length below 20 or beyond the bytes present.
    V4TotalLength,
    /// Step 1: an IPv6 payload length of 0, or beyond the bytes present.
    V6PayloadLength,
    /// Step 2: the source is not the peer's (in) or this machine's (out).
    BadSource,
    /// Step 2: the destination is not this machine's (in) or the peer's (out).
    BadDestination,
    /// Step 3: a routing header.
    RoutingHeader,
    /// Step 3: more than 8 extension headers.
    TooManyHeaders,
    /// Step 3: hop-by-hop options after another header.
    HopByHopNotFirst,
    /// Step 3: a second fragment header.
    TwoFragmentHeaders,
    /// Step 3: a header that does not lie wholly inside the payload.
    HeaderTruncated,
    /// Step 4: not TCP, UDP or ICMP.
    NotCarried,
    /// Step 5: a first fragment without the whole header chain and the start of the
    /// upper header.
    FirstFragmentShort,
    /// Step 6: TCP shorter than 20 bytes, UDP or ICMP shorter than 8.
    UpperShort,
    /// Step 7: an ICMP type that is not echo or an allowed error.
    IcmpType,
}

impl Drop {
    /// Every reason, for counters.
    pub const ALL: [Drop; 16] = [
        Drop::Truncated,
        Drop::Version,
        Drop::V4HeaderLength,
        Drop::V4TotalLength,
        Drop::V6PayloadLength,
        Drop::BadSource,
        Drop::BadDestination,
        Drop::RoutingHeader,
        Drop::TooManyHeaders,
        Drop::HopByHopNotFirst,
        Drop::TwoFragmentHeaders,
        Drop::HeaderTruncated,
        Drop::NotCarried,
        Drop::FirstFragmentShort,
        Drop::UpperShort,
        Drop::IcmpType,
    ];

    /// Its name in the status and the metrics (§6: "counters of packets dropped by §3.1,
    /// by reason").
    pub fn name(self) -> &'static str {
        match self {
            Drop::Truncated => "truncated",
            Drop::Version => "version",
            Drop::V4HeaderLength => "v4_header_length",
            Drop::V4TotalLength => "v4_total_length",
            Drop::V6PayloadLength => "v6_payload_length",
            Drop::BadSource => "bad_source",
            Drop::BadDestination => "bad_destination",
            Drop::RoutingHeader => "routing_header",
            Drop::TooManyHeaders => "too_many_headers",
            Drop::HopByHopNotFirst => "hop_by_hop_not_first",
            Drop::TwoFragmentHeaders => "two_fragment_headers",
            Drop::HeaderTruncated => "header_truncated",
            Drop::NotCarried => "not_carried",
            Drop::FirstFragmentShort => "first_fragment_short",
            Drop::UpperShort => "upper_short",
            Drop::IcmpType => "icmp_type",
        }
    }
}

/// A fragment (§4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frag {
    /// The IP identification (16 bits on IPv4, 32 on IPv6).
    pub id: u32,
    /// The offset in the fragmented part, in bytes.
    pub offset: usize,
    /// More fragments follow.
    pub more: bool,
    /// IPv4's protocol field (part of the fragment table's key); 0 on IPv6.
    pub v4_proto: u8,
}

/// The two ends of a TCP or UDP packet, or an echo's identifier in place of both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ports {
    /// The source port (or the echo's identifier).
    pub src: u16,
    /// The destination port (or the echo's identifier).
    pub dst: u16,
}

/// The packet an ICMP error quotes, as far as §3.2 step 1 needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quoted {
    /// Its source.
    pub src: Ip,
    /// Its destination.
    pub dst: Ip,
    /// Its protocol; ICMP only for an echo request or reply.
    pub proto: Proto,
    /// Its ports, or its echo's identifier in both.
    pub ports: Ports,
}

/// What lies past the IP headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upper {
    /// TCP: its ports and flags byte.
    Tcp {
        /// The ports.
        ports: Ports,
        /// The flags (byte 13 of the header).
        flags: u8,
    },
    /// UDP: its ports.
    Udp {
        /// The ports.
        ports: Ports,
    },
    /// An ICMP echo: request or reply, and its identifier.
    Echo {
        /// A request (IPv4 8, IPv6 128); else a reply (0, 129).
        request: bool,
        /// The identifier.
        id: u16,
    },
    /// An ICMP error, with the packet it quotes if that could be read.
    Error {
        /// The quoted packet: `None` when too little of it is there to name a flow.
        quoted: Option<Quoted>,
    },
    /// A fragment that is not the first: nothing past the fragment header is read.
    Later,
}

/// TCP's flags.
pub mod tcp {
    /// FIN.
    pub const FIN: u8 = 0x01;
    /// SYN.
    pub const SYN: u8 = 0x02;
    /// RST.
    pub const RST: u8 = 0x04;
    /// ACK.
    pub const ACK: u8 = 0x10;
}

/// A packet that passed §3.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Its source.
    pub src: Ip,
    /// Its destination.
    pub dst: Ip,
    /// Its length as its header states it; the bytes beyond are padding.
    pub len: usize,
    /// Its protocol: `None` for a later fragment, whose protocol is its first's.
    pub proto: Option<Proto>,
    /// Set when it is a fragment (first or later); a whole packet has none.
    pub frag: Option<Frag>,
    /// For a first fragment, `hdr_end` (§4.3): the offset in the fragmented part just
    /// past the bytes step 5 required. 0 otherwise.
    pub hdr_end: usize,
    /// What it carries.
    pub upper: Upper,
}

impl Packet {
    /// Whether it is a first fragment (of more than one).
    pub fn first_fragment(&self) -> bool {
        self.frag.is_some_and(|f| f.offset == 0)
    }

    /// Whether it is IPv6.
    pub fn v6(&self) -> bool {
        matches!(self.src, Ip::V6(_))
    }
}

/// The byte at `i`, if there is one.
fn get(b: &[u8], i: usize) -> Option<u8> {
    b.get(i).copied()
}

/// The big-endian 16-bit number at `i`, if both bytes are there.
fn be16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([get(b, i)?, get(b, i.checked_add(1)?)?]))
}

fn arr<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn same64(a: &[u8; 16], b: &[u8; 16]) -> bool {
    a[..8] == b[..8]
}

const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const DEST_OPTS: u8 = 60;
const ICMP6: u8 = 58;
/// At most this many extension headers (step 3).
pub const MAX_HEADERS: usize = 8;

/// The upper header's least length (steps 5 and 6).
fn need(p: Proto) -> usize {
    match p {
        Proto::Tcp => 20,
        Proto::Udp | Proto::Icmp => 8,
    }
}

fn carried(n: u8, v6: bool) -> Option<Proto> {
    match n {
        6 => Some(Proto::Tcp),
        17 => Some(Proto::Udp),
        1 if !v6 => Some(Proto::Icmp),
        ICMP6 if v6 => Some(Proto::Icmp),
        _ => None,
    }
}

/// §3.1 for a packet going `dir` on a session whose peer and this machine have `addrs`.
pub fn parse(pkt: &[u8], dir: Dir, addrs: &Addrs) -> Result<Packet, Drop> {
    match get(pkt, 0).map(|b| b >> 4) {
        None => Err(Drop::Truncated),
        Some(4) => v4(pkt, dir, addrs),
        Some(6) => v6(pkt, dir, addrs),
        Some(_) => Err(Drop::Version),
    }
}

fn check_addrs(src: Ip, dst: Ip, dir: Dir, a: &Addrs) -> Result<(), Drop> {
    let peer = |ip: Ip| match ip {
        Ip::V4(x) => x == a.peer_v4,
        Ip::V6(x) => same64(&x, &a.peer_v6),
    };
    let mine = |ip: Ip| match ip {
        Ip::V4(x) => x == a.my_v4,
        Ip::V6(x) => same64(&x, &a.my_v6),
    };
    let (src_ok, dst_ok) = match dir {
        Dir::In => (peer(src), mine(dst)),
        Dir::Out => (mine(src), peer(dst)),
    };
    if !src_ok {
        Err(Drop::BadSource)
    } else if !dst_ok {
        Err(Drop::BadDestination)
    } else {
        Ok(())
    }
}

fn v4(b: &[u8], dir: Dir, addrs: &Addrs) -> Result<Packet, Drop> {
    if b.len() < 20 {
        return Err(Drop::Truncated);
    }
    if get(b, 0).map(|x| x & 0x0f) != Some(5) {
        return Err(Drop::V4HeaderLength);
    }
    let total = usize::from(be16(b, 2).ok_or(Drop::Truncated)?);
    if total < 20 || total > b.len() {
        return Err(Drop::V4TotalLength);
    }
    let pkt = &b[..total];
    let src = Ip::V4(arr(pkt, 12).ok_or(Drop::Truncated)?);
    let dst = Ip::V4(arr(pkt, 16).ok_or(Drop::Truncated)?);
    check_addrs(src, dst, dir, addrs)?;
    let fword = be16(pkt, 6).ok_or(Drop::Truncated)?;
    let more = fword & 0x2000 != 0;
    let offset = usize::from(fword & 0x1fff) * 8;
    let proto_field = get(pkt, 9).ok_or(Drop::Truncated)?;
    let frag = (more || offset != 0).then(|| Frag {
        id: u32::from(be16(pkt, 4).unwrap_or(0)),
        offset,
        more,
        v4_proto: proto_field,
    });
    if offset != 0 {
        // Step 5: a later fragment skips steps 4, 6 and 7.
        return Ok(Packet {
            src,
            dst,
            len: total,
            proto: None,
            frag,
            hdr_end: 0,
            upper: Upper::Later,
        });
    }
    let proto = carried(proto_field, false).ok_or(Drop::NotCarried)?;
    upper(pkt, 20, 20, src, dst, total, proto, frag)
}

fn v6(b: &[u8], dir: Dir, addrs: &Addrs) -> Result<Packet, Drop> {
    if b.len() < 40 {
        return Err(Drop::Truncated);
    }
    let plen = usize::from(be16(b, 4).ok_or(Drop::Truncated)?);
    if plen == 0 || 40 + plen > b.len() {
        return Err(Drop::V6PayloadLength);
    }
    let total = 40 + plen;
    let pkt = &b[..total];
    let src = Ip::V6(arr(pkt, 8).ok_or(Drop::Truncated)?);
    let dst = Ip::V6(arr(pkt, 24).ok_or(Drop::Truncated)?);
    check_addrs(src, dst, dir, addrs)?;
    // Step 3: the walk.
    let mut nh = get(pkt, 6).ok_or(Drop::Truncated)?;
    let mut off = 40usize;
    let mut count = 0usize;
    let mut frag: Option<Frag> = None;
    let mut seen_frag = false;
    let mut frag_start = 40usize;
    loop {
        match nh {
            HOP_BY_HOP | DEST_OPTS | FRAGMENT if count == MAX_HEADERS => {
                return Err(Drop::TooManyHeaders);
            }
            HOP_BY_HOP | DEST_OPTS => {
                if nh == HOP_BY_HOP && count != 0 {
                    return Err(Drop::HopByHopNotFirst);
                }
                let next = get(pkt, off).ok_or(Drop::HeaderTruncated)?;
                let hlen = (usize::from(get(pkt, off + 1).ok_or(Drop::HeaderTruncated)?) + 1) * 8;
                if off + hlen > total {
                    return Err(Drop::HeaderTruncated);
                }
                nh = next;
                off += hlen;
                count += 1;
            }
            FRAGMENT => {
                if seen_frag {
                    return Err(Drop::TwoFragmentHeaders);
                }
                seen_frag = true;
                if off + 8 > total {
                    return Err(Drop::HeaderTruncated);
                }
                let next = get(pkt, off).ok_or(Drop::HeaderTruncated)?;
                let fo = be16(pkt, off + 2).ok_or(Drop::HeaderTruncated)?;
                let id = u32::from_be_bytes(arr(pkt, off + 4).ok_or(Drop::HeaderTruncated)?);
                let offset = usize::from(fo & 0xfff8);
                let more = fo & 1 != 0;
                count += 1;
                off += 8;
                frag_start = off;
                let f = Frag {
                    id,
                    offset,
                    more,
                    v4_proto: 0,
                };
                if offset != 0 {
                    // Step 5: the walk stops at the fragment header.
                    return Ok(Packet {
                        src,
                        dst,
                        len: total,
                        proto: None,
                        frag: Some(f),
                        hdr_end: 0,
                        upper: Upper::Later,
                    });
                }
                // An atomic fragment (offset 0, no more) is a whole packet.
                frag = more.then_some(f);
                nh = next;
            }
            ROUTING => return Err(Drop::RoutingHeader),
            _ => break,
        }
    }
    let proto = carried(nh, true).ok_or(Drop::NotCarried)?;
    upper(pkt, off, frag_start, src, dst, total, proto, frag)
}

/// Steps 5 to 7, from the upper header at `off`; `frag_start` is where the fragmented
/// part begins.
#[allow(clippy::too_many_arguments)]
fn upper(
    pkt: &[u8],
    off: usize,
    frag_start: usize,
    src: Ip,
    dst: Ip,
    len: usize,
    proto: Proto,
    frag: Option<Frag>,
) -> Result<Packet, Drop> {
    let end = off + need(proto);
    if end > pkt.len() {
        return Err(if frag.is_some() {
            Drop::FirstFragmentShort
        } else {
            Drop::UpperShort
        });
    }
    let u = &pkt[off..];
    let ports = || -> Option<Ports> {
        Some(Ports {
            src: be16(u, 0)?,
            dst: be16(u, 2)?,
        })
    };
    let v6 = matches!(src, Ip::V6(_));
    let upper = match proto {
        Proto::Tcp => Upper::Tcp {
            ports: ports().ok_or(Drop::UpperShort)?,
            flags: get(u, 13).ok_or(Drop::UpperShort)?,
        },
        Proto::Udp => Upper::Udp {
            ports: ports().ok_or(Drop::UpperShort)?,
        },
        Proto::Icmp => {
            let ty = get(u, 0).ok_or(Drop::UpperShort)?;
            let id = be16(u, 4).ok_or(Drop::UpperShort)?;
            match (v6, ty) {
                (false, 8) | (true, 128) => Upper::Echo { request: true, id },
                (false, 0) | (true, 129) => Upper::Echo { request: false, id },
                (false, 3 | 11 | 12) | (true, 1..=4) => Upper::Error {
                    quoted: quoted(u.get(8..).unwrap_or(&[])),
                },
                _ => return Err(Drop::IcmpType),
            }
        }
    };
    Ok(Packet {
        src,
        dst,
        len,
        proto: Some(proto),
        frag,
        hdr_end: if frag.is_some() { end - frag_start } else { 0 },
        upper,
    })
}

/// The packet an ICMP error quotes: its addresses, protocol and first 8 bytes past its
/// headers. `None` if that is not all there, if it is not TCP, UDP or an ICMP echo, or
/// if it is a later fragment (no ports in it).
pub fn quoted(q: &[u8]) -> Option<Quoted> {
    let (src, dst, mut nh, mut off, v6) = match get(q, 0)? >> 4 {
        4 => {
            let ihl = usize::from(get(q, 0)? & 0x0f) * 4;
            if ihl < 20 || be16(q, 6)? & 0x1fff != 0 {
                return None;
            }
            (
                Ip::V4(arr(q, 12)?),
                Ip::V4(arr(q, 16)?),
                get(q, 9)?,
                ihl,
                false,
            )
        }
        6 => (
            Ip::V6(arr(q, 8)?),
            Ip::V6(arr(q, 24)?),
            get(q, 6)?,
            40,
            true,
        ),
        _ => return None,
    };
    if v6 {
        for _ in 0..MAX_HEADERS {
            match nh {
                HOP_BY_HOP | DEST_OPTS => {
                    let next = get(q, off)?;
                    off = off.checked_add((usize::from(get(q, off + 1)?) + 1) * 8)?;
                    nh = next;
                }
                FRAGMENT => {
                    if be16(q, off + 2)? & 0xfff8 != 0 {
                        return None;
                    }
                    nh = get(q, off)?;
                    off = off.checked_add(8)?;
                }
                _ => break,
            }
        }
    }
    let proto = carried(nh, v6)?;
    let u = q.get(off..off.checked_add(8)?)?;
    let ports = match proto {
        Proto::Tcp | Proto::Udp => Ports {
            src: be16(u, 0)?,
            dst: be16(u, 2)?,
        },
        Proto::Icmp => {
            let ty = get(u, 0)?;
            let echo = if v6 {
                ty == 128 || ty == 129
            } else {
                ty == 8 || ty == 0
            };
            if !echo {
                return None;
            }
            let id = be16(u, 4)?;
            Ports { src: id, dst: id }
        }
    };
    Some(Quoted {
        src,
        dst,
        proto,
        ports,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const A4: [u8; 4] = [198, 18, 0, 90];
    pub(crate) const B4: [u8; 4] = [198, 18, 0, 10];
    pub(crate) const C4: [u8; 4] = [198, 18, 0, 91];
    pub(crate) const A6: [u8; 16] = [0x20, 0x01, 0, 2, 0, 0, 0, 90, 0, 0, 0, 0, 0, 0, 0, 1];
    pub(crate) const B6: [u8; 16] = [0x20, 0x01, 0, 2, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 1];

    /// At B, on A's session.
    pub(crate) fn at_b() -> Addrs {
        Addrs {
            peer_v4: A4,
            peer_v6: A6,
            my_v4: B4,
            my_v6: B6,
        }
    }

    /// An IPv4 packet: header (no options), then `upper`.
    pub(crate) fn ip4(src: [u8; 4], dst: [u8; 4], proto: u8, frag: u16, upper: &[u8]) -> Vec<u8> {
        let total = 20 + upper.len();
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&(total as u16).to_be_bytes());
        p.extend_from_slice(&[0x12, 0x34]);
        p.extend_from_slice(&frag.to_be_bytes());
        p.extend_from_slice(&[64, proto, 0, 0]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(upper);
        p
    }

    /// An IPv6 packet: header, then `rest` (extension headers and the upper header),
    /// whose first header is `nh`.
    pub(crate) fn ip6(src: [u8; 16], dst: [u8; 16], nh: u8, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&(rest.len() as u16).to_be_bytes());
        p.extend_from_slice(&[nh, 64]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(rest);
        p
    }

    pub(crate) fn tcp(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&sport.to_be_bytes());
        t[2..4].copy_from_slice(&dport.to_be_bytes());
        t[12] = 0x50;
        t[13] = flags;
        t
    }

    pub(crate) fn udp(sport: u16, dport: u16, payload: usize) -> Vec<u8> {
        let mut u = vec![0u8; 8 + payload];
        u[0..2].copy_from_slice(&sport.to_be_bytes());
        u[2..4].copy_from_slice(&dport.to_be_bytes());
        u[4..6].copy_from_slice(&((8 + payload) as u16).to_be_bytes());
        u
    }

    pub(crate) fn icmp(ty: u8, id: u16, rest: &[u8]) -> Vec<u8> {
        let mut i = vec![ty, 0, 0, 0];
        i.extend_from_slice(&id.to_be_bytes());
        i.extend_from_slice(&[0, 1]);
        i.extend_from_slice(rest);
        i
    }

    /// An extension header of `len8` 8-byte units after the first, next header `nh`.
    pub(crate) fn ext(nh: u8, len8: u8) -> Vec<u8> {
        let mut e = vec![0u8; (usize::from(len8) + 1) * 8];
        e[0] = nh;
        e[1] = len8;
        e
    }

    pub(crate) fn frag6(nh: u8, offset: usize, more: bool, id: u32) -> Vec<u8> {
        let fo = (offset as u16 & 0xfff8) | u16::from(more);
        let mut f = vec![nh, 0];
        f.extend_from_slice(&fo.to_be_bytes());
        f.extend_from_slice(&id.to_be_bytes());
        f
    }

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn whole_packets_parse() {
        let a = at_b();
        let p = parse(&ip4(A4, B4, 6, 0, &tcp(40000, 22, tcp::SYN)), Dir::In, &a).unwrap();
        assert_eq!(p.proto, Some(Proto::Tcp));
        assert_eq!(
            p.upper,
            Upper::Tcp {
                ports: Ports {
                    src: 40000,
                    dst: 22
                },
                flags: tcp::SYN
            }
        );
        assert!(p.frag.is_none());
        // Padding past the stated length is K5P's and is not read.
        let mut padded = ip4(A4, B4, 17, 0, &udp(1, 5005, 4));
        padded.extend_from_slice(&[0xff; 37]);
        let p = parse(&padded, Dir::In, &a).unwrap();
        assert_eq!(p.len, 32);
        // Out: the mirror.
        assert!(parse(&ip4(B4, A4, 1, 0, &icmp(0, 7, &[])), Dir::Out, &a).is_ok());
        // AV7: IPv6 TCP SYN from A's /64 to B's, behind a destination-options header.
        let mut src = A6;
        src[15] = 0x42;
        let pkt = ip6(
            src,
            B6,
            DEST_OPTS,
            &cat(&[&ext(6, 0), &tcp(1, 22, tcp::SYN)]),
        );
        let p = parse(&pkt, Dir::In, &a).unwrap();
        assert_eq!(p.proto, Some(Proto::Tcp));
    }

    /// AN8: malformed packets are drops with a reason, never a panic.
    #[test]
    fn an8_malformed() {
        let a = at_b();
        let good = ip4(A4, B4, 6, 0, &tcp(1, 22, tcp::SYN));
        assert_eq!(parse(&good[..19], Dir::In, &a), Err(Drop::Truncated));
        let mut beyond = good.clone();
        beyond[2..4].copy_from_slice(&41u16.to_be_bytes());
        assert_eq!(parse(&beyond, Dir::In, &a), Err(Drop::V4TotalLength));
        let mut v5 = good.clone();
        v5[0] = 0x55;
        assert_eq!(parse(&v5, Dir::In, &a), Err(Drop::Version));
        let mut opt = good.clone();
        opt[0] = 0x46;
        assert_eq!(parse(&opt, Dir::In, &a), Err(Drop::V4HeaderLength));
        let mut hl60 = good.clone();
        hl60[0] = 0x4f;
        hl60[2..4].copy_from_slice(&40u16.to_be_bytes());
        assert_eq!(parse(&hl60, Dir::In, &a), Err(Drop::V4HeaderLength));
        let mut t19 = good.clone();
        t19[2..4].copy_from_slice(&19u16.to_be_bytes());
        assert_eq!(parse(&t19, Dir::In, &a), Err(Drop::V4TotalLength));
        let mut p0 = ip6(A6, B6, 6, &tcp(1, 22, tcp::SYN));
        p0[4..6].copy_from_slice(&[0, 0]);
        assert_eq!(parse(&p0, Dir::In, &a), Err(Drop::V6PayloadLength));
        let runs = ip6(A6, B6, DEST_OPTS, &[6, 3, 0, 0, 0, 0, 0, 0]);
        assert_eq!(parse(&runs, Dir::In, &a), Err(Drop::HeaderTruncated));
        let two = ip6(
            A6,
            B6,
            FRAGMENT,
            &cat(&[
                &frag6(FRAGMENT, 0, true, 1),
                &frag6(6, 0, true, 1),
                &tcp(1, 22, 2),
            ]),
        );
        assert_eq!(parse(&two, Dir::In, &a), Err(Drop::TwoFragmentHeaders));
        let hbh = ip6(
            A6,
            B6,
            DEST_OPTS,
            &cat(&[&ext(HOP_BY_HOP, 0), &ext(6, 0), &tcp(1, 22, 2)]),
        );
        assert_eq!(parse(&hbh, Dir::In, &a), Err(Drop::HopByHopNotFirst));
        let short = ip4(A4, B4, 6, 0, &[0, 1]);
        assert_eq!(parse(&short, Dir::In, &a), Err(Drop::UpperShort));
        // Hop-by-hop first is fine.
        let ok = ip6(A6, B6, HOP_BY_HOP, &cat(&[&ext(6, 0), &tcp(1, 22, 2)]));
        assert!(parse(&ok, Dir::In, &a).is_ok());
    }

    /// AN9: 9 extension headers; routing headers; an IPv4 source-route option.
    #[test]
    fn an9_headers_that_ask_to_be_sent_on() {
        let a = at_b();
        let mut rest = Vec::new();
        for _ in 0..8 {
            rest.extend_from_slice(&ext(DEST_OPTS, 0));
        }
        let mut nine = rest.clone();
        nine.extend_from_slice(&ext(6, 0));
        nine.extend_from_slice(&tcp(1, 22, 2));
        assert_eq!(
            parse(&ip6(A6, B6, DEST_OPTS, &nine), Dir::In, &a),
            Err(Drop::TooManyHeaders)
        );
        // Eight is the most.
        let n = rest.len();
        rest[n - 8] = 6;
        rest.extend_from_slice(&tcp(1, 22, 2));
        assert!(parse(&ip6(A6, B6, DEST_OPTS, &rest), Dir::In, &a).is_ok());
        for left in [0u8, 1] {
            let mut rh = ext(6, 0);
            rh[3] = left;
            let pkt = ip6(A6, B6, ROUTING, &cat(&[&rh, &tcp(1, 22, 2)]));
            assert_eq!(parse(&pkt, Dir::In, &a), Err(Drop::RoutingHeader));
        }
        // An IPv4 source route is an option: header length 24 at least.
        let mut lsrr = ip4(A4, B4, 6, 0, &tcp(1, 22, 2));
        lsrr[0] = 0x46;
        lsrr.splice(20..20, [0x83, 3, 4, 0]);
        lsrr[2..4].copy_from_slice(&44u16.to_be_bytes());
        assert_eq!(parse(&lsrr, Dir::In, &a), Err(Drop::V4HeaderLength));
    }

    /// AN3, AN4: the source must be the peer's, the destination this machine's.
    #[test]
    fn an3_an4_addresses() {
        let a = at_b();
        let t = tcp(1, 22, 2);
        assert_eq!(
            parse(&ip4(C4, B4, 6, 0, &t), Dir::In, &a),
            Err(Drop::BadSource)
        );
        for dst in [C4, [198, 18, 0, 255], [224, 0, 0, 1], [255, 255, 255, 255]] {
            assert_eq!(
                parse(&ip4(A4, dst, 6, 0, &t), Dir::In, &a),
                Err(Drop::BadDestination)
            );
        }
        let mut other64 = A6;
        other64[7] = 91;
        assert_eq!(
            parse(&ip6(other64, B6, 6, &t), Dir::In, &a),
            Err(Drop::BadSource)
        );
        let mc = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            parse(&ip6(A6, mc, 6, &t), Dir::In, &a),
            Err(Drop::BadDestination)
        );
        // Out, the mirror: B may not send as A.
        assert_eq!(
            parse(&ip4(A4, A4, 6, 0, &t), Dir::Out, &a),
            Err(Drop::BadSource)
        );
        assert_eq!(
            parse(&ip4(B4, C4, 6, 0, &t), Dir::Out, &a),
            Err(Drop::BadDestination)
        );
    }

    /// AN19 and AN21: other protocols, and ICMP types that are not carried.
    #[test]
    fn an19_an21_protocols_and_icmp_types() {
        let a = at_b();
        for proto in [132u8, 4, 47, 41, 50, 51, 59] {
            assert_eq!(
                parse(&ip4(A4, B4, proto, 0, &[0; 20]), Dir::In, &a),
                Err(Drop::NotCarried),
                "{proto}"
            );
            assert_eq!(
                parse(&ip6(A6, B6, proto, &[0; 20]), Dir::In, &a),
                Err(Drop::NotCarried),
                "{proto}"
            );
        }
        assert_eq!(
            parse(&ip6(A6, B6, 1, &[0; 8]), Dir::In, &a),
            Err(Drop::NotCarried)
        );
        for ty in [5u8, 13, 9, 10, 17] {
            assert_eq!(
                parse(&ip4(A4, B4, 1, 0, &icmp(ty, 1, &[])), Dir::In, &a),
                Err(Drop::IcmpType)
            );
        }
        for ty in [133u8, 134, 135, 136, 137, 130] {
            assert_eq!(
                parse(&ip6(A6, B6, ICMP6, &icmp(ty, 1, &[])), Dir::In, &a),
                Err(Drop::IcmpType)
            );
        }
        for ty in [3u8, 11, 12] {
            assert!(matches!(
                parse(&ip4(A4, B4, 1, 0, &icmp(ty, 0, &[])), Dir::In, &a)
                    .unwrap()
                    .upper,
                Upper::Error { quoted: None }
            ));
        }
    }

    /// Fragments: `hdr_end`, a first fragment cut short (AN7), later fragments skip steps
    /// 4, 6 and 7 (AN26).
    #[test]
    fn fragments() {
        let a = at_b();
        // IPv4 first fragment of a UDP answer.
        let p = parse(&ip4(A4, B4, 17, 0x2000, &udp(5005, 1, 1000)), Dir::In, &a).unwrap();
        assert!(p.first_fragment());
        assert_eq!(p.hdr_end, 8);
        // A later one: protocol not looked at, nor its length.
        let p = parse(&ip4(A4, B4, 99, 0x2000 | 126, &[1, 2, 3]), Dir::In, &a).unwrap();
        assert_eq!(p.upper, Upper::Later);
        assert_eq!(p.frag.unwrap().offset, 1008);
        assert_eq!(p.frag.unwrap().v4_proto, 99);
        // A first fragment without TCP's 20 bytes.
        assert_eq!(
            parse(&ip4(A4, B4, 6, 0x2000, &[0; 12]), Dir::In, &a),
            Err(Drop::FirstFragmentShort)
        );
        // IPv6, a destination-options header inside the fragmented part: hdr_end 28.
        let first = ip6(
            A6,
            B6,
            FRAGMENT,
            &cat(&[&frag6(DEST_OPTS, 0, true, 9), &ext(6, 0), &tcp(1, 22, 2)]),
        );
        let p = parse(&first, Dir::In, &a).unwrap();
        assert_eq!(p.hdr_end, 28);
        // AN26: a later fragment whose header's next-header is 60, and 8 bytes of TCP.
        let later = ip6(A6, B6, FRAGMENT, &cat(&[&frag6(60, 8, false, 9), &[0; 8]]));
        let p = parse(&later, Dir::In, &a).unwrap();
        assert_eq!((p.upper, p.frag.unwrap().offset), (Upper::Later, 8));
        // A first fragment whose chain is cut.
        let cut = ip6(
            A6,
            B6,
            FRAGMENT,
            &cat(&[&frag6(DEST_OPTS, 0, true, 9), &[6, 0, 0]]),
        );
        assert!(parse(&cut, Dir::In, &a).is_err());
        // An atomic fragment is a whole packet.
        let atomic = ip6(
            A6,
            B6,
            FRAGMENT,
            &cat(&[&frag6(6, 0, false, 9), &tcp(1, 22, 2)]),
        );
        assert!(parse(&atomic, Dir::In, &a).unwrap().frag.is_none());
    }

    /// The quoted packet of an ICMP error.
    #[test]
    fn errors_quote_a_flow() {
        let a = at_b();
        let q = ip4(B4, A4, 17, 0, &udp(5005, 40000, 0));
        let pkt = ip4(A4, B4, 1, 0, &icmp(3, 0, &q));
        let Upper::Error { quoted: Some(q) } = parse(&pkt, Dir::In, &a).unwrap().upper else {
            panic!("an error with its quote");
        };
        assert_eq!(
            (q.src, q.dst, q.proto, q.ports),
            (
                Ip::V4(B4),
                Ip::V4(A4),
                Proto::Udp,
                Ports {
                    src: 5005,
                    dst: 40000
                }
            )
        );
        let q6 = ip6(B6, A6, ICMP6, &icmp(128, 77, &[]));
        let pkt = ip6(A6, B6, ICMP6, &icmp(1, 0, &q6));
        let Upper::Error { quoted: Some(q) } = parse(&pkt, Dir::In, &a).unwrap().upper else {
            panic!("an error with its quote");
        };
        assert_eq!((q.proto, q.ports.src), (Proto::Icmp, 77));
    }

    /// Totality on a deterministic stream of mutated packets: no panic, and a pass is
    /// always inside the bytes.
    #[test]
    fn total_on_mutations() {
        let a = at_b();
        let seeds = [
            ip4(A4, B4, 6, 0, &tcp(1, 22, 2)),
            ip6(
                A6,
                B6,
                FRAGMENT,
                &cat(&[&frag6(DEST_OPTS, 0, true, 9), &ext(6, 0), &tcp(1, 22, 2)]),
            ),
            ip4(
                A4,
                B4,
                1,
                0,
                &icmp(3, 0, &ip4(B4, A4, 17, 0, &udp(1, 2, 0))),
            ),
        ];
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let mut p = seeds[(next() % 3) as usize].clone();
            for _ in 0..(next() % 4) {
                let i = (next() as usize) % p.len();
                p[i] = next() as u8;
            }
            p.truncate((next() as usize) % (p.len() + 1));
            for dir in [Dir::In, Dir::Out] {
                if let Ok(pk) = parse(&p, dir, &a) {
                    assert!(pk.len <= p.len());
                    assert!(pk.hdr_end <= pk.len);
                }
            }
        }
    }
}
