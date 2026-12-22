//! An inner IP packet's header, as far as traffic needs it: its flow, its DSCP and ECN
//! bits, and its length. Reads only inside the slice, whatever it holds.
//!
//! **The flow** is the inner 5-tuple for TCP and UDP, and the protocol and the
//! two addresses for anything else.
//!
//! **Fragments.** A non-first IPv4 fragment has no ports, so it can't be put in its
//! datagram's 5-tuple flow. Every fragment, the first one too (MF set or a non-zero
//! offset; for IPv6, any packet with a fragment header), therefore goes to one flow of its
//! own per (addresses, protocol): [`FlowKind::Fragment`]. So all fragments of a datagram
//! share one flow and one queue and are never reordered among themselves. The
//! unfragmented datagrams of the same UDP 5-tuple are in another flow, and may go in
//! another queue: UDP promises no order, and TCP sets "don't fragment".
//!
//! **IPv6 extension headers** (hop-by-hop, routing, destination options, AH) are walked,
//! at most [`EXT_MAX`] of them, to find the upper-layer protocol. A chain that is longer,
//! cut short, or ends in an unknown header gives a flow of the addresses and the first
//! next-header value ([`FlowKind::NoPorts`]).
//!
//! Anything that is not an IPv4 or IPv6 header (too short, another version) is one shared
//! flow, [`FlowKind::Unparsed`].

/// The most IPv6 extension headers walked before giving up on the ports.
pub const EXT_MAX: usize = 8;

/// TCP.
pub const TCP: u8 = 6;
/// UDP.
pub const UDP: u8 = 17;

/// What a flow key is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowKind {
    /// TCP or UDP, unfragmented: the 5-tuple.
    Ports = 1,
    /// Another protocol, or an IPv6 header chain that couldn't be walked: the protocol
    /// and the addresses.
    NoPorts = 2,
    /// A fragment (module documentation): the protocol and the addresses.
    Fragment = 3,
    /// Not an IP header: one flow for all of them.
    Unparsed = 4,
}

/// A flow's identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowKey {
    /// What it is made of.
    pub kind: FlowKind,
    /// IPv6 (else IPv4, whose addresses are in the first 4 bytes of each field).
    pub v6: bool,
    /// The upper-layer protocol (IPv4's protocol, IPv6's last next-header).
    pub proto: u8,
    /// The source address.
    pub src: [u8; 16],
    /// The destination address.
    pub dst: [u8; 16],
    /// The source port, for [`FlowKind::Ports`]; else 0.
    pub sport: u16,
    /// The destination port, for [`FlowKind::Ports`]; else 0.
    pub dport: u16,
}

impl FlowKey {
    /// The key every unparsed packet shares.
    pub const UNPARSED: FlowKey = FlowKey {
        kind: FlowKind::Unparsed,
        v6: false,
        proto: 0,
        src: [0; 16],
        dst: [0; 16],
        sport: 0,
        dport: 0,
    };

    /// The key as five 64-bit words, for hashing.
    pub fn words(&self) -> [u64; 5] {
        let w = |b: &[u8; 16], at: usize| {
            let mut x = [0u8; 8];
            x.copy_from_slice(&b[at..at + 8]);
            u64::from_le_bytes(x)
        };
        [
            w(&self.src, 0),
            w(&self.src, 8),
            w(&self.dst, 0),
            w(&self.dst, 8),
            u64::from(self.sport)
                | (u64::from(self.dport) << 16)
                | (u64::from(self.proto) << 32)
                | ((self.kind as u64) << 40)
                | (u64::from(self.v6) << 48),
        ]
    }
}

/// What traffic reads from an inner packet's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inner {
    /// Its flow.
    pub key: FlowKey,
    /// Its DSCP (the top six bits of IPv4's TOS or IPv6's traffic class); 0 if unparsed.
    pub dscp: u8,
    /// Its ECN bits (the bottom two); 0 if unparsed.
    pub ecn: u8,
}

fn ports(b: &[u8], at: usize) -> Option<(u16, u16)> {
    let p = b.get(at..at + 4)?;
    Some((
        u16::from_be_bytes([p[0], p[1]]),
        u16::from_be_bytes([p[2], p[3]]),
    ))
}

/// Reads `pkt`'s header (module documentation).
pub fn parse(pkt: &[u8]) -> Inner {
    let unparsed = Inner {
        key: FlowKey::UNPARSED,
        dscp: 0,
        ecn: 0,
    };
    let Some(&first) = pkt.first() else {
        return unparsed;
    };
    match first >> 4 {
        4 => parse_v4(pkt).unwrap_or(unparsed),
        6 => parse_v6(pkt).unwrap_or(unparsed),
        _ => unparsed,
    }
}

fn parse_v4(b: &[u8]) -> Option<Inner> {
    let ihl = usize::from(b[0] & 0x0f) * 4;
    if ihl < 20 || b.len() < ihl {
        return None;
    }
    let tos = b[1];
    let frag = u16::from_be_bytes([b[6], b[7]]);
    let fragment = frag & 0x2000 != 0 || frag & 0x1fff != 0;
    let proto = b[9];
    let mut key = FlowKey {
        kind: FlowKind::NoPorts,
        v6: false,
        proto,
        src: [0; 16],
        dst: [0; 16],
        sport: 0,
        dport: 0,
    };
    key.src[..4].copy_from_slice(&b[12..16]);
    key.dst[..4].copy_from_slice(&b[16..20]);
    if fragment {
        key.kind = FlowKind::Fragment;
    } else if (proto == TCP || proto == UDP)
        && let Some((s, d)) = ports(b, ihl)
    {
        key.kind = FlowKind::Ports;
        key.sport = s;
        key.dport = d;
    }
    Some(Inner {
        key,
        dscp: tos >> 2,
        ecn: tos & 3,
    })
}

fn parse_v6(b: &[u8]) -> Option<Inner> {
    if b.len() < 40 {
        return None;
    }
    let tc = ((b[0] & 0x0f) << 4) | (b[1] >> 4);
    let first_nh = b[6];
    let mut key = FlowKey {
        kind: FlowKind::NoPorts,
        v6: true,
        proto: first_nh,
        src: [0; 16],
        dst: [0; 16],
        sport: 0,
        dport: 0,
    };
    key.src.copy_from_slice(&b[8..24]);
    key.dst.copy_from_slice(&b[24..40]);
    let inner = |key| Inner {
        key,
        dscp: tc >> 2,
        ecn: tc & 3,
    };
    let mut nh = first_nh;
    let mut at = 40;
    for _ in 0..=EXT_MAX {
        match nh {
            TCP | UDP => {
                if let Some((s, d)) = ports(b, at) {
                    key.kind = FlowKind::Ports;
                    key.proto = nh;
                    key.sport = s;
                    key.dport = d;
                }
                return Some(inner(key));
            }
            // Hop-by-hop, routing, destination options: (length + 1) * 8 bytes.
            0 | 43 | 60 => {
                let Some(h) = b.get(at..at + 2) else {
                    return Some(inner(key));
                };
                nh = h[0];
                at += (usize::from(h[1]) + 1) * 8;
            }
            // AH: (length + 2) * 4 bytes.
            51 => {
                let Some(h) = b.get(at..at + 2) else {
                    return Some(inner(key));
                };
                nh = h[0];
                at += (usize::from(h[1]) + 2) * 4;
            }
            // Fragment: 8 bytes; its next header is the datagram's protocol.
            44 => {
                let Some(h) = b.get(at..at + 8) else {
                    return Some(inner(key));
                };
                key.kind = FlowKind::Fragment;
                key.proto = h[0];
                return Some(inner(key));
            }
            // Anything else (ICMPv6, no next header, unknown): the protocol and addresses.
            _ => {
                key.proto = nh;
                return Some(inner(key));
            }
        }
    }
    // Too many extension headers: the first next-header value, as the default says.
    Some(inner(key))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An IPv4 packet: TOS, protocol, flags-and-offset, and `payload` after a 20-byte
    /// header.
    pub(crate) fn v4(tos: u8, proto: u8, frag: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[1] = tos;
        let len = (20 + payload.len()) as u16;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[6..8].copy_from_slice(&frag.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&[198, 18, 0, 1]);
        p[16..20].copy_from_slice(&[198, 18, 0, 2]);
        p.extend_from_slice(payload);
        p
    }

    /// An IPv6 packet: traffic class, next header, and `rest` after the fixed header.
    pub(crate) fn v6(tc: u8, nh: u8, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x60 | (tc >> 4);
        p[1] = tc << 4;
        p[4..6].copy_from_slice(&(rest.len() as u16).to_be_bytes());
        p[6] = nh;
        p[7] = 64;
        p[8..10].copy_from_slice(&[0x20, 0x01]);
        p[10..12].copy_from_slice(&[0x00, 0x02]);
        p[23] = 1;
        p[24..26].copy_from_slice(&[0x20, 0x01]);
        p[26..28].copy_from_slice(&[0x00, 0x02]);
        p[39] = 2;
        p.extend_from_slice(rest);
        p
    }

    const PORTS: [u8; 8] = [0x30, 0x39, 0x00, 0x35, 0, 0, 0, 0];

    #[test]
    fn ipv4_tcp_and_udp_give_the_five_tuple() {
        for proto in [TCP, UDP] {
            let i = parse(&v4(0xb8 | 2, proto, 0x4000, &PORTS));
            assert_eq!(i.key.kind, FlowKind::Ports);
            assert_eq!((i.key.sport, i.key.dport), (12345, 53));
            assert_eq!(i.key.proto, proto);
            assert_eq!(&i.key.src[..4], &[198, 18, 0, 1]);
            assert_eq!(i.dscp, 46, "EF");
            assert_eq!(i.ecn, 2, "ECT(0)");
        }
        // ICMP: protocol and addresses.
        let i = parse(&v4(0, 1, 0, &PORTS));
        assert_eq!(
            (i.key.kind, i.key.sport, i.key.proto),
            (FlowKind::NoPorts, 0, 1)
        );
        // TCP with the ports cut off: protocol and addresses.
        let i = parse(&v4(0, TCP, 0, &PORTS[..3]));
        assert_eq!(i.key.kind, FlowKind::NoPorts);
    }

    #[test]
    fn every_ipv4_fragment_is_in_one_flow_without_ports() {
        let first = parse(&v4(0, UDP, 0x2000, &PORTS));
        let middle = parse(&v4(0, UDP, 0x2000 | 185, &[9; 8]));
        let last = parse(&v4(0, UDP, 370, &[7; 8]));
        assert_eq!(first.key.kind, FlowKind::Fragment);
        assert_eq!(first.key, middle.key);
        assert_eq!(first.key, last.key);
        assert_eq!(first.key.sport, 0);
        let whole = parse(&v4(0, UDP, 0, &PORTS));
        assert_ne!(
            whole.key, first.key,
            "unfragmented datagrams have their ports"
        );
    }

    #[test]
    fn ipv6_walks_extension_headers_and_fragments() {
        let i = parse(&v6(0xb9, UDP, &PORTS));
        assert_eq!(i.key.kind, FlowKind::Ports);
        assert_eq!(
            (i.key.sport, i.key.dport, i.dscp, i.ecn),
            (12345, 53, 46, 1)
        );
        // Hop-by-hop (8 bytes) then destination options (16 bytes) then TCP.
        let mut rest = vec![60, 0, 0, 0, 0, 0, 0, 0];
        rest.extend_from_slice(&[TCP, 1]);
        rest.extend_from_slice(&[0; 14]);
        rest.extend_from_slice(&PORTS);
        let i = parse(&v6(0, 0, &rest));
        assert_eq!(
            (i.key.kind, i.key.proto, i.key.dport),
            (FlowKind::Ports, TCP, 53)
        );
        // A fragment header: the flow of the addresses and the datagram's protocol,
        // whether first or not.
        let first = parse(&v6(0, 44, &[UDP, 0, 0, 1, 0, 0, 0, 7, 0x30, 0x39, 0, 53]));
        let later = parse(&v6(0, 44, &[UDP, 0, 0x05, 0x00, 0, 0, 0, 7, 1, 2, 3, 4]));
        assert_eq!(first.key.kind, FlowKind::Fragment);
        assert_eq!((first.key, first.key.proto), (later.key, UDP));
        // A chain cut short: the first next header.
        let i = parse(&v6(0, 0, &[TCP]));
        assert_eq!((i.key.kind, i.key.proto), (FlowKind::NoPorts, 0));
        // Too many headers.
        let mut long = Vec::new();
        for _ in 0..=EXT_MAX {
            long.extend_from_slice(&[60, 0, 0, 0, 0, 0, 0, 0]);
        }
        long.extend_from_slice(&PORTS);
        let i = parse(&v6(0, 60, &long));
        assert_eq!((i.key.kind, i.key.proto), (FlowKind::NoPorts, 60));
        // ICMPv6.
        let i = parse(&v6(0, 58, &[128, 0, 0, 0]));
        assert_eq!((i.key.kind, i.key.proto), (FlowKind::NoPorts, 58));
    }

    #[test]
    fn anything_else_is_the_unparsed_flow_and_nothing_panics() {
        assert_eq!(parse(&[]).key, FlowKey::UNPARSED);
        assert_eq!(parse(&[0x45; 19]).key, FlowKey::UNPARSED);
        assert_eq!(parse(&[0x44; 40]).key, FlowKey::UNPARSED, "IHL 16 bytes");
        assert_eq!(parse(&[0x60; 39]).key, FlowKey::UNPARSED);
        assert_eq!(parse(&[0x50; 60]).key, FlowKey::UNPARSED);
        // Every prefix of every packet above parses without a panic.
        let mut rest = vec![51, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        rest.extend_from_slice(&PORTS);
        for p in [v4(0, TCP, 0, &PORTS), v6(0, 0, &rest), v6(0, 51, &rest)] {
            for n in 0..=p.len() {
                let _ = parse(&p[..n]);
            }
        }
    }
}
