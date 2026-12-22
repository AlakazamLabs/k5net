//! Targets 18 and 19: `k5-net-io`'s splitting and coalescing, on bytes as they come
//! from a TUN and on sequences of received packets. No K5P type is involved: these are
//! plain packet code.
//!
//! Besides not panicking, staying fast and staying inside an allocation bound, every
//! packet they make must have checksums that verify by this file's own checksum function
//! (not the crate's), and coalescing must be lossless: a coalesced packet taken apart
//! again is exactly the packets that went in, every packet comes out once, and no
//! packet of a flow comes out before one that arrived ahead of it.

use k5net_io::{Coalescer, GroConfig, Split, SplitKind, VNET_HDR_LEN, VnetHdr};

use crate::Target;
use crate::mutate::Shape;
use crate::reach::{Reached, hit};

/// The longest inner packet a lane's slot holds (a 2048-byte slot, 16 bytes of K5P
/// header and 16 of tag around it).
const MAX_INNER: usize = 2016;
/// Packets one coalescing input may hold.
const MAX_PACKETS: usize = 256;

// ---- an independent checksum ----------------------------------------------------------

/// The ones'-complement sum of `parts` as one byte stream, folded as it goes.
fn ones(parts: &[&[u8]]) -> u16 {
    let mut s: u32 = 0;
    let mut high = true;
    for part in parts {
        for &b in *part {
            s += if high {
                u32::from(b) << 8
            } else {
                u32::from(b)
            };
            high = !high;
            if s > 0xffff {
                s = (s & 0xffff) + (s >> 16);
            }
        }
    }
    s as u16
}

fn add16(a: u16, b: u16) -> u16 {
    let s = u32::from(a) + u32::from(b);
    ((s & 0xffff) + (s >> 16)) as u16
}

/// (IPv6, IP header length, protocol, source, destination).
type IpOf<'a> = (bool, usize, u8, &'a [u8], &'a [u8]);

fn ip_of(p: &[u8]) -> Option<IpOf<'_>> {
    match p.first()? >> 4 {
        4 if p.len() >= 20 => {
            let hl = usize::from(p[0] & 15) * 4;
            if hl >= 20 && hl <= p.len() {
                Some((false, hl, p[9], &p[12..16], &p[16..20]))
            } else {
                None
            }
        }
        6 if p.len() >= 40 => Some((true, 40, p[6], &p[8..24], &p[24..40])),
        _ => None,
    }
}

fn pseudo_sum(src: &[u8], dst: &[u8], proto: u8, len: usize) -> u16 {
    let mut tail = [0u8; 8];
    let tail: &[u8] = if src.len() == 4 {
        tail[1] = proto;
        tail[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        &tail[..4]
    } else {
        tail[..4].copy_from_slice(&(len as u32).to_be_bytes());
        tail[7] = proto;
        &tail[..8]
    };
    ones(&[src, dst, tail])
}

/// An IPv4 header checksum verifies (true for IPv6).
fn ip_ok(p: &[u8]) -> bool {
    match ip_of(p) {
        Some((false, hl, ..)) => ones(&[&p[..hl]]) == 0xffff,
        Some((true, ..)) => true,
        None => false,
    }
}

/// A TCP or UDP checksum verifies over the pseudo-header.
fn l4_ok(p: &[u8]) -> bool {
    let Some((_, hl, proto, src, dst)) = ip_of(p) else {
        return false;
    };
    let l4 = &p[hl..];
    add16(pseudo_sum(src, dst, proto, l4.len()), ones(&[l4])) == 0xffff
}

// ---- target 18: virtio header and split ------------------------------------------------

fn vnet_split(d: &[u8]) {
    let Ok(hdr) = VnetHdr::parse(d) else {
        hit(Reached::SplitRefused);
        return;
    };
    assert_eq!(
        &hdr.encode()[..],
        &d[..VNET_HDR_LEN],
        "a parsed header encodes back"
    );
    let pkt = &d[VNET_HDR_LEN..];
    let s = match Split::new(&hdr, pkt, MAX_INNER) {
        Ok(s) => s,
        Err(_) => {
            hit(Reached::SplitRefused);
            return;
        }
    };
    assert!(s.count() >= 1);
    let mut out = vec![0u8; MAX_INNER];
    let hl = s.header_len();
    let mut payload = 0;
    for i in 0..s.count() {
        let n = s.write(pkt, i, &mut out);
        assert_eq!(n, s.seg_len(i));
        assert!(n <= MAX_INNER, "a segment of {n} bytes");
        if i + 1 < s.count() {
            assert_eq!(n, s.seg_len(0), "every segment but the last has one size");
        }
        let seg = &out[..n];
        match s.kind() {
            SplitKind::Whole => {
                assert_eq!(seg, pkt);
                hit(Reached::SplitWhole);
            }
            SplitKind::Checksum { start, offset } => {
                let st = usize::from(start);
                let f = st + usize::from(offset);
                let old = u16::from_be_bytes([pkt[f], pkt[f + 1]]);
                // The field held the pseudo-header sum; with it, the region now sums to
                // zero (0xffff), whatever that sum was.
                assert_eq!(
                    add16(old, ones(&[&seg[st..]])),
                    0xffff,
                    "a completed checksum"
                );
                assert_eq!(&seg[..f], &pkt[..f]);
                assert_eq!(&seg[f + 2..], &pkt[f + 2..]);
                hit(Reached::SplitChecksum);
            }
            SplitKind::Tcp | SplitKind::Udp => {
                assert!(ip_ok(seg), "segment {i}: the IPv4 header checksum");
                assert!(l4_ok(seg), "segment {i}: the L4 checksum");
                let from = hl + i * s.segment_payload();
                assert_eq!(
                    &seg[hl..],
                    &pkt[from..from + (n - hl)],
                    "segment {i}: its payload"
                );
                payload += n - hl;
                hit(if s.kind() == SplitKind::Tcp {
                    Reached::SplitTcp
                } else {
                    Reached::SplitUdp
                });
            }
        }
    }
    if matches!(s.kind(), SplitKind::Tcp | SplitKind::Udp) {
        assert_eq!(
            payload,
            pkt.len() - hl,
            "the segments cover the payload exactly"
        );
    }
}

// ---- target 19: coalesce --------------------------------------------------------------

/// Byte 0 says what may be coalesced (bits 0 to 2: TCPv4, TCPv6, UDP); then packets, each
/// a little-endian u16 length and its bytes.
fn packets(d: &[u8]) -> (GroConfig, Vec<&[u8]>) {
    let c = d.first().copied().unwrap_or(7);
    let cfg = GroConfig {
        tcp4: c & 1 != 0,
        tcp6: c & 2 != 0,
        udp: c & 4 != 0,
    };
    let mut out = Vec::new();
    let mut at = 1;
    while at + 2 <= d.len() && out.len() < MAX_PACKETS {
        let n = usize::from(u16::from_le_bytes([d[at], d[at + 1]]));
        at += 2;
        let end = (at + n).min(d.len());
        out.push(&d[at..end]);
        at = end;
    }
    (cfg, out)
}

/// A packet's flow, read here: (IPv6, protocol, addresses, ports), or by its addresses
/// only when it can't be read further.
type FlowOf = (bool, u8, Vec<u8>, Option<[u8; 4]>);

fn flow_of(p: &[u8]) -> Option<FlowOf> {
    let (v6, hl, proto, src, dst) = ip_of(p)?;
    let addrs = [src, dst].concat();
    let ports = if matches!(proto, 6 | 17) && p.len() >= hl + 4 {
        Some([p[hl], p[hl + 1], p[hl + 2], p[hl + 3]])
    } else {
        None
    };
    Some((v6, proto, addrs, ports))
}

fn coalesce(d: &[u8]) {
    let (cfg, pkts) = packets(d);
    let mut g = Coalescer::new(cfg, 64);
    let mut order: Vec<usize> = Vec::new();
    let mut bytes = Vec::new();
    let mut start = 0;
    while start < pkts.len() {
        let taken = g.plan(&pkts[..], start);
        assert!(taken > 0 && taken <= 64);
        for k in 0..g.outputs() {
            let members: Vec<usize> = g.members(k).collect();
            assert_eq!(members.len(), g.output_packets(k));
            assert!(members.windows(2).all(|w| w[0] < w[1]), "members in order");
            assert!(members.iter().all(|m| (start..start + taken).contains(m)));
            g.output_bytes(k, &pkts[..], &mut bytes);
            if members.len() == 1 {
                assert_eq!(&bytes[..VNET_HDR_LEN], &[0u8; VNET_HDR_LEN]);
                assert_eq!(&bytes[VNET_HDR_LEN..], pkts[members[0]]);
                hit(Reached::CoalesceAlone);
            } else {
                check_group(&bytes, &members, &pkts);
                hit(Reached::Coalesced);
            }
            order.extend_from_slice(&members);
        }
        start += taken;
    }
    if g.stats().refused > 0 {
        hit(Reached::CoalesceRefused);
    }
    // Every packet that isn't empty, exactly once.
    let mut seen = order.clone();
    seen.sort_unstable();
    let want: Vec<usize> = (0..pkts.len()).filter(|i| !pkts[*i].is_empty()).collect();
    assert_eq!(seen, want, "every packet exactly once");
    // No packet comes out before an earlier one of the same flow.
    let flows: Vec<_> = pkts.iter().map(|p| flow_of(p)).collect();
    for (a, &i) in order.iter().enumerate() {
        let Some(fi) = &flows[i] else { continue };
        for &j in &order[a + 1..] {
            assert!(
                j > i || flows[j].as_ref() != Some(fi),
                "packet {i} came out before packet {j} of the same flow"
            );
        }
    }
}

fn check_group(bytes: &[u8], members: &[usize], pkts: &[&[u8]]) {
    let h = VnetHdr::parse(bytes).expect("a coalesced packet's virtio header parses");
    assert!(h.needs_csum && !h.data_valid && !h.ecn);
    let p = &bytes[VNET_HDR_LEN..];
    assert!(p.len() <= 65535);
    assert!(ip_ok(p), "the coalesced packet's IPv4 header checksum");
    let (_, hl, proto, src, dst) = ip_of(p).expect("an IP packet");
    assert_eq!(usize::from(h.csum_start), hl);
    let field = hl + usize::from(h.csum_offset);
    assert_eq!(
        u16::from_be_bytes([p[field], p[field + 1]]),
        pseudo_sum(src, dst, proto, p.len() - hl),
        "the partial checksum is the pseudo-header sum"
    );
    // Taken apart as the kernel would, it is exactly the packets that went in.
    let s = Split::new(&h, p, 65535).expect("a coalesced packet splits");
    assert_eq!(s.count(), members.len());
    let mut seg = vec![0u8; 65535];
    for (i, m) in members.iter().enumerate() {
        let n = s.write(p, i, &mut seg);
        assert!(
            l4_ok(&seg[..n]),
            "segment {i} of a coalesced packet: the L4 checksum"
        );
        assert_eq!(
            &seg[..n],
            pkts[*m],
            "coalescing then splitting changed packet {m}"
        );
    }
}

// ---- seeds ----------------------------------------------------------------------------

struct Pkt {
    v6: bool,
    tcp: bool,
    sport: u16,
    id: u16,
    seq: u32,
    flags: u8,
}

/// A packet with full checksums, or with the L4 checksum left partial.
fn build(k: &Pkt, payload: &[u8], partial: bool) -> Vec<u8> {
    let (src, dst): (&[u8], &[u8]) = if k.v6 {
        (
            &[0x20, 1, 0, 2, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 2],
            &[0x20, 1, 0, 2, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 1],
        )
    } else {
        (&[198, 18, 7, 2], &[198, 18, 7, 1])
    };
    let l4h = if k.tcp { 20 } else { 8 };
    let l4len = l4h + payload.len();
    let mut p = Vec::new();
    if k.v6 {
        p.extend_from_slice(&[0x60, 0, 0, 0]);
        p.extend_from_slice(&(l4len as u16).to_be_bytes());
        p.extend_from_slice(&[if k.tcp { 6 } else { 17 }, 64]);
        p.extend_from_slice(src);
        p.extend_from_slice(dst);
    } else {
        p.extend_from_slice(&[0x45, 0]);
        p.extend_from_slice(&((20 + l4len) as u16).to_be_bytes());
        p.extend_from_slice(&k.id.to_be_bytes());
        p.extend_from_slice(&[0x40, 0, 64, if k.tcp { 6 } else { 17 }, 0, 0]);
        p.extend_from_slice(src);
        p.extend_from_slice(dst);
        let c = !ones(&[&p]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
    }
    let l4 = p.len();
    p.extend_from_slice(&k.sport.to_be_bytes());
    p.extend_from_slice(&443u16.to_be_bytes());
    if k.tcp {
        p.extend_from_slice(&k.seq.to_be_bytes());
        p.extend_from_slice(&77u32.to_be_bytes());
        p.extend_from_slice(&[0x50, k.flags, 2, 0, 0, 0, 0, 0]);
    } else {
        p.extend_from_slice(&(l4len as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
    }
    p.extend_from_slice(payload);
    let field = l4 + if k.tcp { 16 } else { 6 };
    let ps = pseudo_sum(src, dst, if k.tcp { 6 } else { 17 }, l4len);
    let c = if partial {
        ps
    } else {
        let c = !add16(ps, ones(&[&p[l4..]]));
        if !k.tcp && c == 0 { 0xffff } else { c }
    };
    p[field..field + 2].copy_from_slice(&c.to_be_bytes());
    p
}

fn vnet(flags: u8, gso: u8, gso_size: u16, csum_start: u16, csum_offset: u16) -> Vec<u8> {
    let mut v = vec![flags, gso];
    for x in [0u16, gso_size, csum_start, csum_offset] {
        v.extend_from_slice(&x.to_ne_bytes());
    }
    v
}

fn super_packet(k: &Pkt, payload: &[u8], gso_size: u16) -> Vec<u8> {
    let gso = match (k.tcp, k.v6) {
        (true, false) => 1,
        (true, true) => 4,
        (false, _) => 5,
    };
    let hl = if k.v6 { 40 } else { 20 };
    let mut v = vnet(1, gso, gso_size, hl, if k.tcp { 16 } else { 6 });
    v.extend_from_slice(&build(k, payload, true));
    v
}

fn split_seed(sup: &[u8]) -> Vec<Vec<u8>> {
    let h = VnetHdr::parse(sup).expect("a seed's header");
    let p = &sup[VNET_HDR_LEN..];
    let s = Split::new(&h, p, MAX_INNER).expect("a seed splits");
    (0..s.count())
        .map(|i| {
            let mut b = vec![0u8; s.seg_len(i)];
            s.write(p, i, &mut b);
            b
        })
        .collect()
}

fn pay(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 13 + 5) as u8).collect()
}

fn split_seeds() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    for (v6, tcp) in [(false, true), (true, true), (false, false), (true, false)] {
        let k = Pkt {
            v6,
            tcp,
            sport: 40000,
            id: 9,
            seq: 1,
            flags: 0x18,
        };
        v.push(super_packet(&k, &pay(4000), 1000));
        let hl = if v6 { 40 } else { 20 };
        let mut partial = vnet(1, 0, 0, hl, if tcp { 16 } else { 6 });
        partial.extend_from_slice(&build(&k, &pay(301), true));
        v.push(partial);
        let mut whole = vnet(0, 0, 0, 0, 0);
        whole.extend_from_slice(&build(&k, &pay(64), false));
        v.push(whole);
    }
    // A malformed header (UFO's type), and a header with nothing after it.
    let mut bad = vnet(1, 3, 1000, 20, 6);
    bad.extend_from_slice(&[0x45; 40]);
    v.push(bad);
    v.push(vnet(0, 0, 0, 0, 0));
    v
}

fn encode(cfg: u8, pkts: &[Vec<u8>]) -> Vec<u8> {
    let mut d = vec![cfg];
    for p in pkts {
        d.extend_from_slice(&(p.len() as u16).to_le_bytes());
        d.extend_from_slice(p);
    }
    d
}

fn coalesce_seeds() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    for (v6, tcp) in [(false, true), (true, true), (false, false), (true, false)] {
        let mut k = Pkt {
            v6,
            tcp,
            sport: 40000,
            id: 1,
            seq: 100,
            flags: 0x10,
        };
        let a = split_seed(&super_packet(&k, &pay(3000), 500));
        k.sport = 40001;
        let b = split_seed(&super_packet(&k, &pay(1700), 400));
        // Two flows interleaved.
        let mut mixed = Vec::new();
        for i in 0..a.len().max(b.len()) {
            mixed.extend(a.get(i).cloned());
            mixed.extend(b.get(i).cloned());
        }
        v.push(encode(7, &mixed));
        // A gap in the first flow (refused), a packet with a wrong checksum, and an
        // empty one.
        let mut gap = a.clone();
        gap.remove(2);
        let mut wrong = a[3].clone();
        let n = wrong.len();
        wrong[n - 1] ^= 1;
        gap.push(wrong);
        gap.push(Vec::new());
        v.push(encode(7, &gap));
        // Coalescing off.
        v.push(encode(0, &a));
    }
    // A TCP segment with FIN among others.
    let k = Pkt {
        v6: false,
        tcp: true,
        sport: 5,
        id: 1,
        seq: 0,
        flags: 0x11,
    };
    v.push(encode(7, &split_seed(&super_packet(&k, &pay(2000), 500))));
    v
}

/// Targets 18 and 19.
pub fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "vnet_split",
            what: "k5-net-io: virtio header and split of what a TUN hands over; every segment's checksums verify, the segments are the payload",
            run: vnet_split,
            seeds: split_seeds,
            shape: Shape {
                fields: &[
                    (0, 1),
                    (1, 1),
                    (2, 2),
                    (4, 2),
                    (6, 2),
                    (8, 2),
                    (10, 1),
                    (12, 2),
                    (16, 2),
                    (19, 1),
                    (30, 4),
                    (34, 4),
                    (42, 1),
                    (43, 1),
                    (46, 2),
                ],
                lengths: &[10, 11, 30, 38, 50, 70, 1500, 2026, 2027],
                max_len: 70_000,
            },
            max_alloc: 1024 * 1024,
        },
        Target {
            name: "coalesce",
            what: "k5-net-io: coalescing of received packets; lossless when taken apart again, every packet once, no flow reordered",
            run: coalesce,
            seeds: coalesce_seeds,
            shape: Shape {
                fields: &[(0, 1), (1, 2), (3, 1), (5, 2), (9, 1), (13, 4), (23, 4)],
                lengths: &[1, 3, 64, 600, 4000],
                max_len: 70_000,
            },
            max_alloc: 32 * 1024 * 1024,
        },
    ]
}
