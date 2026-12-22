//! Splitting and coalescing: properties over generated packets, the kernel's refusals one
//! by one, and malformed input. Every checksum is checked with the test's own function
//! (`common::ones_sum`), not the crate's.

mod common;

use common::*;
use k5net_io::{
    Coalescer, GroConfig, Split, SplitError, SplitKind, VNET_HDR_LEN, VnetError, VnetHdr,
};

fn split_all(sup: &[u8], max_inner: usize) -> Result<Vec<Vec<u8>>, SplitError> {
    let hdr = VnetHdr::parse(sup).expect("a valid virtio header");
    let pkt = &sup[VNET_HDR_LEN..];
    let s = Split::new(&hdr, pkt, max_inner)?;
    Ok((0..s.count())
        .map(|i| {
            let mut b = vec![0u8; s.seg_len(i)];
            assert_eq!(s.write(pkt, i, &mut b), b.len());
            b
        })
        .collect())
}

/// Every output of coalescing `pkts` (virtio header first), and the packets in each.
fn coalesce(cfg: GroConfig, pkts: &[Vec<u8>]) -> (Vec<Vec<u8>>, Vec<Vec<usize>>) {
    let mut g = Coalescer::new(cfg, 1024);
    let (mut outs, mut members) = (Vec::new(), Vec::new());
    let mut start = 0;
    while start < pkts.len() {
        let taken = g.plan(pkts, start);
        assert!(taken > 0);
        for k in 0..g.outputs() {
            let mut b = Vec::new();
            g.output_bytes(k, pkts, &mut b);
            outs.push(b);
            members.push(g.members(k).collect::<Vec<_>>());
            assert_eq!(g.output_packets(k), members.last().unwrap().len());
        }
        start += taken;
    }
    (outs, members)
}

/// An output taken apart again is exactly the packets that went into it.
fn check_lossless(pkts: &[Vec<u8>], outs: &[Vec<u8>], members: &[Vec<usize>]) {
    for (out, m) in outs.iter().zip(members) {
        if m.len() == 1 {
            assert_eq!(
                &out[..VNET_HDR_LEN],
                &[0u8; VNET_HDR_LEN],
                "a single has a zero header"
            );
            assert_eq!(&out[VNET_HDR_LEN..], &pkts[m[0]][..]);
            continue;
        }
        let h = VnetHdr::parse(out).unwrap();
        assert!(h.needs_csum && !h.data_valid && !h.ecn);
        let p = &out[VNET_HDR_LEN..];
        assert!(ip_ok(p), "the coalesced packet's IPv4 header checksum");
        let again = split_all(out, 65535).expect("a coalesced packet splits");
        let want: Vec<Vec<u8>> = m.iter().map(|i| pkts[*i].clone()).collect();
        assert_eq!(again, want, "coalescing then splitting changed bytes");
    }
}

#[allow(clippy::too_many_arguments)]
fn check_segments(
    f: &Flow,
    sup: &[u8],
    segs: &[Vec<u8>],
    gso: usize,
    id: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) {
    let hl = f.hlen();
    let ip = f.ip_hlen();
    let orig = &sup[VNET_HDR_LEN..];
    let mut joined = Vec::new();
    let last = segs.len() - 1;
    for (i, s) in segs.iter().enumerate() {
        if i < last {
            assert_eq!(s.len(), hl + gso, "every segment but the last is full");
        } else {
            assert!(s.len() <= hl + gso && s.len() >= hl);
        }
        assert!(ip_ok(s), "segment {i}: IPv4 header checksum");
        assert!(l4_ok(s), "segment {i}: L4 checksum");
        assert!(
            l4_canonical(s),
            "segment {i}: L4 checksum as a sender computes it"
        );
        if f.v6 {
            assert_eq!(usize::from(u16::from_be_bytes([s[4], s[5]])) + 40, s.len());
        } else {
            assert_eq!(usize::from(u16::from_be_bytes([s[2], s[3]])), s.len());
            assert_eq!(u16::from_be_bytes([s[4], s[5]]), id.wrapping_add(i as u16));
        }
        // Every header byte not named here is the super-packet's.
        let mut changes: Vec<usize> = if f.v6 {
            vec![4, 5]
        } else {
            vec![2, 3, 4, 5, 10, 11]
        };
        if f.tcp {
            changes.extend([ip + 4, ip + 5, ip + 6, ip + 7, ip + 13, ip + 16, ip + 17]);
            let got = u32::from_be_bytes([s[ip + 4], s[ip + 5], s[ip + 6], s[ip + 7]]);
            assert_eq!(got, seq.wrapping_add((i * gso) as u32));
            let mut want = flags;
            if i < last {
                want &= !(FIN | PSH);
            }
            if i > 0 {
                want &= !CWR;
            }
            assert_eq!(s[ip + 13], want, "segment {i} of {}: flags", segs.len());
        } else {
            changes.extend([ip + 4, ip + 5, ip + 6, ip + 7]);
            assert_eq!(
                usize::from(u16::from_be_bytes([s[ip + 4], s[ip + 5]])),
                s.len() - ip
            );
        }
        for b in 0..hl {
            if !changes.contains(&b) {
                assert_eq!(s[b], orig[b], "segment {i}: header byte {b}");
            }
        }
        joined.extend_from_slice(&s[hl..]);
    }
    assert_eq!(
        joined, payload,
        "the segments' payloads are the super-packet's"
    );
}

#[test]
fn split_then_coalesce_gives_back_the_super_packet() {
    let mut rng = Rng::new(0x6b35_6e65_7469_6f01);
    let mut kinds = [0usize; 3];
    for case in 0..500 {
        let (v6, tcp) = (rng.chance(2), rng.chance(2));
        let mut f = Flow::random(&mut rng, v6, tcp);
        if !tcp {
            f.tcp_opts.clear();
        }
        // One segment, 2 to 64 (one coalesced packet), or more than 64.
        let room = 65535 - f.hlen();
        let want = match rng.below(3) {
            0 => 1,
            1 => 2 + rng.below(63),
            _ => 65 + rng.below(200),
        };
        let gso = 1 + rng.below(1460usize.min(room / want));
        let total = if want == 1 {
            rng.below(gso + 1)
        } else {
            (want - 1) * gso + 1 + rng.below(gso)
        };
        let payload = rng.bytes(total);
        let flags = if rng.chance(2) { ACK } else { ACK | PSH };
        let (id, seq) = (rng.next_u64() as u16, rng.next_u64() as u32);
        let sup = f.super_packet(id, seq, flags, &payload, gso as u16);
        let segs = split_all(&sup, 65535).unwrap();
        check_segments(&f, &sup, &segs, gso, id, seq, flags, &payload);
        let (outs, members) = coalesce(GroConfig::ALL, &segs);
        assert_eq!(
            members.concat(),
            (0..segs.len()).collect::<Vec<_>>(),
            "case {case}"
        );
        check_lossless(&segs, &outs, &members);
        if segs.len() == 1 {
            kinds[0] += 1;
            assert_eq!(outs.len(), 1);
        } else if segs.len() <= 64 {
            kinds[1] += 1;
            assert_eq!(
                outs.len(),
                1,
                "case {case}: {} segments make one packet",
                segs.len()
            );
            assert_eq!(outs[0], sup, "case {case}: the super-packet, byte for byte");
        } else {
            kinds[2] += 1;
            assert_eq!(outs.len(), segs.len().div_ceil(64), "case {case}");
        }
    }
    assert!(
        kinds.iter().all(|k| *k > 20),
        "every kind of case ran: {kinds:?}"
    );
}

#[test]
fn interleaved_flows_are_each_coalesced_in_order() {
    let mut rng = Rng::new(0x1e7e_a7ed);
    let (mut packets, mut written) = (0, 0);
    for case in 0..200 {
        let nflows = 1 + rng.below(5);
        let mut queues: Vec<Vec<Vec<u8>>> = Vec::new();
        for n in 0..nflows {
            let (v6, tcp) = (rng.chance(2), rng.chance(2));
            let mut f = Flow::random(&mut rng, v6, tcp);
            f.sport = 1000 + n as u16;
            if !tcp {
                f.tcp_opts.clear();
            }
            let gso = 100 + rng.below(1300);
            let total = (gso * (2 + rng.below(70)) - rng.below(gso)).min(65535 - f.hlen());
            let sup = f.super_packet(
                rng.next_u64() as u16,
                rng.next_u64() as u32,
                ACK,
                &rng.bytes(total),
                gso as u16,
            );
            let mut segs = split_all(&sup, 65535).unwrap();
            // Now and then a packet of the flow that is not a candidate: a pure ACK.
            if tcp && rng.chance(3) {
                let at = rng.below(segs.len());
                let pure = f.packet(0, 7, ACK, &[], false);
                segs.insert(at, pure);
            }
            queues.push(segs);
        }
        let mut mixed = Vec::new();
        let mut flow_of = Vec::new();
        let mut heads = vec![0usize; nflows];
        while heads.iter().zip(&queues).any(|(h, q)| *h < q.len()) {
            let n = rng.below(nflows);
            if heads[n] < queues[n].len() {
                mixed.push(queues[n][heads[n]].clone());
                flow_of.push(n);
                heads[n] += 1;
                if rng.chance(50) {
                    // A dropped packet: no output, no effect.
                    mixed.push(Vec::new());
                    flow_of.push(usize::MAX);
                }
            }
        }
        let (outs, members) = coalesce(GroConfig::ALL, &mixed);
        let mut seen: Vec<usize> = members.concat();
        let mut last = vec![None; nflows];
        for i in &seen {
            let n = flow_of[*i];
            assert!(
                n != usize::MAX,
                "case {case}: an empty packet made an output"
            );
            assert!(last[n] < Some(*i), "case {case}: flow {n} reordered");
            last[n] = Some(*i);
        }
        seen.sort_unstable();
        let want: Vec<usize> = (0..mixed.len()).filter(|i| !mixed[*i].is_empty()).collect();
        assert_eq!(seen, want, "case {case}: every packet exactly once");
        check_lossless(&mixed, &outs, &members);
        packets += seen.len();
        written += outs.len();
    }
    assert!(
        written * 4 < packets,
        "{written} writes for {packets} packets"
    );
}

/// Two adjacent packets of one flow that coalesce, built from `f` (payload 100 each).
fn pair(f: &Flow) -> (Vec<u8>, Vec<u8>) {
    let a = f.packet(7, 1000, ACK, &[0xa5; 100], false);
    let b = f.packet(8, 1100, ACK, &[0x5a; 100], false);
    (a, b)
}

fn outputs(cfg: GroConfig, pkts: &[Vec<u8>]) -> usize {
    let (outs, members) = coalesce(cfg, pkts);
    check_lossless(pkts, &outs, &members);
    outs.len()
}

#[test]
fn coalescing_refuses_what_the_kernel_refuses() {
    type Mutation = (&'static str, fn(&mut Vec<u8>, usize));
    // Each changes the second packet `b` of a pair that coalesces; its checksums are then
    // recomputed. `l4` is the offset of b's L4 header.
    let tcp_and_udp: &[Mutation] = &[
        ("source address", |b, _| {
            let at = if b[0] >> 4 == 6 { 23 } else { 15 };
            b[at] ^= 1;
        }),
        ("destination address", |b, _| {
            let at = if b[0] >> 4 == 6 { 39 } else { 19 };
            b[at] ^= 1;
        }),
        ("source port", |b, l4| b[l4 + 1] ^= 1),
        ("destination port", |b, l4| b[l4 + 3] ^= 1),
        ("IPv4 TTL or IPv6 hop limit", |b, _| {
            let at = if b[0] >> 4 == 6 { 7 } else { 8 };
            b[at] ^= 1;
        }),
        ("IPv4 TOS or IPv6 traffic class (ECN CE)", |b, _| {
            if b[0] >> 4 == 6 {
                b[1] ^= 0x30;
            } else {
                b[1] ^= 3;
            }
        }),
        ("protocol", |b, _| {
            let at = if b[0] >> 4 == 6 { 6 } else { 9 };
            b[at] = if b[at] == 6 { 17 } else { 6 };
        }),
    ];
    let tcp_only: &[Mutation] = &[
        ("sequence gap", |b, l4| {
            b[l4 + 7] = b[l4 + 7].wrapping_add(1)
        }),
        ("sequence overlap", |b, l4| {
            b[l4 + 7] = b[l4 + 7].wrapping_sub(1)
        }),
        ("retransmission (same sequence as the first)", |b, l4| {
            b[l4 + 4..l4 + 8].copy_from_slice(&1000u32.to_be_bytes())
        }),
        ("acknowledgement", |b, l4| b[l4 + 11] ^= 1),
        ("window", |b, l4| b[l4 + 15] ^= 1),
        ("urgent pointer", |b, l4| b[l4 + 19] ^= 1),
        ("reserved bit (AE)", |b, l4| b[l4 + 12] |= 1),
        ("SYN", |b, l4| b[l4 + 13] |= SYN),
        ("FIN", |b, l4| b[l4 + 13] |= FIN),
        ("RST", |b, l4| b[l4 + 13] |= RST),
        ("URG", |b, l4| b[l4 + 13] |= URG),
        ("ECE", |b, l4| b[l4 + 13] |= ECE),
        ("CWR", |b, l4| b[l4 + 13] |= CWR),
        ("no ACK", |b, l4| b[l4 + 13] = PSH),
        ("no flags", |b, l4| b[l4 + 13] = 0),
    ];
    let v4_only: &[Mutation] = &[
        ("IPv4 DF", |b, _| b[6] ^= 0x40),
        ("IPv4 identification repeated", |b, _| b[5] = 7),
        ("IPv4 identification skips one", |b, _| b[5] = 9),
        ("IPv4 fragment (MF)", |b, _| b[6] |= 0x20),
    ];
    let v6_only: &[Mutation] = &[("IPv6 flow label", |b, _| b[3] ^= 1)];
    for (v6, tcp) in [(false, true), (true, true), (false, false), (true, false)] {
        let f = Flow::new(v6, tcp);
        let l4 = f.ip_hlen();
        let (a, b) = pair(&f);
        assert_eq!(
            outputs(GroConfig::ALL, &[a.clone(), b.clone()]),
            1,
            "the pair coalesces"
        );
        let mut list: Vec<Mutation> = tcp_and_udp.to_vec();
        if tcp {
            list.extend_from_slice(tcp_only);
        }
        list.extend_from_slice(if v6 { v6_only } else { v4_only });
        for (name, m) in list {
            let mut b2 = b.clone();
            m(&mut b2, l4);
            fix(&mut b2);
            assert_eq!(
                outputs(GroConfig::ALL, &[a.clone(), b2]),
                2,
                "v6={v6} tcp={tcp}: {name} must not coalesce"
            );
        }
        let refuse = |name: &str, pkts: Vec<Vec<u8>>| {
            assert_eq!(
                outputs(GroConfig::ALL, &pkts),
                pkts.len(),
                "v6={v6} tcp={tcp}: {name} must not coalesce"
            );
        };
        // Checksums are not recomputed for these.
        let mut bad = b.clone();
        bad[l4 + if tcp { 16 } else { 6 }] ^= 1;
        refuse("a wrong L4 checksum", vec![a.clone(), bad]);
        if !v6 {
            let mut bad = b.clone();
            bad[10] ^= 1;
            refuse("a wrong IPv4 header checksum", vec![a.clone(), bad]);
        }
        let mut padded = b.clone();
        padded.push(0);
        refuse(
            "a packet longer than its IP length says",
            vec![a.clone(), padded],
        );
        // Sizes: a longer second packet; an empty one; after a short one.
        let longer = f.packet(8, 1100, ACK, &[1; 101], false);
        refuse(
            "a second packet longer than the first",
            vec![a.clone(), longer],
        );
        let short = f.packet(8, 1100, ACK, &[1; 50], false);
        let after = f.packet(9, 1150, ACK, &[1; 100], false);
        assert_eq!(
            outputs(GroConfig::ALL, &[a.clone(), short, after]),
            2,
            "nothing joins after a short packet"
        );
        // Coalescing of this kind turned off.
        let off = match (tcp, v6) {
            (true, false) => GroConfig {
                tcp4: false,
                ..GroConfig::ALL
            },
            (true, true) => GroConfig {
                tcp6: false,
                ..GroConfig::ALL
            },
            _ => GroConfig {
                udp: false,
                ..GroConfig::ALL
            },
        };
        assert_eq!(outputs(off, &[a.clone(), b.clone()]), 2, "off for its kind");
        assert_eq!(outputs(GroConfig::OFF, &[a.clone(), b.clone()]), 2, "off");
        if tcp {
            let empty = f.packet(8, 1100, ACK, &[], false);
            refuse("an empty segment (a pure ACK)", vec![a.clone(), empty]);
            let psh = f.packet(7, 1000, ACK | PSH, &[0xa5; 100], false);
            refuse("anything after a PSH", vec![psh, b.clone()]);
            let psh_b = f.packet(8, 1100, ACK | PSH, &[0x5a; 100], false);
            let after = f.packet(9, 1200, ACK, &[1; 100], false);
            assert_eq!(
                outputs(GroConfig::ALL, &[a.clone(), psh_b, after]),
                2,
                "a PSH joins, then closes the group"
            );
            let mut with_opts = f.clone();
            with_opts.tcp_opts = vec![1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];
            let (oa, ob) = pair(&with_opts);
            assert_eq!(
                outputs(GroConfig::ALL, &[oa.clone(), ob.clone()]),
                1,
                "same options coalesce"
            );
            let mut ob2 = ob.clone();
            ob2[l4 + 27] ^= 1;
            fix(&mut ob2);
            refuse(
                "a different option byte (a timestamp)",
                vec![oa.clone(), ob2],
            );
            refuse("a different TCP header length", vec![a.clone(), ob]);
            // The two encodings of a zero checksum: the one a sender doesn't make is
            // refused (taking the group apart would change it).
            let mut z = f.packet(8, 1100, ACK, &[0x5a; 100], false);
            force_zero_checksum(&mut z, l4);
            assert!(l4_canonical(&z));
            assert_eq!(outputs(GroConfig::ALL, &[a.clone(), z.clone()]), 1);
            z[l4 + 16] = 0xff;
            z[l4 + 17] = 0xff;
            assert!(l4_ok(&z) && !l4_canonical(&z));
            refuse(
                "a valid but non-canonical checksum (0xffff for 0)",
                vec![a.clone(), z],
            );
        } else if !v6 {
            let mut none = b.clone();
            none[l4 + 6] = 0;
            none[l4 + 7] = 0;
            refuse("a UDP datagram with no checksum", vec![a.clone(), none]);
        }
        if v6 {
            let mut tc = b.clone();
            tc[0] ^= 0x01;
            fix(&mut tc);
            refuse("IPv6 traffic class", vec![a.clone(), tc]);
            let ext = with_extension_header(&b);
            refuse("an IPv6 extension header", vec![a.clone(), ext]);
        } else {
            let mut o = f.clone();
            o.ip_opts = vec![1, 1, 1, 0];
            let (oa, ob) = pair(&o);
            refuse("IPv4 options", vec![oa, ob]);
        }
    }
}

/// Sets the last two payload bytes so that the canonical L4 checksum is zero.
fn force_zero_checksum(p: &mut [u8], l4: usize) {
    let n = p.len();
    p[n - 2] = 0;
    p[n - 1] = 0;
    p[l4 + 16] = 0;
    p[l4 + 17] = 0;
    let ps = {
        let (s, d) = addrs(p);
        pseudo(s, d, 6, n - l4)
    };
    let sum = ones_sum(&[&ps, &p[l4..]]);
    p[n - 2..].copy_from_slice(&(0xffff - sum).to_be_bytes());
    // Now the sum with a zero field folds to 0xffff, so the canonical checksum is 0.
    assert_eq!(ones_sum(&[&ps, &p[l4..]]), 0xffff);
}

/// The IPv6 packet `p` with a hop-by-hop header (8 bytes of padding options) before its
/// L4 header.
fn with_extension_header(p: &[u8]) -> Vec<u8> {
    let mut q = p[..40].to_vec();
    let next = q[6];
    q[6] = 0;
    q.extend_from_slice(&[next, 0, 1, 4, 0, 0, 0, 0]);
    q.extend_from_slice(&p[40..]);
    let plen = (q.len() - 40) as u16;
    q[4..6].copy_from_slice(&plen.to_be_bytes());
    q
}

#[test]
fn limits_and_order() {
    for v6 in [false, true] {
        let f = Flow::new(v6, true);
        let run = |n: usize, size: usize| -> Vec<Vec<u8>> {
            (0..n)
                .map(|i| {
                    f.packet(
                        i as u16,
                        (i * size) as u32,
                        ACK,
                        &vec![i as u8; size],
                        false,
                    )
                })
                .collect()
        };
        assert_eq!(
            outputs(GroConfig::ALL, &run(64, 100)),
            1,
            "64 packets make one"
        );
        assert_eq!(
            outputs(GroConfig::ALL, &run(65, 100)),
            2,
            "at most 64 in one"
        );
        // 47 x 1400 is over 65535 bytes of IP packet: the first holds 46.
        let big = run(47, 1400);
        let (outs, members) = coalesce(GroConfig::ALL, &big);
        assert_eq!(outs.len(), 2);
        assert_eq!(members[0].len(), (65535 - f.hlen()) / 1400);
        assert!(outs[0].len() - VNET_HDR_LEN <= 65535);
        // A packet of the flow that isn't a candidate closes its group: what follows it
        // is never written before it.
        let a1 = f.packet(0, 0, ACK, &[1; 100], false);
        let x = f.packet(1, 100, ACK, &[], false);
        let a2 = f.packet(1, 100, ACK, &[2; 100], false);
        let (_, members) = coalesce(GroConfig::ALL, &[a1.clone(), x, a2.clone()]);
        assert_eq!(members, vec![vec![0], vec![1], vec![2]]);
        // Neither is a packet between the same two addresses that can't be read far
        // enough to know its flow (here an IPv4 fragment, or an IPv6 extension header).
        let frag = if v6 {
            with_extension_header(&a2)
        } else {
            let mut q = a2.clone();
            q[6] |= 0x20;
            fix(&mut q);
            q
        };
        let (_, members) = coalesce(GroConfig::ALL, &[a1.clone(), frag, a2.clone()]);
        assert_eq!(members, vec![vec![0], vec![1], vec![2]]);
        // Two flows interleaved coalesce separately; the outputs are in the order of
        // their first packets.
        let mut g = f.clone();
        g.sport += 1;
        let b1 = g.packet(0, 0, ACK, &[3; 100], false);
        let b2 = g.packet(1, 100, ACK, &[4; 100], false);
        let (_, members) = coalesce(GroConfig::ALL, &[a1, b1, a2, b2]);
        assert_eq!(members, vec![vec![0, 2], vec![1, 3]]);
    }
    // More open flows than the coalescer looks through: still every packet once, in
    // order per flow.
    let mut pkts = Vec::new();
    for round in 0..3u32 {
        for n in 0..100u16 {
            let mut f = Flow::new(false, false);
            f.sport = n;
            pkts.push(f.packet(round as u16, 0, 0, &[n as u8; 64], false));
        }
    }
    let (outs, members) = coalesce(GroConfig::ALL, &pkts);
    check_lossless(&pkts, &outs, &members);
    let mut all = members.concat();
    all.sort_unstable();
    assert_eq!(all, (0..pkts.len()).collect::<Vec<_>>());
}

#[test]
fn a_coalesced_packet_has_the_header_the_kernel_expects() {
    for (v6, tcp) in [(false, true), (true, true), (false, false), (true, false)] {
        let f = Flow::new(v6, tcp);
        let (a, b) = pair(&f);
        let (outs, _) = coalesce(GroConfig::ALL, &[a, b]);
        let h = VnetHdr::parse(&outs[0]).unwrap();
        let gso = match (tcp, v6) {
            (true, false) => k5net_io::Gso::TcpV4,
            (true, true) => k5net_io::Gso::TcpV6,
            _ => k5net_io::Gso::UdpL4,
        };
        assert_eq!(
            h,
            VnetHdr {
                needs_csum: true,
                data_valid: false,
                gso,
                ecn: false,
                hdr_len: f.hlen() as u16,
                gso_size: 100,
                csum_start: f.ip_hlen() as u16,
                csum_offset: if tcp { 16 } else { 6 },
            }
        );
        // The checksum field holds the pseudo-header sum over the whole L4 length.
        let p = &outs[0][VNET_HDR_LEN..];
        let field = f.ip_hlen() + if tcp { 16 } else { 6 };
        let (s, d) = addrs(p);
        let want = ones_sum(&[&pseudo(
            s,
            d,
            if tcp { 6 } else { 17 },
            p.len() - f.ip_hlen(),
        )]);
        assert_eq!(u16::from_be_bytes([p[field], p[field + 1]]), want);
    }
}

#[test]
fn segment_flags_follow_the_kernel() {
    for v6 in [false, true] {
        let f = Flow::new(v6, true);
        let flags = ACK | PSH | FIN | CWR;
        let sup = f.super_packet(1, 5, flags, &[9; 5000], 1000);
        let segs = split_all(&sup, 65535).unwrap();
        assert_eq!(segs.len(), 5);
        let fl: Vec<u8> = segs.iter().map(|s| s[f.ip_hlen() + 13]).collect();
        assert_eq!(fl, vec![ACK | CWR, ACK, ACK, ACK, ACK | PSH | FIN]);
        // The last carries FIN, so it doesn't join; the first carries CWR, so it doesn't
        // either: the middle three coalesce.
        let (_, members) = coalesce(GroConfig::ALL, &segs);
        assert_eq!(members, vec![vec![0], vec![1, 2, 3], vec![4]]);
    }
}

#[test]
fn ipv4_identification_wraps_and_options_are_copied() {
    let mut f = Flow::new(false, true);
    let sup = f.super_packet(0xfffe, 0, ACK, &[1; 400], 100);
    let ids: Vec<u16> = split_all(&sup, 65535)
        .unwrap()
        .iter()
        .map(|s| u16::from_be_bytes([s[4], s[5]]))
        .collect();
    assert_eq!(ids, vec![0xfffe, 0xffff, 0, 1]);
    f.ip_opts = vec![0x94, 4, 0, 0];
    let sup = f.super_packet(3, 0, ACK, &[1; 400], 100);
    let segs = split_all(&sup, 65535).unwrap();
    check_segments(&f, &sup, &segs, 100, 3, 0, ACK, &[1; 400]);
    for s in &segs {
        assert_eq!(s[0], 0x46);
        assert_eq!(&s[20..24], &[0x94, 4, 0, 0]);
    }
}

#[test]
fn split_honours_the_size_limit() {
    for v6 in [false, true] {
        let f = Flow::new(v6, true);
        let payload: Vec<u8> = (0..7000u32).map(|i| i as u8).collect();
        let sup = f.super_packet(1, 77, ACK, &payload, 1400);
        // Room for 500 bytes of payload: TCP is cut shorter than the kernel asked.
        let segs = split_all(&sup, f.hlen() + 500).unwrap();
        assert_eq!(segs.len(), 14);
        check_segments(&f, &sup, &segs, 500, 1, 77, ACK, &payload);
        // A UDP datagram can't be cut.
        let u = Flow::new(v6, false);
        let sup = u.super_packet(1, 0, 0, &payload, 1400);
        assert_eq!(split_all(&sup, u.hlen() + 500), Err(SplitError::TooBig));
        assert_eq!(split_all(&sup, u.hlen() + 1400).unwrap().len(), 5);
        // Neither can a packet that asks for no segmentation.
        let mut plain = vnet(0, 0, 0, 0, 0, 0);
        plain.extend_from_slice(&u.packet(1, 0, 0, &payload[..1000], false));
        assert_eq!(split_all(&plain, 1000), Err(SplitError::TooBig));
        assert_eq!(split_all(&plain, 2000).unwrap().len(), 1);
    }
}

#[test]
fn a_partial_checksum_is_completed_and_a_whole_packet_is_copied() {
    for (v6, tcp) in [(false, true), (true, true), (false, false), (true, false)] {
        let f = Flow::new(v6, tcp);
        let mut rng = Rng::new(3);
        for len in [0usize, 1, 2, 3, 99, 1000] {
            let payload = rng.bytes(len);
            let p = f.packet(5, 9, ACK | PSH, &payload, true);
            let mut b = vnet(1, 0, 0, 0, f.ip_hlen() as u16, if tcp { 16 } else { 6 });
            b.extend_from_slice(&p);
            let hdr = VnetHdr::parse(&b).unwrap();
            let s = Split::new(&hdr, &b[VNET_HDR_LEN..], 65535).unwrap();
            assert!(matches!(s.kind(), SplitKind::Checksum { .. }));
            let segs = split_all(&b, 65535).unwrap();
            assert_eq!(segs.len(), 1);
            assert!(l4_ok(&segs[0]), "v6={v6} tcp={tcp} len={len}");
            let full = f.packet(5, 9, ACK | PSH, &payload, false);
            let mut plain = vnet(0, 0, 0, 0, 0, 0);
            plain.extend_from_slice(&full);
            assert_eq!(split_all(&plain, 65535).unwrap(), vec![full.clone()]);
            // DATA_VALID changes nothing.
            plain[0] = 2;
            assert_eq!(split_all(&plain, 65535).unwrap(), vec![full]);
        }
    }
}

#[test]
fn super_packets_without_needs_csum_are_split_with_full_checksums() {
    // A forwarded GRO packet may come with DATA_VALID or no flag at all.
    for flags in [0u8, 2] {
        let f = Flow::new(false, true);
        let mut b = f.super_packet(1, 0, ACK, &[7; 3000], 1000);
        b[0] = flags;
        b[6..10].fill(0);
        let segs = split_all(&b, 65535).unwrap();
        assert_eq!(segs.len(), 3);
        assert!(segs.iter().all(|s| ip_ok(s) && l4_ok(s)));
    }
}

#[test]
fn split_refuses_what_does_not_match() {
    let t4 = Flow::new(false, true);
    let t6 = Flow::new(true, true);
    let u4 = Flow::new(false, false);
    let pay = [1u8; 3000];
    let err = |mut v: Vec<u8>, pkt: Vec<u8>| {
        v.extend_from_slice(&pkt);
        let hdr = VnetHdr::parse(&v).expect("these headers parse");
        Split::new(&hdr, &v[VNET_HDR_LEN..], 65535).unwrap_err()
    };
    let p6 = t6.packet(0, 0, ACK, &pay, true);
    let p4 = t4.packet(0, 0, ACK, &pay, true);
    let pu = u4.packet(0, 0, 0, &pay, true);
    assert_eq!(
        err(vnet(1, 1, 0, 1000, 40, 16), p6.clone()),
        SplitError::GsoMismatch
    );
    assert_eq!(
        err(vnet(1, 4, 0, 1000, 20, 16), p4.clone()),
        SplitError::GsoMismatch
    );
    assert_eq!(
        err(vnet(1, 5, 0, 1000, 20, 16), p4.clone()),
        SplitError::GsoMismatch
    );
    assert_eq!(
        err(vnet(1, 1, 0, 1000, 20, 6), pu.clone()),
        SplitError::GsoMismatch
    );
    assert_eq!(
        err(vnet(1, 1, 0, 1000, 22, 16), p4.clone()),
        SplitError::ChecksumMismatch
    );
    assert_eq!(
        err(vnet(1, 1, 0, 1000, 20, 18), p4.clone()),
        SplitError::ChecksumMismatch
    );
    assert_eq!(
        err(vnet(1, 5, 0, 1000, 20, 16), pu.clone()),
        SplitError::ChecksumMismatch
    );
    let mut long = p4.clone();
    long.push(0);
    assert_eq!(err(vnet(1, 1, 0, 1000, 20, 16), long), SplitError::Packet);
    assert_eq!(
        err(vnet(1, 1, 0, 1000, 20, 16), vec![0x45; 30]),
        SplitError::Packet
    );
    assert_eq!(
        err(vnet(1, 0, 0, 0, 20, 16), vec![0x45; 37]),
        SplitError::ChecksumRange
    );
    assert_eq!(err(vnet(0, 0, 0, 0, 0, 0), vec![]), SplitError::Empty);
    let hand_made = VnetHdr {
        gso: k5net_io::Gso::TcpV4,
        gso_size: 0,
        ..VnetHdr::NONE
    };
    assert_eq!(
        Split::new(&hand_made, &p4, 65535).unwrap_err(),
        SplitError::ZeroSegment
    );
}

/// The rules of `VnetHdr::parse`, written out again.
fn header_is_valid(flags: u8, gso: u8, size: u16, start: u16, off: u16) -> bool {
    let base = gso & 0x7f;
    let needs = flags & 1 != 0;
    flags & !3 == 0
        && flags != 3
        && matches!(base, 0 | 1 | 4 | 5)
        && (gso & 0x80 == 0 || matches!(base, 1 | 4))
        && (if base == 0 { size == 0 } else { size != 0 })
        && (if needs {
            off.is_multiple_of(2)
        } else {
            start == 0 && off == 0
        })
}

#[test]
fn every_virtio_header_is_judged_and_none_panics() {
    let mut ok = 0;
    for flags in 0..=255u8 {
        for gso in 0..=255u8 {
            for (size, start, off) in [
                (0, 0, 0),
                (1200, 0, 0),
                (1200, 20, 16),
                (0, 20, 16),
                (1200, 20, 17),
                (0, 0, 3),
                (0, 7, 0),
            ] {
                let b = vnet(flags, gso, 54, size, start, off);
                let got = VnetHdr::parse(&b);
                assert_eq!(
                    got.is_ok(),
                    header_is_valid(flags, gso, size, start, off),
                    "flags {flags:#x} gso {gso:#x} size {size} start {start} off {off}: {got:?}"
                );
                if let Ok(h) = got {
                    assert_eq!(h.encode().to_vec(), b);
                    ok += 1;
                }
            }
        }
    }
    assert!(ok > 0);
    assert_eq!(VnetHdr::parse(&[0; 9]), Err(VnetError::Short));
}

#[test]
fn random_bytes_never_make_split_or_coalesce_panic() {
    let mut rng = Rng::new(0xbad_b17e5);
    let f = Flow::new(false, true);
    let base = f.super_packet(1, 0, ACK, &[3; 2000], 500);
    let mut pkts = Vec::new();
    for _ in 0..20_000 {
        let mut b = if rng.chance(2) {
            base.clone()
        } else {
            let n = rng.below(200);
            rng.bytes(n)
        };
        for _ in 0..rng.below(8) {
            if !b.is_empty() {
                let at = rng.below(b.len());
                b[at] = rng.byte();
            }
        }
        if let Ok(hdr) = VnetHdr::parse(&b) {
            let max = 1 + rng.below(3000);
            if let Ok(s) = Split::new(&hdr, &b[VNET_HDR_LEN..], max) {
                let mut out = vec![0u8; 65535];
                for i in 0..s.count() {
                    let n = s.write(&b[VNET_HDR_LEN..], i, &mut out);
                    assert!(n <= max && n == s.seg_len(i));
                }
            }
        }
        pkts.push(b.get(VNET_HDR_LEN..).unwrap_or(&[]).to_vec());
    }
    let (outs, members) = coalesce(GroConfig::ALL, &pkts);
    check_lossless(&pkts, &outs, &members);
}
