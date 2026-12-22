//! Coalescing (GRO): joining received inner packets of one flow into one TCP or UDP
//! super-packet, written to the TUN with one system call, which the kernel takes apart
//! again or delivers whole.
//!
//! Joining two packets that should not be joined corrupts a TCP stream, so the rules are
//! the kernel's, made stricter wherever there was a doubt. A packet that fails any rule is
//! written as it is, on its own, with a zero virtio header, and the kernel checks it.
//!
//! # When a packet may start or join a group (a "candidate")
//!
//! - It parses as IPv4 with no options, or IPv6 with no extension header, carrying TCP
//!   or UDP, with exact lengths and not a fragment.
//! - Its IPv4 header checksum and its TCP or UDP checksum are not just valid but exactly
//!   the value a sender computes (so no packet's bytes change when the group is taken
//!   apart again). A UDP datagram over IPv4 with no checksum (zero) is never a candidate.
//! - It has payload. A TCP segment's flags are exactly ACK, or ACK and PSH.
//! - Coalescing is on for its protocol and IP version (see [`GroConfig`]: it follows the
//!   offloads the TUN accepted).
//!
//! # When a candidate joins the open group of its flow (same addresses, protocol, ports)
//!
//! Each line is a rule of the kernel's GRO (`inet_gro_receive`, `ipv6_gro_receive`,
//! `tcp_gro_receive`, `udp_gro_receive_segment`) unless it says "stricter".
//!
//! - IPv4: the same TOS byte (ECN bits included), the same TTL, the same flags and
//!   fragment field (so the same DF), and an identification one more than the last
//!   packet's (stricter: the kernel also accepts a fixed identification with DF).
//! - IPv6: the same first four bytes (version, traffic class, flow label) and the same
//!   hop limit.
//! - TCP: the same header length and the same bytes from the acknowledgement number on,
//!   except the flags and the checksum: acknowledgement, data offset and reserved bits,
//!   window (stricter), urgent pointer and every option byte; and a sequence number that
//!   follows the group's last byte exactly (no gap, no overlap, no retransmission).
//! - Payload no longer than the group's first packet's, which sets the segment size.
//! - The group is still open: it is closed by a packet shorter than the segment size, by
//!   a TCP segment with PSH (each joins, then closes it), at 64 packets, and at 65535 bytes
//!   of IP packet.
//! - **Order:** a packet of the same flow that is not a candidate, or that is refused,
//!   closes the flow's group first, so no packet of a flow is ever written before one that
//!   arrived ahead of it. A packet that can't be parsed far enough to know its flow closes
//!   every open group between its two addresses.
//!
//! # What the coalesced packet is
//!
//! The first packet's headers with the total length (IPv4, with a fresh header checksum),
//! the payload length (IPv6) or the UDP length set for the whole, PSH set if the last
//! packet had it, and the L4 checksum field holding the pseudo-header sum (a partial
//! checksum), followed by every packet's payload in order. Its virtio header has
//! `NEEDS_CSUM`, the segmentation type, the segment size and the checksum's position.
//! `DATA_VALID` is never set: a packet written whole carries a zero virtio header and the
//! kernel verifies it.

use std::io::IoSlice;

use crate::csum;
use crate::ip::{self, ACK, PSH, TCP, UDP};
use crate::vnet::{Gso, VNET_HDR_LEN, VnetHdr};

/// The most packets one coalesced packet holds (the kernel's `UDP_GRO_CNT_MAX`; also used
/// for TCP).
pub const MAX_SEGMENTS: usize = 64;
/// The longest coalesced IP packet.
pub const MAX_LEN: usize = 65535;
/// The most parts one output has: its virtio header, its headers, and one payload for each
/// packet in it.
pub const MAX_PARTS: usize = 2 + MAX_SEGMENTS;
/// The longest header a coalesced packet has: IPv6 and the longest TCP header.
const HDR_MAX: usize = 40 + 60;
/// The open groups looked through for each packet; the oldest is closed beyond this.
const OPEN_MAX: usize = 64;
const NONE: u32 = u32::MAX;
const ZERO_VNET: [u8; VNET_HDR_LEN] = [0; VNET_HDR_LEN];

/// A list of packets, by index. An empty packet stands for one that was dropped: it is
/// skipped and makes no output.
pub trait Packets {
    /// How many there are.
    fn count(&self) -> usize;
    /// Packet `i`.
    fn packet(&self, i: usize) -> &[u8];
}

impl<T: AsRef<[u8]>> Packets for [T] {
    fn count(&self) -> usize {
        self.len()
    }
    fn packet(&self, i: usize) -> &[u8] {
        self[i].as_ref()
    }
}

impl<T: AsRef<[u8]>> Packets for Vec<T> {
    fn count(&self) -> usize {
        self.len()
    }
    fn packet(&self, i: usize) -> &[u8] {
        self[i].as_ref()
    }
}

/// Which packets may be coalesced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroConfig {
    /// TCP over IPv4 (needs the TUN to have accepted CSUM and TSO4).
    pub tcp4: bool,
    /// TCP over IPv6 (CSUM and TSO6).
    pub tcp6: bool,
    /// UDP over either (CSUM, USO4 and USO6, which the kernel accepts only together).
    pub udp: bool,
}

impl GroConfig {
    /// Nothing is coalesced: every packet is written on its own.
    pub const OFF: GroConfig = GroConfig {
        tcp4: false,
        tcp6: false,
        udp: false,
    };
    /// Everything that may be.
    pub const ALL: GroConfig = GroConfig {
        tcp4: true,
        tcp6: true,
        udp: true,
    };
}

/// Counters, since the coalescer was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroStats {
    /// Packets looked at (not counting empty ones).
    pub packets: u64,
    /// Packets that joined a group started by another.
    pub joined: u64,
    /// Coalesced packets made (groups of two or more).
    pub groups: u64,
    /// Packets that were not candidates.
    pub not_candidates: u64,
    /// Of those, packets whose checksum was wrong or not the one a sender computes.
    pub checksum: u64,
    /// Candidates refused by the open group of their flow.
    pub refused: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    v6: bool,
    proto: u8,
    addrs: [u8; 32],
    ports: [u8; 4],
}

#[derive(Clone, Copy)]
struct Cand {
    key: Key,
    l4_hlen: usize,
    plen: usize,
    flags: u8,
    seq: u32,
    id: u16,
}

enum Class {
    Candidate(Cand),
    /// Not a candidate; closes the open group of this flow.
    Flow(Key),
    /// Not a candidate; closes every open group between these addresses.
    Hosts(bool, [u8; 32]),
    /// Not a candidate and not IP we can read; closes nothing.
    Opaque,
}

#[derive(Clone, Copy)]
struct Group {
    head: u32,
    tail: u32,
    count: u32,
    gso_size: usize,
    len: usize,
    key: Key,
    l4_hlen: usize,
    next_seq: u32,
    next_id: u16,
    psh: bool,
    hdr_at: usize,
    vnet: [u8; VNET_HDR_LEN],
}

/// Plans coalesced writes for a list of packets. Made once per lane with a capacity; it
/// allocates nothing after that.
pub struct Coalescer {
    cfg: GroConfig,
    cap: usize,
    start: usize,
    next: Vec<u32>,
    groups: Vec<Group>,
    open: Vec<u32>,
    hdrs: Vec<u8>,
    stats: GroStats,
}

impl Coalescer {
    /// A coalescer that plans up to `cap` packets at a time (at least one).
    pub fn new(cfg: GroConfig, cap: usize) -> Coalescer {
        let cap = cap.max(1);
        Coalescer {
            cfg,
            cap,
            start: 0,
            next: Vec::with_capacity(cap),
            groups: Vec::with_capacity(cap),
            open: Vec::with_capacity(OPEN_MAX),
            hdrs: Vec::with_capacity((cap / 2 + 1) * HDR_MAX),
            stats: GroStats::default(),
        }
    }

    /// What may be coalesced.
    pub fn config(&self) -> GroConfig {
        self.cfg
    }

    /// Changes what may be coalesced, from the next plan on.
    pub fn set_config(&mut self, cfg: GroConfig) {
        self.cfg = cfg;
    }

    /// The counters.
    pub fn stats(&self) -> GroStats {
        self.stats
    }

    /// Plans packets `start..` of `pkts`, at most the capacity of them, and returns how
    /// many it took. The outputs are then [`outputs`](Coalescer::outputs) in the order
    /// they are to be written: the order of each output's first packet.
    pub fn plan<P: Packets + ?Sized>(&mut self, pkts: &P, start: usize) -> usize {
        let end = pkts.count().min(start.saturating_add(self.cap));
        let taken = end.saturating_sub(start);
        self.start = start;
        self.groups.clear();
        self.open.clear();
        self.hdrs.clear();
        self.next.clear();
        self.next.resize(taken, NONE);
        for i in start..end {
            let p = pkts.packet(i);
            if p.is_empty() {
                continue;
            }
            self.stats.packets += 1;
            match self.classify(p) {
                Class::Candidate(c) => {
                    if let Some(at) = self
                        .open
                        .iter()
                        .position(|g| self.groups[*g as usize].key == c.key)
                    {
                        let g = self.open[at] as usize;
                        if self.fits(pkts, g, &c, p) {
                            self.join(g, at, i, &c);
                            continue;
                        }
                        self.stats.refused += 1;
                        self.open.swap_remove(at);
                    }
                    self.begin(i, p.len(), Some(c));
                }
                other => {
                    self.stats.not_candidates += 1;
                    match other {
                        Class::Flow(k) => {
                            let groups = &self.groups;
                            self.open.retain(|g| groups[*g as usize].key != k);
                        }
                        Class::Hosts(v6, addrs) => {
                            let groups = &self.groups;
                            self.open.retain(|g| {
                                let k = &groups[*g as usize].key;
                                k.v6 != v6 || k.addrs != addrs
                            });
                        }
                        Class::Opaque | Class::Candidate(_) => {}
                    }
                    self.begin(i, p.len(), None);
                }
            }
        }
        self.finish(pkts);
        taken
    }

    /// How many outputs the last plan made.
    pub fn outputs(&self) -> usize {
        self.groups.len()
    }

    /// How many packets output `k` holds.
    pub fn output_packets(&self, k: usize) -> usize {
        self.groups[k].count as usize
    }

    /// The indices of the packets in output `k`, in order.
    pub fn members(&self, k: usize) -> impl Iterator<Item = usize> + '_ {
        let mut at = self.groups[k].head;
        std::iter::from_fn(move || {
            if at == NONE {
                return None;
            }
            let i = at as usize;
            at = self.next[i - self.start];
            Some(i)
        })
    }

    /// The virtio header of output `k`.
    pub fn vnet(&self, k: usize) -> [u8; VNET_HDR_LEN] {
        self.groups[k].vnet
    }

    /// Fills `out` with the parts of output `k`, to be written with one `writev`, and
    /// returns how many there are. `pkts` must be the list the plan was made from.
    ///
    /// # Panics
    ///
    /// If `out` has fewer than [`MAX_PARTS`] places.
    pub fn parts<'a, P: Packets + ?Sized>(
        &'a self,
        k: usize,
        pkts: &'a P,
        out: &mut [IoSlice<'a>],
    ) -> usize {
        assert!(out.len() >= MAX_PARTS, "room for {MAX_PARTS} parts");
        let g = &self.groups[k];
        out[0] = IoSlice::new(&g.vnet);
        if g.count == 1 {
            out[1] = IoSlice::new(pkts.packet(g.head as usize));
            return 2;
        }
        let hl = self.hl(g);
        out[1] = IoSlice::new(&self.hdrs[g.hdr_at..g.hdr_at + hl]);
        let mut n = 2;
        for i in self.members(k) {
            out[n] = IoSlice::new(&pkts.packet(i)[hl..]);
            n += 1;
        }
        n
    }

    /// Output `k` as one byte string, virtio header first (for tests and fuzzing; the
    /// write path uses [`parts`](Coalescer::parts)).
    pub fn output_bytes<P: Packets + ?Sized>(&self, k: usize, pkts: &P, out: &mut Vec<u8>) {
        let mut parts = [IoSlice::new(&[]); MAX_PARTS];
        let n = self.parts(k, pkts, &mut parts);
        out.clear();
        for p in &parts[..n] {
            out.extend_from_slice(p);
        }
    }

    /// Turns off coalescing of the kind output `k` is (after the kernel refused it).
    pub fn disable_kind_of(&mut self, k: usize) {
        let g = &self.groups[k];
        match (g.key.proto, g.key.v6) {
            (TCP, false) => self.cfg.tcp4 = false,
            (TCP, true) => self.cfg.tcp6 = false,
            _ => self.cfg.udp = false,
        }
    }

    /// The zero virtio header of a packet written on its own.
    pub fn plain_vnet() -> &'static [u8; VNET_HDR_LEN] {
        &ZERO_VNET
    }

    fn hl(&self, g: &Group) -> usize {
        (if g.key.v6 { 40 } else { 20 }) + g.l4_hlen
    }

    fn classify(&mut self, p: &[u8]) -> Class {
        let h = match ip::parse_l4(p) {
            Ok(h) => h,
            Err(_) => return loose(p),
        };
        let (src, dst) = h.addrs(p);
        let mut key = Key {
            v6: h.v6,
            proto: h.proto,
            addrs: [0; 32],
            ports: [0; 4],
        };
        key.addrs[..src.len()].copy_from_slice(src);
        key.addrs[16..16 + dst.len()].copy_from_slice(dst);
        key.ports.copy_from_slice(&p[h.ip_hlen..h.ip_hlen + 4]);
        let on = match (h.proto, h.v6) {
            (TCP, false) => self.cfg.tcp4,
            (TCP, true) => self.cfg.tcp6,
            _ => self.cfg.udp,
        };
        let plen = p.len() - h.hlen();
        if !on || (!h.v6 && h.ip_hlen != 20) || plen == 0 {
            return Class::Flow(key);
        }
        let l4 = &p[h.ip_hlen..];
        let flags = if h.proto == TCP { l4[13] } else { 0 };
        if h.proto == TCP && flags != ACK && flags != ACK | PSH {
            return Class::Flow(key);
        }
        if h.proto == UDP && !h.v6 && l4[6..8] == [0, 0] {
            return Class::Flow(key);
        }
        if (!h.v6 && !ipv4_canonical(p)) || !l4_canonical(p, &h) {
            self.stats.checksum += 1;
            return Class::Flow(key);
        }
        Class::Candidate(Cand {
            key,
            l4_hlen: h.l4_hlen,
            plen,
            flags,
            seq: if h.proto == TCP {
                u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]])
            } else {
                0
            },
            id: u16::from_be_bytes([p[4], p[5]]),
        })
    }

    fn fits<P: Packets + ?Sized>(&self, pkts: &P, g: usize, c: &Cand, p: &[u8]) -> bool {
        let g = &self.groups[g];
        if g.count as usize >= MAX_SEGMENTS
            || c.plen > g.gso_size
            || g.len + c.plen > MAX_LEN
            || c.l4_hlen != g.l4_hlen
        {
            return false;
        }
        let h = pkts.packet(g.head as usize);
        let ip_hlen = if g.key.v6 {
            if p[..4] != h[..4] || p[7] != h[7] {
                return false;
            }
            40
        } else {
            if p[1] != h[1] || p[8] != h[8] || p[6..8] != h[6..8] || c.id != g.next_id {
                return false;
            }
            20
        };
        if g.key.proto == TCP {
            let (ht, pt) = (
                &h[ip_hlen..ip_hlen + g.l4_hlen],
                &p[ip_hlen..ip_hlen + c.l4_hlen],
            );
            // Acknowledgement and data offset/reserved byte; window; urgent pointer and
            // options. The flags (byte 13) are a candidate's, the checksum is the packet's.
            if ht[8..13] != pt[8..13] || ht[14..16] != pt[14..16] || ht[18..] != pt[18..] {
                return false;
            }
            if c.seq != g.next_seq {
                return false;
            }
        }
        true
    }

    fn begin(&mut self, i: usize, len: usize, c: Option<Cand>) {
        let gi = self.groups.len() as u32;
        let (key, l4_hlen, gso_size, next_seq, next_id, psh, open) = match c {
            Some(c) => (
                c.key,
                c.l4_hlen,
                c.plen,
                c.seq.wrapping_add(c.plen as u32),
                c.id.wrapping_add(1),
                c.flags & PSH != 0,
                c.flags & PSH == 0,
            ),
            None => (
                Key {
                    v6: false,
                    proto: 0,
                    addrs: [0; 32],
                    ports: [0; 4],
                },
                0,
                0,
                0,
                0,
                false,
                false,
            ),
        };
        self.groups.push(Group {
            head: i as u32,
            tail: i as u32,
            count: 1,
            gso_size,
            len,
            key,
            l4_hlen,
            next_seq,
            next_id,
            psh,
            hdr_at: 0,
            vnet: ZERO_VNET,
        });
        if open {
            if self.open.len() == OPEN_MAX {
                self.open.remove(0);
            }
            self.open.push(gi);
        }
    }

    fn join(&mut self, g: usize, at: usize, i: usize, c: &Cand) {
        let start = self.start;
        let grp = &mut self.groups[g];
        self.next[grp.tail as usize - start] = i as u32;
        grp.tail = i as u32;
        grp.count += 1;
        grp.len += c.plen;
        grp.next_seq = grp.next_seq.wrapping_add(c.plen as u32);
        grp.next_id = grp.next_id.wrapping_add(1);
        self.stats.joined += 1;
        if c.plen < grp.gso_size || c.flags & PSH != 0 {
            grp.psh |= c.flags & PSH != 0;
            self.open.swap_remove(at);
        }
    }

    fn finish<P: Packets + ?Sized>(&mut self, pkts: &P) {
        for k in 0..self.groups.len() {
            let g = self.groups[k];
            if g.count < 2 {
                continue;
            }
            self.stats.groups += 1;
            let hl = self.hl(&g);
            let ip_hlen = hl - g.l4_hlen;
            let at = self.hdrs.len();
            self.hdrs
                .extend_from_slice(&pkts.packet(g.head as usize)[..hl]);
            let b = &mut self.hdrs[at..at + hl];
            if g.key.v6 {
                b[4..6].copy_from_slice(&((g.len - 40) as u16).to_be_bytes());
            } else {
                b[2..4].copy_from_slice(&(g.len as u16).to_be_bytes());
                b[10..12].fill(0);
                let c = csum::finish(csum::add(0, &b[..20]));
                b[10..12].copy_from_slice(&c.to_be_bytes());
            }
            let l4_len = g.len - ip_hlen;
            let (src, dst) = if g.key.v6 {
                (8..24, 24..40)
            } else {
                (12..16, 16..20)
            };
            let partial = csum::fold(csum::pseudo(&b[src], &b[dst], g.key.proto, l4_len));
            let (gso, field) = if g.key.proto == TCP {
                if g.psh {
                    b[ip_hlen + 13] |= PSH;
                }
                (if g.key.v6 { Gso::TcpV6 } else { Gso::TcpV4 }, 16)
            } else {
                b[ip_hlen + 4..ip_hlen + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
                (Gso::UdpL4, 6)
            };
            b[ip_hlen + field..ip_hlen + field + 2].copy_from_slice(&partial.to_be_bytes());
            let v = VnetHdr {
                needs_csum: true,
                data_valid: false,
                gso,
                ecn: false,
                hdr_len: hl as u16,
                gso_size: g.gso_size as u16,
                csum_start: ip_hlen as u16,
                csum_offset: field as u16,
            };
            let grp = &mut self.groups[k];
            grp.hdr_at = at;
            grp.vnet = v.encode();
        }
    }
}

/// A packet that `ip::parse_l4` refused: which open groups must it close?
fn loose(p: &[u8]) -> Class {
    let mut addrs = [0u8; 32];
    match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => {
            addrs[..4].copy_from_slice(&p[12..16]);
            addrs[16..20].copy_from_slice(&p[16..20]);
            Class::Hosts(false, addrs)
        }
        Some(6) if p.len() >= 40 => {
            addrs[..16].copy_from_slice(&p[8..24]);
            addrs[16..].copy_from_slice(&p[24..40]);
            Class::Hosts(true, addrs)
        }
        _ => Class::Opaque,
    }
}

/// The IPv4 header checksum is the one a sender computes.
fn ipv4_canonical(p: &[u8]) -> bool {
    let c = csum::finish(csum::add(csum::add(0, &p[..10]), &p[12..20]));
    c.to_be_bytes() == [p[10], p[11]]
}

/// The TCP or UDP checksum is the one a sender computes (zero sent as 0xffff for UDP).
fn l4_canonical(p: &[u8], h: &ip::Hdrs) -> bool {
    let l4 = &p[h.ip_hlen..];
    let off = if h.proto == TCP { 16 } else { 6 };
    let (src, dst) = h.addrs(p);
    let sum = csum::pseudo(src, dst, h.proto, l4.len())
        + csum::add(0, &l4[..off])
        + csum::add(0, &l4[off + 2..]);
    let mut c = csum::finish(sum);
    if h.proto == UDP && c == 0 {
        c = 0xffff;
    }
    c.to_be_bytes() == [l4[off], l4[off + 1]]
}
