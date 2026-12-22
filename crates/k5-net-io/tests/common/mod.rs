//! Helpers shared by the integration tests: a deterministic generator, a checksum written
//! apart from the crate's, and packet builders. Nothing here calls the crate.

#![allow(dead_code)]

/// xorshift64*: reproducible from its seed, nothing more.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.max(1))
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    pub fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
    pub fn byte(&mut self) -> u8 {
        (self.next_u64() >> 40) as u8
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// The ones'-complement sum of the bytes of all `parts` taken as one stream, one byte at
/// a time, folded as it goes. (The crate adds 32-bit words and folds at the end.)
pub fn ones_sum(parts: &[&[u8]]) -> u16 {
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

/// The pseudo-header of an L4 segment of `len` bytes, as bytes.
pub fn pseudo(src: &[u8], dst: &[u8], proto: u8, len: usize) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(src);
    p.extend_from_slice(dst);
    if src.len() == 4 {
        p.extend_from_slice(&[0, proto]);
        p.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        p.extend_from_slice(&(len as u32).to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, proto]);
    }
    p
}

/// (IPv6, IP header length, protocol) read straight from the header.
pub fn ip_info(p: &[u8]) -> (bool, usize, u8) {
    if p[0] >> 4 == 6 {
        (true, 40, p[6])
    } else {
        (false, usize::from(p[0] & 15) * 4, p[9])
    }
}

pub fn addrs(p: &[u8]) -> (&[u8], &[u8]) {
    if p[0] >> 4 == 6 {
        (&p[8..24], &p[24..40])
    } else {
        (&p[12..16], &p[16..20])
    }
}

/// The IPv4 header checksum verifies (true for IPv6, which has none).
pub fn ip_ok(p: &[u8]) -> bool {
    let (v6, hl, _) = ip_info(p);
    v6 || ones_sum(&[&p[..hl]]) == 0xffff
}

/// The TCP or UDP checksum verifies over the pseudo-header.
pub fn l4_ok(p: &[u8]) -> bool {
    let (_, hl, proto) = ip_info(p);
    let (s, d) = addrs(p);
    let l4 = &p[hl..];
    ones_sum(&[&pseudo(s, d, proto, l4.len()), l4]) == 0xffff
}

/// The L4 checksum is the one a sender computes (zero sent as 0xffff for UDP).
pub fn l4_canonical(p: &[u8]) -> bool {
    let (_, hl, proto) = ip_info(p);
    let off = if proto == 6 { 16 } else { 6 };
    let mut q = p.to_vec();
    q[hl + off] = 0;
    q[hl + off + 1] = 0;
    let (s, d) = addrs(&q);
    let mut c = !ones_sum(&[&pseudo(s, d, proto, q.len() - hl), &q[hl..]]);
    if proto == 17 && c == 0 {
        c = 0xffff;
    }
    c.to_be_bytes() == [p[hl + off], p[hl + off + 1]]
}

/// Recomputes every checksum of a packet, canonically.
pub fn fix(p: &mut [u8]) {
    let (v6, hl, proto) = ip_info(p);
    if !v6 {
        p[10] = 0;
        p[11] = 0;
        let c = !ones_sum(&[&p[..hl]]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
    }
    let off = hl + if proto == 6 { 16 } else { 6 };
    p[off] = 0;
    p[off + 1] = 0;
    let (s, d) = addrs(p);
    let ps = pseudo(s, d, proto, p.len() - hl);
    let mut c = !ones_sum(&[&ps, &p[hl..]]);
    if proto == 17 && c == 0 {
        c = 0xffff;
    }
    p[off..off + 2].copy_from_slice(&c.to_be_bytes());
}

pub const ACK: u8 = 0x10;
pub const PSH: u8 = 0x08;
pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const URG: u8 = 0x20;
pub const ECE: u8 = 0x40;
pub const CWR: u8 = 0x80;

/// One flow's fixed fields.
#[derive(Clone, Debug)]
pub struct Flow {
    pub v6: bool,
    pub tcp: bool,
    pub src: Vec<u8>,
    pub dst: Vec<u8>,
    pub sport: u16,
    pub dport: u16,
    /// IPv4 TTL or IPv6 hop limit.
    pub ttl: u8,
    /// IPv4 TOS or IPv6 traffic class.
    pub tos: u8,
    pub flow_label: u32,
    pub df: bool,
    /// IPv4 options (a multiple of 4, at most 40 bytes).
    pub ip_opts: Vec<u8>,
    pub ack: u32,
    pub window: u16,
    pub tcp_opts: Vec<u8>,
}

impl Flow {
    /// A flow between addresses of the benchmarking ranges.
    pub fn new(v6: bool, tcp: bool) -> Flow {
        let (src, dst) = if v6 {
            let mut s = vec![0x20, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            let mut d = s.clone();
            d[15] = 2;
            s[7] = 5;
            d[7] = 5;
            (s, d)
        } else {
            (vec![198, 18, 0, 1], vec![198, 18, 0, 2])
        };
        Flow {
            v6,
            tcp,
            src,
            dst,
            sport: 40000,
            dport: 443,
            ttl: 64,
            tos: 0,
            flow_label: 0,
            df: true,
            ip_opts: Vec::new(),
            ack: 1_000_000,
            window: 512,
            tcp_opts: Vec::new(),
        }
    }

    /// The same, with every field chosen by `rng`.
    pub fn random(rng: &mut Rng, v6: bool, tcp: bool) -> Flow {
        let mut f = Flow::new(v6, tcp);
        let (s, d) = (f.src.len() - 1, f.dst.len() - 2);
        f.src[s] = rng.byte();
        f.dst[d] = rng.byte();
        f.sport = rng.next_u64() as u16;
        f.dport = rng.next_u64() as u16;
        f.ttl = rng.byte().max(1);
        f.tos = rng.byte();
        f.flow_label = (rng.next_u64() as u32) & 0xfffff;
        f.df = rng.chance(2);
        f.ack = rng.next_u64() as u32;
        f.window = rng.next_u64() as u16;
        let n = 4 * rng.below(11);
        f.tcp_opts = rng.bytes(n);
        f
    }

    pub fn ip_hlen(&self) -> usize {
        if self.v6 { 40 } else { 20 + self.ip_opts.len() }
    }

    pub fn l4_hlen(&self) -> usize {
        if self.tcp {
            20 + self.tcp_opts.len()
        } else {
            8
        }
    }

    pub fn hlen(&self) -> usize {
        self.ip_hlen() + self.l4_hlen()
    }

    /// A packet of this flow. `partial`: the L4 checksum holds only the pseudo-header sum
    /// (as the kernel hands it over with NEEDS_CSUM); otherwise every checksum is full.
    pub fn packet(&self, id: u16, seq: u32, flags: u8, payload: &[u8], partial: bool) -> Vec<u8> {
        let ip_hlen = self.ip_hlen();
        let l4_len = self.l4_hlen() + payload.len();
        let mut p = vec![0u8; ip_hlen];
        if self.v6 {
            let w = (6u32 << 28) | (u32::from(self.tos) << 20) | self.flow_label;
            p[..4].copy_from_slice(&w.to_be_bytes());
            p[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
            p[6] = if self.tcp { 6 } else { 17 };
            p[7] = self.ttl;
            p[8..24].copy_from_slice(&self.src);
            p[24..40].copy_from_slice(&self.dst);
        } else {
            p[0] = 0x40 | (ip_hlen / 4) as u8;
            p[1] = self.tos;
            p[2..4].copy_from_slice(&((ip_hlen + l4_len) as u16).to_be_bytes());
            p[4..6].copy_from_slice(&id.to_be_bytes());
            p[6] = if self.df { 0x40 } else { 0 };
            p[8] = self.ttl;
            p[9] = if self.tcp { 6 } else { 17 };
            p[12..16].copy_from_slice(&self.src);
            p[16..20].copy_from_slice(&self.dst);
            p[20..].copy_from_slice(&self.ip_opts);
        }
        let l4 = p.len();
        if self.tcp {
            let hl = self.l4_hlen();
            let mut t = vec![0u8; hl];
            t[0..2].copy_from_slice(&self.sport.to_be_bytes());
            t[2..4].copy_from_slice(&self.dport.to_be_bytes());
            t[4..8].copy_from_slice(&seq.to_be_bytes());
            t[8..12].copy_from_slice(&self.ack.to_be_bytes());
            t[12] = ((hl / 4) as u8) << 4;
            t[13] = flags;
            t[14..16].copy_from_slice(&self.window.to_be_bytes());
            t[20..].copy_from_slice(&self.tcp_opts);
            p.extend_from_slice(&t);
        } else {
            p.extend_from_slice(&self.sport.to_be_bytes());
            p.extend_from_slice(&self.dport.to_be_bytes());
            p.extend_from_slice(&(l4_len as u16).to_be_bytes());
            p.extend_from_slice(&[0, 0]);
        }
        p.extend_from_slice(payload);
        fix(&mut p);
        if partial {
            let off = l4 + if self.tcp { 16 } else { 6 };
            let ps = pseudo(&self.src, &self.dst, p[if self.v6 { 6 } else { 9 }], l4_len);
            let c = ones_sum(&[&ps]);
            p[off..off + 2].copy_from_slice(&c.to_be_bytes());
        }
        p
    }

    /// A super-packet as the kernel hands it to a TUN reader: the virtio header
    /// (NEEDS_CSUM, the segmentation type, `gso_size`, the checksum's place), then the
    /// packet with a partial L4 checksum.
    pub fn super_packet(
        &self,
        id: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
        gso_size: u16,
    ) -> Vec<u8> {
        let gso_type: u8 = match (self.tcp, self.v6) {
            (true, false) => 1,
            (true, true) => 4,
            (false, _) => 5,
        };
        let mut v = vnet(
            1,
            gso_type,
            self.hlen() as u16,
            gso_size,
            self.ip_hlen() as u16,
            if self.tcp { 16 } else { 6 },
        );
        v.extend_from_slice(&self.packet(id, seq, flags, payload, true));
        v
    }
}

/// A virtio header's 10 bytes (host order).
pub fn vnet(
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
) -> Vec<u8> {
    let mut v = vec![flags, gso_type];
    for x in [hdr_len, gso_size, csum_start, csum_offset] {
        v.extend_from_slice(&x.to_ne_bytes());
    }
    v
}
