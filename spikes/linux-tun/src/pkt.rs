//! Packet building and parsing for the probes: IPv4, IPv6, TCP, UDP, and the
//! virtio-net header that IFF_VNET_HDR puts before every TUN packet.

/// struct virtio_net_hdr (no num_buffers): 10 bytes, native endian (the TUN
/// default; we never call TUNSETVNETLE/BE).
pub const VNET_LEN: usize = 10;
pub const VNET_F_NEEDS_CSUM: u8 = 1;
pub const GSO_TCPV4: u8 = 1;
pub const GSO_TCPV6: u8 = 4;
pub const GSO_UDP_L4: u8 = 5;

pub const TCP_SYN: u8 = 0x02;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Vnet {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl Vnet {
    pub fn parse(b: &[u8]) -> Vnet {
        let u = |i: usize| u16::from_ne_bytes([b[i], b[i + 1]]);
        Vnet {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u(2),
            gso_size: u(4),
            csum_start: u(6),
            csum_offset: u(8),
        }
    }
    pub fn bytes(&self) -> [u8; VNET_LEN] {
        let mut b = [0u8; VNET_LEN];
        b[0] = self.flags;
        b[1] = self.gso_type;
        b[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        b[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        b[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        b[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
        b
    }
}

pub fn gso_name(t: u8) -> String {
    let base = match t & 0x7f {
        0 => "NONE".to_string(),
        1 => "TCPV4".to_string(),
        3 => "UDP".to_string(),
        4 => "TCPV6".to_string(),
        5 => "UDP_L4".to_string(),
        x => format!("?{x}"),
    };
    if t & 0x80 != 0 {
        format!("{base}|ECN")
    } else {
        base
    }
}

/// Ones'-complement sum of big-endian 16-bit words (odd byte padded).
pub fn sum16(data: &[u8]) -> u64 {
    let mut acc = 0u64;
    let mut it = data.chunks_exact(2);
    for c in &mut it {
        acc += u16::from_be_bytes([c[0], c[1]]) as u64;
    }
    if let [last] = it.remainder() {
        acc += (*last as u64) << 8;
    }
    acc
}

pub fn fold(mut s: u64) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// The IPv4 or IPv6 pseudo-header sum for an L4 segment of `len` bytes.
pub fn pseudo(src: &[u8], dst: &[u8], proto: u8, len: usize) -> u64 {
    let len = len as u64;
    sum16(src) + sum16(dst) + proto as u64 + (len >> 16) + (len & 0xffff)
}

/// An IPv4 (20 bytes, DF, checksummed) or IPv6 (40 bytes) header.
pub fn ip_hdr(src: &[u8], dst: &[u8], proto: u8, l4len: usize) -> Vec<u8> {
    if src.len() == 4 {
        let mut h = vec![0u8; 20];
        h[0] = 0x45;
        h[2..4].copy_from_slice(&((20 + l4len) as u16).to_be_bytes());
        h[6] = 0x40;
        h[8] = 64;
        h[9] = proto;
        h[12..16].copy_from_slice(src);
        h[16..20].copy_from_slice(dst);
        let c = !fold(sum16(&h));
        h[10..12].copy_from_slice(&c.to_be_bytes());
        h
    } else {
        let mut h = vec![0u8; 40];
        h[0] = 0x60;
        h[4..6].copy_from_slice(&(l4len as u16).to_be_bytes());
        h[6] = proto;
        h[7] = 64;
        h[8..24].copy_from_slice(src);
        h[24..40].copy_from_slice(dst);
        h
    }
}

/// A TCP segment. `partial`: leave only the pseudo-header sum in the checksum
/// field (for VIRTIO_NET_HDR_F_NEEDS_CSUM); otherwise a full checksum.
#[allow(clippy::too_many_arguments)]
pub fn tcp_seg(
    src: &[u8],
    dst: &[u8],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    win: u16,
    opts: &[u8],
    payload: &[u8],
    partial: bool,
) -> Vec<u8> {
    let hl = 20 + opts.len();
    assert!(hl % 4 == 0, "TCP options must pad to 4 bytes");
    let mut t = vec![0u8; hl];
    t.extend_from_slice(payload);
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = ((hl / 4) as u8) << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&win.to_be_bytes());
    t[20..hl].copy_from_slice(opts);
    let ps = pseudo(src, dst, 6, t.len());
    let c = if partial {
        fold(ps)
    } else {
        !fold(ps + sum16(&t))
    };
    t[16..18].copy_from_slice(&c.to_be_bytes());
    t
}

/// A UDP datagram; `partial` as for `tcp_seg`.
pub fn udp_dgram(
    src: &[u8],
    dst: &[u8],
    sport: u16,
    dport: u16,
    payload: &[u8],
    partial: bool,
) -> Vec<u8> {
    let len = 8 + payload.len();
    let mut u = vec![0u8; 8];
    u.extend_from_slice(payload);
    u[0..2].copy_from_slice(&sport.to_be_bytes());
    u[2..4].copy_from_slice(&dport.to_be_bytes());
    u[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    let ps = pseudo(src, dst, 17, len);
    let mut c = if partial {
        fold(ps)
    } else {
        !fold(ps + sum16(&u))
    };
    if !partial && c == 0 {
        c = 0xffff;
    }
    u[6..8].copy_from_slice(&c.to_be_bytes());
    u
}

#[allow(dead_code)]
pub struct Ip<'a> {
    pub proto: u8,
    pub src: &'a [u8],
    pub dst: &'a [u8],
    /// Offset of the L4 header.
    pub l4: usize,
}

pub fn parse_ip(p: &[u8]) -> Option<Ip<'_>> {
    match p.first()? >> 4 {
        4 if p.len() >= 20 => {
            let ihl = (p[0] & 15) as usize * 4;
            Some(Ip {
                proto: p[9],
                src: &p[12..16],
                dst: &p[16..20],
                l4: ihl,
            })
        }
        6 if p.len() >= 40 => Some(Ip {
            proto: p[6],
            src: &p[8..24],
            dst: &p[24..40],
            l4: 40,
        }),
        _ => None,
    }
}

pub struct Tcp {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub flags: u8,
    pub hlen: usize,
    pub mss: Option<u16>,
}

pub fn parse_tcp(t: &[u8]) -> Option<Tcp> {
    if t.len() < 20 {
        return None;
    }
    let hl = (t[12] >> 4) as usize * 4;
    if hl < 20 || t.len() < hl {
        return None;
    }
    let mut mss = None;
    let mut i = 20;
    while i < hl {
        match t[i] {
            0 => break,
            1 => i += 1,
            k => {
                if i + 1 >= hl {
                    break;
                }
                let l = t[i + 1] as usize;
                if l < 2 || i + l > hl {
                    break;
                }
                if k == 2 && l == 4 {
                    mss = Some(u16::from_be_bytes([t[i + 2], t[i + 3]]));
                }
                i += l;
            }
        }
    }
    Some(Tcp {
        sport: u16::from_be_bytes([t[0], t[1]]),
        dport: u16::from_be_bytes([t[2], t[3]]),
        seq: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        flags: t[13],
        hlen: hl,
        mss,
    })
}

/// (sport, dport) of a UDP header.
pub fn udp_ports(u: &[u8]) -> Option<(u16, u16)> {
    if u.len() < 8 {
        return None;
    }
    Some((
        u16::from_be_bytes([u[0], u[1]]),
        u16::from_be_bytes([u[2], u[3]]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_header_checksum_known_answer() {
        // RFC 1071-style example header (Wikipedia IPv4 checksum example).
        let h = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(!fold(sum16(&h)), 0xb861);
    }

    #[test]
    fn full_checksums_verify_to_zero() {
        let s4 = [10, 0, 0, 2];
        let d4 = [10, 0, 0, 1];
        let u = udp_dgram(&s4, &d4, 1, 2, b"hello, odd", false);
        assert_eq!(fold(pseudo(&s4, &d4, 17, u.len()) + sum16(&u)), 0xffff);
        let s6 = [0x20, 0x01, 0, 0x02, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 2];
        let d6 = [0x20, 0x01, 0, 0x02, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1];
        let t = tcp_seg(
            &s6,
            &d6,
            3,
            4,
            5,
            6,
            TCP_ACK,
            7,
            &[1, 1, 1, 1],
            b"xyz",
            false,
        );
        assert_eq!(fold(pseudo(&s6, &d6, 6, t.len()) + sum16(&t)), 0xffff);
        let ip = ip_hdr(&s4, &d4, 6, 100);
        assert_eq!(fold(sum16(&ip)), 0xffff);
    }

    #[test]
    fn vnet_round_trip_and_tcp_parse() {
        let v = Vnet {
            flags: 1,
            gso_type: 5,
            hdr_len: 28,
            gso_size: 1200,
            csum_start: 20,
            csum_offset: 6,
        };
        assert_eq!(Vnet::parse(&v.bytes()), v);
        let opts = [2, 4, 0x05, 0x64, 1, 3, 3, 7];
        let t = tcp_seg(
            &[1, 2, 3, 4],
            &[5, 6, 7, 8],
            80,
            81,
            9,
            10,
            TCP_SYN,
            1,
            &opts,
            &[],
            false,
        );
        let p = parse_tcp(&t).unwrap();
        assert_eq!(
            (p.sport, p.dport, p.seq, p.flags, p.hlen, p.mss),
            (80, 81, 9, TCP_SYN, 28, Some(1380))
        );
    }
}
