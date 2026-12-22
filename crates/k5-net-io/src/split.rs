//! Splitting what the TUN hands over into packets of at most a given size: segmentation
//! of TSO and USO super-packets, as the kernel's own GSO does it, and completion of a
//! checksum left partial.
//!
//! A [`Split`] is made once per packet read from the TUN; segment `i` is then written
//! wherever the caller wants it with [`Split::write`]. Nothing is allocated.
//!
//! # What a segment of a TCP super-packet gets (as `tcp_gso_segment` and
//! `inet_gso_segment` do)
//!
//! - the IP and TCP headers of the super-packet, IPv4 options included;
//! - IPv4: its own total length, the super-packet's identification plus its index
//!   (wrapping), a fresh header checksum. IPv6: its own payload length;
//! - the sequence number plus the payload before it;
//! - the flags, except that FIN and PSH stay only on the last segment and CWR only on the
//!   first;
//! - a full TCP checksum, computed from scratch over the pseudo-header and the segment.
//!
//! A UDP (USO) segment gets the headers, its own UDP length and a full UDP checksum (zero
//! sent as 0xffff), and the IPv4 identification and header checksum as above.
//!
//! The checksum field of the super-packet, partial or not, is never trusted: every
//! segment's checksum is computed from its bytes.

use crate::csum;
use crate::ip::{self, CWR, FIN, PSH, TCP};
use crate::vnet::{Gso, VnetHdr};

/// What a [`Split`] does with its packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitKind {
    /// Copies it as it is: one packet, nothing to complete.
    Whole,
    /// Copies it and completes the checksum at `start + offset` over the bytes from
    /// `start` on (one packet, `NEEDS_CSUM` without segmentation), as
    /// `skb_checksum_help` does.
    Checksum {
        /// Where the checksummed region starts.
        start: u16,
        /// Where the field is, from `start`.
        offset: u16,
    },
    /// Cuts a TCP super-packet into segments.
    Tcp,
    /// Cuts a UDP super-packet into datagrams.
    Udp,
}

/// Why a packet read from the TUN can't be split.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitError {
    /// No bytes after the virtio header.
    Empty,
    /// A segment would be longer than the largest packet allowed, and it can't be made
    /// shorter (a UDP datagram, or a packet that asks for no segmentation). The caller
    /// may answer with an ICMP "too big".
    TooBig,
    /// `NEEDS_CSUM` names a checksum field that is not inside the packet.
    ChecksumRange,
    /// Segmentation asked for on something that isn't an IPv4 or IPv6 packet carrying TCP
    /// or UDP with exact lengths (see the crate's `ip` rules: no IPv4 fragment, no IPv6
    /// extension header).
    Packet,
    /// The segmentation type doesn't match the packet: TCPv4 on IPv6, UDP on TCP, and so
    /// on.
    GsoMismatch,
    /// `NEEDS_CSUM` on a super-packet names a field other than its TCP or UDP checksum.
    ChecksumMismatch,
    /// Segmentation asked for with a segment size of zero (a header made by hand: a
    /// parsed one never has it).
    ZeroSegment,
}

/// How one packet read from the TUN is split. See the module documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Split {
    kind: SplitKind,
    len: usize,
    v6: bool,
    ip_hlen: usize,
    hlen: usize,
    mss: usize,
    count: usize,
}

impl Split {
    /// Plans the split of `pkt` (the bytes after the virtio header `hdr`) into packets of
    /// at most `max_inner` bytes.
    ///
    /// A TCP super-packet whose segments would be longer than `max_inner` is cut into
    /// shorter ones (TCP allows any segment size). A UDP datagram can't be, and neither
    /// can a single packet: those are [`SplitError::TooBig`].
    pub fn new(hdr: &VnetHdr, pkt: &[u8], max_inner: usize) -> Result<Split, SplitError> {
        if pkt.is_empty() {
            return Err(SplitError::Empty);
        }
        let mut s = Split {
            kind: SplitKind::Whole,
            len: pkt.len(),
            v6: false,
            ip_hlen: 0,
            hlen: 0,
            mss: 0,
            count: 1,
        };
        if hdr.gso == Gso::None {
            if pkt.len() > max_inner {
                return Err(SplitError::TooBig);
            }
            if hdr.needs_csum {
                let field = usize::from(hdr.csum_start) + usize::from(hdr.csum_offset);
                if field + 2 > pkt.len() {
                    return Err(SplitError::ChecksumRange);
                }
                s.kind = SplitKind::Checksum {
                    start: hdr.csum_start,
                    offset: hdr.csum_offset,
                };
            }
            return Ok(s);
        }
        let h = ip::parse_l4(pkt).map_err(|_| SplitError::Packet)?;
        let tcp = h.proto == TCP;
        let matches = match hdr.gso {
            Gso::TcpV4 => tcp && !h.v6,
            Gso::TcpV6 => tcp && h.v6,
            Gso::UdpL4 => !tcp,
            Gso::None => false,
        };
        if !matches {
            return Err(SplitError::GsoMismatch);
        }
        if hdr.needs_csum
            && (usize::from(hdr.csum_start) != h.ip_hlen
                || usize::from(hdr.csum_offset) != if tcp { 16 } else { 6 })
        {
            return Err(SplitError::ChecksumMismatch);
        }
        let hlen = h.hlen();
        let total = pkt.len() - hlen;
        let mut mss = usize::from(hdr.gso_size);
        if mss == 0 {
            return Err(SplitError::ZeroSegment);
        }
        if hlen + mss.min(total) > max_inner {
            if tcp && max_inner > hlen {
                mss = max_inner - hlen;
            } else {
                return Err(SplitError::TooBig);
            }
        }
        s.kind = if tcp { SplitKind::Tcp } else { SplitKind::Udp };
        s.v6 = h.v6;
        s.ip_hlen = h.ip_hlen;
        s.hlen = hlen;
        s.mss = mss;
        s.count = total.div_ceil(mss).max(1);
        Ok(s)
    }

    /// What it does.
    pub fn kind(&self) -> SplitKind {
        self.kind
    }

    /// How many packets it makes (at least one).
    pub fn count(&self) -> usize {
        self.count
    }

    /// The length of the packet it was made for.
    pub fn packet_len(&self) -> usize {
        self.len
    }

    /// The length of each segment's IP and L4 headers (zero for `Whole` and `Checksum`).
    pub fn header_len(&self) -> usize {
        self.hlen
    }

    /// The payload bytes of every segment but the last (zero for `Whole` and `Checksum`).
    pub fn segment_payload(&self) -> usize {
        self.mss
    }

    /// The length of packet `i`. Every packet but the last has the same length; the last
    /// may be shorter.
    pub fn seg_len(&self, i: usize) -> usize {
        match self.kind {
            SplitKind::Whole | SplitKind::Checksum { .. } => self.len,
            SplitKind::Tcp | SplitKind::Udp => {
                let total = self.len - self.hlen;
                let before = i * self.mss;
                self.hlen + self.mss.min(total.saturating_sub(before))
            }
        }
    }

    /// Writes packet `i` of `pkt` (the same bytes the split was planned for) at the start
    /// of `out`, and returns its length.
    ///
    /// # Panics
    ///
    /// If `i` is not below [`count`](Split::count), if `out` is shorter than
    /// [`seg_len(i)`](Split::seg_len), or if `pkt` is not as long as the packet the split
    /// was made for.
    pub fn write(&self, pkt: &[u8], i: usize, out: &mut [u8]) -> usize {
        assert!(i < self.count, "segment {i} of {}", self.count);
        assert_eq!(
            pkt.len(),
            self.len,
            "not the packet this split was made for"
        );
        let n = self.seg_len(i);
        let out = &mut out[..n];
        match self.kind {
            SplitKind::Whole => out.copy_from_slice(pkt),
            SplitKind::Checksum { start, offset } => {
                out.copy_from_slice(pkt);
                let start = usize::from(start);
                let field = start + usize::from(offset);
                // The field holds the pseudo-header sum; the sum over the region is the
                // checksum's complement. Zero is sent as 0xffff (CSUM_MANGLED_0).
                let c = csum::finish(csum::add(0, &out[start..]));
                let c = if c == 0 { 0xffff } else { c };
                out[field..field + 2].copy_from_slice(&c.to_be_bytes());
            }
            SplitKind::Tcp | SplitKind::Udp => self.write_segment(pkt, i, out),
        }
        n
    }

    fn write_segment(&self, pkt: &[u8], i: usize, out: &mut [u8]) {
        let (hlen, ip_hlen, n) = (self.hlen, self.ip_hlen, out.len());
        let from = hlen + i * self.mss;
        out[..hlen].copy_from_slice(&pkt[..hlen]);
        out[hlen..].copy_from_slice(&pkt[from..from + (n - hlen)]);
        if self.v6 {
            out[4..6].copy_from_slice(&((n - 40) as u16).to_be_bytes());
        } else {
            out[2..4].copy_from_slice(&(n as u16).to_be_bytes());
            let id = u16::from_be_bytes([pkt[4], pkt[5]]).wrapping_add(i as u16);
            out[4..6].copy_from_slice(&id.to_be_bytes());
            out[10..12].fill(0);
            let c = csum::finish(csum::add(0, &out[..ip_hlen]));
            out[10..12].copy_from_slice(&c.to_be_bytes());
        }
        let l4_len = n - ip_hlen;
        let (proto, field) = if self.kind == SplitKind::Tcp {
            let t = ip_hlen;
            let seq = u32::from_be_bytes([pkt[t + 4], pkt[t + 5], pkt[t + 6], pkt[t + 7]])
                .wrapping_add((i * self.mss) as u32);
            out[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
            let mut flags = pkt[t + 13];
            if i + 1 < self.count {
                flags &= !(FIN | PSH);
            }
            if i > 0 {
                flags &= !CWR;
            }
            out[t + 13] = flags;
            (TCP, t + 16)
        } else {
            out[ip_hlen + 4..ip_hlen + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
            (ip::UDP, ip_hlen + 6)
        };
        out[field..field + 2].fill(0);
        let (src, dst) = if self.v6 {
            (8..24, 24..40)
        } else {
            (12..16, 16..20)
        };
        let sum = csum::pseudo(&out[src], &out[dst], proto, l4_len) + csum::add(0, &out[ip_hlen..]);
        let mut c = csum::finish(sum);
        if proto == ip::UDP && c == 0 {
            c = 0xffff;
        }
        out[field..field + 2].copy_from_slice(&c.to_be_bytes());
    }
}
