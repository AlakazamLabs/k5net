//! IPv4 and IPv6 headers, as far as segmentation and coalescing need them.

/// IP protocol number of TCP.
pub(crate) const TCP: u8 = 6;
/// IP protocol number of UDP.
pub(crate) const UDP: u8 = 17;

/// TCP flag bits (the 14th byte of the header).
pub(crate) const FIN: u8 = 0x01;
pub(crate) const PSH: u8 = 0x08;
pub(crate) const ACK: u8 = 0x10;
pub(crate) const CWR: u8 = 0x80;

/// Where the headers of an IPv4 or IPv6 packet carrying TCP or UDP are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Hdrs {
    /// IPv6 (else IPv4).
    pub v6: bool,
    /// The IP header's length, which is where the L4 header starts.
    pub ip_hlen: usize,
    /// `TCP` or `UDP`.
    pub proto: u8,
    /// The L4 header's length (TCP's data offset, or 8).
    pub l4_hlen: usize,
}

impl Hdrs {
    /// Both headers' length: where the payload starts.
    pub fn hlen(&self) -> usize {
        self.ip_hlen + self.l4_hlen
    }

    /// The source and destination addresses.
    pub fn addrs<'a>(&self, p: &'a [u8]) -> (&'a [u8], &'a [u8]) {
        if self.v6 {
            (&p[8..24], &p[24..40])
        } else {
            (&p[12..16], &p[16..20])
        }
    }
}

/// Why a packet is not one [`parse_l4`] accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IpError {
    Short,
    Version,
    HeaderLen,
    TotalLen,
    Fragment,
    Proto,
    L4,
}

/// Parses an IPv4 or IPv6 packet that carries TCP or UDP, with exact lengths: IPv4's
/// total length (or IPv6's payload length plus 40) is the packet's length, and a UDP
/// header's length is what follows the IP header. IPv4 options are allowed; an IPv4
/// fragment is not; an IPv6 packet must carry TCP or UDP directly, with no extension
/// header.
pub(crate) fn parse_l4(p: &[u8]) -> Result<Hdrs, IpError> {
    let first = *p.first().ok_or(IpError::Short)?;
    let (v6, ip_hlen, proto) = match first >> 4 {
        4 => {
            if p.len() < 20 {
                return Err(IpError::Short);
            }
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < 20 || ihl > p.len() {
                return Err(IpError::HeaderLen);
            }
            if usize::from(u16::from_be_bytes([p[2], p[3]])) != p.len() {
                return Err(IpError::TotalLen);
            }
            // MF, or a fragment offset.
            if u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
                return Err(IpError::Fragment);
            }
            (false, ihl, p[9])
        }
        6 => {
            if p.len() < 40 {
                return Err(IpError::Short);
            }
            if usize::from(u16::from_be_bytes([p[4], p[5]])) + 40 != p.len() {
                return Err(IpError::TotalLen);
            }
            (true, 40, p[6])
        }
        _ => return Err(IpError::Version),
    };
    let l4 = &p[ip_hlen..];
    let l4_hlen = match proto {
        TCP => {
            if l4.len() < 20 {
                return Err(IpError::L4);
            }
            let doff = usize::from(l4[12] >> 4) * 4;
            if doff < 20 || doff > l4.len() {
                return Err(IpError::L4);
            }
            doff
        }
        UDP => {
            if l4.len() < 8 || usize::from(u16::from_be_bytes([l4[4], l4[5]])) != l4.len() {
                return Err(IpError::L4);
            }
            8
        }
        _ => return Err(IpError::Proto),
    };
    Ok(Hdrs {
        v6,
        ip_hlen,
        proto,
        l4_hlen,
    })
}

/// The length an IPv4 or IPv6 header gives its packet, if the header is there and the
/// length fits in `b`. A receiver uses it to find an inner packet's end inside a
/// plaintext padded past it.
pub fn packet_len(b: &[u8]) -> Option<usize> {
    let n = match b.first()? >> 4 {
        4 if b.len() >= 20 => usize::from(u16::from_be_bytes([b[2], b[3]])),
        6 if b.len() >= 40 => usize::from(u16::from_be_bytes([b[4], b[5]])) + 40,
        _ => return None,
    };
    let min = if b[0] >> 4 == 4 { 20 } else { 40 };
    (n >= min && n <= b.len()).then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(proto: u8, l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p.extend_from_slice(l4);
        p
    }

    #[test]
    fn exact_lengths_are_required() {
        let mut udp = vec![0u8; 12];
        udp[4..6].copy_from_slice(&12u16.to_be_bytes());
        let p = v4(UDP, &udp);
        assert_eq!(
            parse_l4(&p),
            Ok(Hdrs {
                v6: false,
                ip_hlen: 20,
                proto: UDP,
                l4_hlen: 8
            })
        );
        assert_eq!(packet_len(&p), Some(32));
        let mut padded = p.clone();
        padded.push(0);
        assert_eq!(parse_l4(&padded), Err(IpError::TotalLen));
        assert_eq!(packet_len(&padded), Some(32));
        let mut frag = p.clone();
        frag[6] = 0x20;
        assert_eq!(parse_l4(&frag), Err(IpError::Fragment));
        let mut df = p.clone();
        df[6] = 0x40;
        assert!(parse_l4(&df).is_ok());
        let mut tcp = vec![0u8; 20];
        tcp[12] = 0x40;
        assert_eq!(parse_l4(&v4(TCP, &tcp)), Err(IpError::L4));
        assert_eq!(parse_l4(&v4(1, &tcp)), Err(IpError::Proto));
        assert_eq!(parse_l4(&[0x45; 19]), Err(IpError::Short));
        assert_eq!(parse_l4(&[]), Err(IpError::Short));
        assert_eq!(parse_l4(&[0x55; 40]), Err(IpError::Version));
    }

    #[test]
    fn packet_len_never_reads_past_the_buffer() {
        for len in 0..64 {
            for first in [0x45u8, 0x60, 0x00, 0xff] {
                let mut b = vec![0xffu8; len];
                if let Some(x) = b.first_mut() {
                    *x = first;
                }
                if let Some(n) = packet_len(&b) {
                    assert!(n <= b.len());
                }
            }
        }
    }
}
