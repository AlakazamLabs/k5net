//! The `virtio_net_hdr` that a TUN opened with `IFF_VNET_HDR` puts before every packet it
//! hands over, and expects before every packet written to it.
//!
//! The header is the legacy 10-byte one (no `num_buffers`). Its 16-bit fields are in the
//! host's byte order: k5net never calls `TUNSETVNETLE` or `TUNSETVNETBE`, and on a
//! little-endian host the device's default order is the host's.

/// The header's length, as set with `TUNSETVNETHDRSZ`.
pub const VNET_HDR_LEN: usize = 10;

const F_NEEDS_CSUM: u8 = 1;
const F_DATA_VALID: u8 = 2;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;
const GSO_UDP_L4: u8 = 5;
const GSO_ECN: u8 = 0x80;

/// The segmentation a packet asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gso {
    /// None: the packet is one packet.
    None,
    /// TCP over IPv4 (`VIRTIO_NET_HDR_GSO_TCPV4`), cut at `gso_size` bytes of payload.
    TcpV4,
    /// TCP over IPv6 (`VIRTIO_NET_HDR_GSO_TCPV6`).
    TcpV6,
    /// UDP over either, cut into datagrams of `gso_size` bytes of payload
    /// (`VIRTIO_NET_HDR_GSO_UDP_L4`, "USO").
    UdpL4,
}

/// A parsed `virtio_net_hdr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VnetHdr {
    /// `VIRTIO_NET_HDR_F_NEEDS_CSUM`: the checksum at `csum_start + csum_offset` holds
    /// only the pseudo-header sum and has to be completed.
    pub needs_csum: bool,
    /// `VIRTIO_NET_HDR_F_DATA_VALID`: the sender says the checksums were verified.
    pub data_valid: bool,
    /// The segmentation asked for.
    pub gso: Gso,
    /// `VIRTIO_NET_HDR_GSO_ECN`: the TCP segments carry ECN state (TCP only).
    pub ecn: bool,
    /// A hint at the length of the headers. The kernel fills it with the length of the
    /// packet's linear part, which can be more than its headers, so it is never relied on.
    pub hdr_len: u16,
    /// The payload bytes of each segment when `gso` is not `None`; zero otherwise.
    pub gso_size: u16,
    /// Where the checksummed region starts, when `needs_csum`.
    pub csum_start: u16,
    /// Where the checksum field is, from `csum_start`, when `needs_csum`.
    pub csum_offset: u16,
}

/// Why a header was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VnetError {
    /// Fewer than 10 bytes.
    Short,
    /// A flag bit other than `NEEDS_CSUM` and `DATA_VALID`.
    UnknownFlags,
    /// `NEEDS_CSUM` and `DATA_VALID` together (the kernel sets one or the other).
    BothFlags,
    /// A segmentation type other than none, TCPv4, TCPv6 and UDP_L4. Legacy UFO
    /// (`VIRTIO_NET_HDR_GSO_UDP`) is among these: k5net never enables it.
    UnknownGso,
    /// The ECN bit on a type that isn't TCP.
    EcnWithoutTcp,
    /// Segmentation asked for with a segment size of zero.
    GsoSizeZero,
    /// A segment size on a packet that asks for no segmentation.
    GsoSizeWithoutGso,
    /// `NEEDS_CSUM` with an odd `csum_offset`: a checksum field is always 16-bit aligned
    /// within the region it covers.
    OddCsumOffset,
    /// `csum_start` or `csum_offset` set without `NEEDS_CSUM`.
    CsumWithoutFlag,
}

impl VnetHdr {
    /// The header of a plain packet: no flags, no segmentation, every field zero.
    pub const NONE: VnetHdr = VnetHdr {
        needs_csum: false,
        data_valid: false,
        gso: Gso::None,
        ecn: false,
        hdr_len: 0,
        gso_size: 0,
        csum_start: 0,
        csum_offset: 0,
    };

    /// Parses the first 10 bytes of `b`. Every combination the kernel doesn't produce is
    /// refused (see [`VnetError`]); `hdr_len` is not checked, since it is only a hint.
    pub fn parse(b: &[u8]) -> Result<VnetHdr, VnetError> {
        let Some(b) = b.get(..VNET_HDR_LEN) else {
            return Err(VnetError::Short);
        };
        let u = |i: usize| u16::from_ne_bytes([b[i], b[i + 1]]);
        let flags = b[0];
        if flags & !(F_NEEDS_CSUM | F_DATA_VALID) != 0 {
            return Err(VnetError::UnknownFlags);
        }
        if flags == F_NEEDS_CSUM | F_DATA_VALID {
            return Err(VnetError::BothFlags);
        }
        let ecn = b[1] & GSO_ECN != 0;
        let gso = match b[1] & !GSO_ECN {
            0 => Gso::None,
            GSO_TCPV4 => Gso::TcpV4,
            GSO_TCPV6 => Gso::TcpV6,
            GSO_UDP_L4 => Gso::UdpL4,
            _ => return Err(VnetError::UnknownGso),
        };
        if ecn && !matches!(gso, Gso::TcpV4 | Gso::TcpV6) {
            return Err(VnetError::EcnWithoutTcp);
        }
        let h = VnetHdr {
            needs_csum: flags & F_NEEDS_CSUM != 0,
            data_valid: flags & F_DATA_VALID != 0,
            gso,
            ecn,
            hdr_len: u(2),
            gso_size: u(4),
            csum_start: u(6),
            csum_offset: u(8),
        };
        if h.gso != Gso::None && h.gso_size == 0 {
            return Err(VnetError::GsoSizeZero);
        }
        if h.gso == Gso::None && h.gso_size != 0 {
            return Err(VnetError::GsoSizeWithoutGso);
        }
        if h.needs_csum && !h.csum_offset.is_multiple_of(2) {
            return Err(VnetError::OddCsumOffset);
        }
        if !h.needs_csum && (h.csum_start != 0 || h.csum_offset != 0) {
            return Err(VnetError::CsumWithoutFlag);
        }
        Ok(h)
    }

    /// The header's 10 bytes.
    pub fn encode(&self) -> [u8; VNET_HDR_LEN] {
        let mut b = [0u8; VNET_HDR_LEN];
        b[0] = if self.needs_csum { F_NEEDS_CSUM } else { 0 }
            | if self.data_valid { F_DATA_VALID } else { 0 };
        b[1] = match self.gso {
            Gso::None => 0,
            Gso::TcpV4 => GSO_TCPV4,
            Gso::TcpV6 => GSO_TCPV6,
            Gso::UdpL4 => GSO_UDP_L4,
        } | if self.ecn { GSO_ECN } else { 0 };
        b[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        b[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        b[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        b[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_valid_header_round_trips() {
        let h = VnetHdr {
            needs_csum: true,
            data_valid: false,
            gso: Gso::TcpV6,
            ecn: true,
            hdr_len: 74,
            gso_size: 1380,
            csum_start: 40,
            csum_offset: 16,
        };
        assert_eq!(VnetHdr::parse(&h.encode()), Ok(h));
        assert_eq!(VnetHdr::parse(&VnetHdr::NONE.encode()), Ok(VnetHdr::NONE));
        assert_eq!(VnetHdr::NONE.encode(), [0u8; VNET_HDR_LEN]);
    }

    #[test]
    fn short_input_is_refused() {
        for n in 0..VNET_HDR_LEN {
            assert_eq!(VnetHdr::parse(&[0u8; 16][..n]), Err(VnetError::Short));
        }
    }
}
