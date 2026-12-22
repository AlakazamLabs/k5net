//! Addresses (`spec/k5p-paths-v1.md` §0): 16 bytes of IP (IPv4 as `::ffff:a.b.c.d`) and
//! a port, 18 bytes on the wire with the port little-endian; and the ranges §7.1 names.

use core::fmt;

/// The length of an address on the wire.
pub const ADDR_LEN: usize = 18;

/// An address: an IP and a port. IPv4 is held as an IPv4-mapped IPv6 address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Addr {
    /// The IP, IPv4 as `::ffff:a.b.c.d`.
    pub ip: [u8; 16],
    /// The port, as a number (it is little-endian on the wire, §0).
    pub port: u16,
}

impl fmt::Debug for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.octets4() {
            Some(a) => write!(f, "{}.{}.{}.{}:{}", a[0], a[1], a[2], a[3], self.port),
            None => {
                write!(f, "[")?;
                for (i, w) in self.ip.chunks(2).enumerate() {
                    if i > 0 {
                        write!(f, ":")?;
                    }
                    write!(f, "{:x}", u16::from_be_bytes([w[0], w[1]]))?;
                }
                write!(f, "]:{}", self.port)
            }
        }
    }
}

const V4_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

impl Addr {
    /// The zero address: what a response carries in `observed` on a relayed path.
    pub const ZERO: Addr = Addr {
        ip: [0; 16],
        port: 0,
    };

    /// An IPv4 address and port.
    pub fn v4(a: [u8; 4], port: u16) -> Addr {
        let mut ip = [0u8; 16];
        ip[..12].copy_from_slice(&V4_PREFIX);
        ip[12..].copy_from_slice(&a);
        Addr { ip, port }
    }

    /// An IPv6 address and port.
    pub fn v6(ip: [u8; 16], port: u16) -> Addr {
        Addr { ip, port }
    }

    /// Reads the 18 wire bytes.
    pub fn from_bytes(b: &[u8; ADDR_LEN]) -> Addr {
        let mut ip = [0u8; 16];
        ip.copy_from_slice(&b[..16]);
        Addr {
            ip,
            port: u16::from_le_bytes([b[16], b[17]]),
        }
    }

    /// The 18 wire bytes.
    pub fn to_bytes(&self) -> [u8; ADDR_LEN] {
        let mut b = [0u8; ADDR_LEN];
        b[..16].copy_from_slice(&self.ip);
        b[16..].copy_from_slice(&self.port.to_le_bytes());
        b
    }

    /// The IPv4 address, if it is one.
    pub fn v4_octets(&self) -> Option<[u8; 4]> {
        self.octets4()
    }

    fn octets4(&self) -> Option<[u8; 4]> {
        (self.ip[..12] == V4_PREFIX).then(|| [self.ip[12], self.ip[13], self.ip[14], self.ip[15]])
    }

    /// Whether it is IPv4.
    pub fn is_v4(&self) -> bool {
        self.octets4().is_some()
    }

    /// Whether two addresses are of one family.
    pub fn same_family(&self, o: &Addr) -> bool {
        self.is_v4() == o.is_v4()
    }

    /// Whether the IP is all zeros (IPv6 `::`, or the zero address) or IPv4 `0.0.0.0`.
    pub fn is_unspecified(&self) -> bool {
        self.ip == [0; 16] || self.octets4() == Some([0; 4])
    }

    /// IPv4 `224.0.0.0/4`, IPv6 `ff00::/8`.
    pub fn is_multicast(&self) -> bool {
        match self.octets4() {
            Some(a) => a[0] & 0xf0 == 224,
            None => self.ip[0] == 0xff,
        }
    }

    /// IPv4 `127.0.0.0/8`, IPv6 `::1`.
    pub fn is_loopback(&self) -> bool {
        match self.octets4() {
            Some(a) => a[0] == 127,
            None => self.ip == Ipv6::LOOPBACK,
        }
    }

    /// IPv4 `169.254.0.0/16`, IPv6 `fe80::/10`.
    pub fn is_link_local(&self) -> bool {
        match self.octets4() {
            Some(a) => a[0] == 169 && a[1] == 254,
            None => self.ip[0] == 0xfe && self.ip[1] & 0xc0 == 0x80,
        }
    }

    /// The IPv4 ranges §7.1 refuses outright: `0.0.0.0/8`, `240.0.0.0/4` (which holds the
    /// broadcast address).
    pub fn is_v4_reserved(&self) -> bool {
        match self.octets4() {
            Some(a) => a[0] == 0 || a[0] & 0xf0 == 240,
            None => false,
        }
    }

    /// The private and unique-local ranges of §7.1: `10/8`, `172.16/12`, `192.168/16`,
    /// `100.64/10`, `fc00::/7`.
    pub fn is_private(&self) -> bool {
        match self.octets4() {
            Some(a) => {
                a[0] == 10
                    || (a[0] == 172 && a[1] & 0xf0 == 16)
                    || (a[0] == 192 && a[1] == 168)
                    || (a[0] == 100 && a[1] & 0xc0 == 64)
            }
            None => self.ip[0] & 0xfe == 0xfc,
        }
    }

    /// Whether two addresses have the same IP, whatever the ports.
    pub fn same_ip(&self, o: &Addr) -> bool {
        self.ip == o.ip
    }
}

struct Ipv6;
impl Ipv6 {
    const LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
}

/// An IP prefix over the 16-byte form: an IPv4 prefix of length `n` is `96 + n` here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    /// The prefix's address (bits past `len` are ignored).
    pub ip: [u8; 16],
    /// Its length in bits, 0 to 128.
    pub len: u8,
}

impl Prefix {
    /// An IPv4 prefix `a/n`.
    pub fn v4(a: [u8; 4], n: u8) -> Prefix {
        Prefix {
            ip: Addr::v4(a, 0).ip,
            len: 96 + n.min(32),
        }
    }

    /// An IPv6 prefix `ip/n`.
    pub fn v6(ip: [u8; 16], n: u8) -> Prefix {
        Prefix {
            ip,
            len: n.min(128),
        }
    }

    /// Whether `ip` is inside it.
    pub fn contains(&self, ip: &[u8; 16]) -> bool {
        let len = usize::from(self.len.min(128));
        let whole = len / 8;
        if self.ip[..whole] != ip[..whole] {
            return false;
        }
        let rest = len % 8;
        if rest == 0 {
            return true;
        }
        let mask = 0xffu8 << (8 - rest);
        self.ip[whole] & mask == ip[whole] & mask
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_port_is_little_endian_on_the_wire() {
        let a = Addr::v4([192, 0, 2, 1], 51820);
        let b = a.to_bytes();
        assert_eq!(&b[..12], &V4_PREFIX);
        assert_eq!(&b[12..16], &[192, 0, 2, 1]);
        // 51820 = 0xCA6C: low byte first.
        assert_eq!(&b[16..], &[0x6c, 0xca]);
        assert_eq!(Addr::from_bytes(&b), a);
    }

    #[test]
    fn ranges() {
        let v4 = |a, b, c, d| Addr::v4([a, b, c, d], 1);
        assert!(v4(10, 1, 2, 3).is_private());
        assert!(v4(172, 31, 0, 1).is_private());
        assert!(!v4(172, 32, 0, 1).is_private());
        assert!(v4(100, 127, 0, 1).is_private());
        assert!(!v4(100, 128, 0, 1).is_private());
        assert!(v4(192, 168, 1, 1).is_private());
        assert!(v4(169, 254, 169, 254).is_link_local());
        assert!(v4(224, 0, 0, 1).is_multicast());
        assert!(v4(255, 255, 255, 255).is_v4_reserved());
        assert!(v4(0, 1, 2, 3).is_v4_reserved());
        assert!(v4(127, 0, 0, 1).is_loopback());
        assert!(v4(0, 0, 0, 0).is_unspecified());
        let mut fe80 = [0u8; 16];
        fe80[0] = 0xfe;
        fe80[1] = 0x80;
        fe80[15] = 1;
        assert!(Addr::v6(fe80, 1).is_link_local());
        let mut fd = [0u8; 16];
        fd[0] = 0xfd;
        assert!(Addr::v6(fd, 1).is_private());
        assert!(!Addr::v6(fe80, 1).is_v4());
    }

    #[test]
    fn prefixes() {
        let p = Prefix::v4([192, 168, 1, 0], 24);
        assert!(p.contains(&Addr::v4([192, 168, 1, 77], 0).ip));
        assert!(!p.contains(&Addr::v4([192, 168, 2, 1], 0).ip));
        let q = Prefix::v4([172, 16, 0, 0], 12);
        assert!(q.contains(&Addr::v4([172, 31, 255, 255], 0).ip));
        assert!(!q.contains(&Addr::v4([172, 32, 0, 0], 0).ip));
        assert!(Prefix::v6([0; 16], 0).contains(&[0xff; 16]));
    }
}
