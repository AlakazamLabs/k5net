//! The byte layouts the macOS data path reads and writes, as plain code that builds on
//! every platform, so that the tests and the fuzz targets run it on Linux too:
//!
//! - the 4-byte prefix before every packet on a utun: the packet's address family, as a
//!   32-bit number in network byte order (`AF_INET` or `AF_INET6`);
//! - socket addresses in BSD's layout (`sockaddr_in`, `sockaddr_in6`: a length byte, a
//!   family byte, then the port and address), as `sendmsg_x` and `recvmsg_x` carry one
//!   for each message;
//! - the length of a received datagram, cut short or not, given one spare byte after
//!   its buffer;
//! - the control messages that carry a datagram's TOS (IPv4) or traffic class (IPv6)
//!   out with a send and back with a receive (ECN, RFC 6040).
//!
//! The values are Darwin's (`<sys/socket.h>`, `<netinet/in.h>`), written out here
//! because the `libc` crate's are those of the build target, and checked against the
//! `libc` crate's on macOS by a test.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// `AF_INET` on Darwin.
pub const AF_INET: u32 = 2;
/// `AF_INET6` on Darwin (30, not Linux's 10).
pub const AF_INET6: u32 = 30;
/// The bytes of a utun packet's family prefix.
pub const PREFIX_LEN: usize = 4;
/// The size of a `sockaddr_in`.
pub const SOCKADDR_IN_LEN: usize = 16;
/// The size of a `sockaddr_in6`: the largest address a message carries.
pub const SOCKADDR_IN6_LEN: usize = 28;

/// `IPPROTO_IP`.
pub const IPPROTO_IP: i32 = 0;
/// `IPPROTO_IPV6`.
pub const IPPROTO_IPV6: i32 = 41;
/// `IP_TOS` on Darwin (3; Linux's is 1): the type of the message a send gives its TOS in.
pub const IP_TOS: i32 = 3;
/// `IP_RECVTOS` on Darwin: the socket option that asks for the TOS of what arrives, and
/// the type of the message (one byte) a receive carries it in.
pub const IP_RECVTOS: i32 = 27;
/// `IPV6_TCLASS` on Darwin: the type of the message (an `int`) that carries a traffic
/// class, either way.
pub const IPV6_TCLASS: i32 = 36;
/// `IPV6_RECVTCLASS` on Darwin: the socket option that asks for it on receive.
pub const IPV6_RECVTCLASS: i32 = 35;
/// `IP_RECVDSTADDR` on Darwin: the socket option that asks for the address a datagram
/// arrived at, and the type of the message (a `struct in_addr`) that carries it.
pub const IP_RECVDSTADDR: i32 = 7;
/// `IPV6_RECVPKTINFO` on Darwin: the socket option that asks for an `IPV6_PKTINFO`
/// message with each datagram.
pub const IPV6_RECVPKTINFO: i32 = 61;
/// `IPV6_PKTINFO` on Darwin: the type of the message (a `struct in6_pktinfo`, the address
/// first) that carries the address a datagram arrived at.
pub const IPV6_PKTINFO: i32 = 46;
/// A control message's header on Darwin: `socklen_t cmsg_len`, `int cmsg_level`, `int
/// cmsg_type`; its data, and the next message, are 4-byte aligned.
pub const CMSG_HDR: usize = 12;
/// `CMSG_SPACE(sizeof(int))` on Darwin.
pub const CMSG_INT_SPACE: usize = 16;

const fn cmsg_align(n: usize) -> usize {
    (n + 3) & !3
}

/// Writes the control message that sends a datagram with TOS `tos` (IPv4: `IP_TOS`) or
/// traffic class `tos` (IPv6: `IPV6_TCLASS`), as an `int`, at the start of `buf`, and
/// returns its space ([`CMSG_INT_SPACE`]). `buf` must hold that many bytes.
pub fn put_tos(buf: &mut [u8], v6: bool, tos: u8) -> usize {
    let (level, ty) = if v6 {
        (IPPROTO_IPV6, IPV6_TCLASS)
    } else {
        (IPPROTO_IP, IP_TOS)
    };
    let b = &mut buf[..CMSG_INT_SPACE];
    b[0..4].copy_from_slice(&((CMSG_HDR + 4) as u32).to_ne_bytes());
    b[4..8].copy_from_slice(&level.to_ne_bytes());
    b[8..12].copy_from_slice(&ty.to_ne_bytes());
    b[12..16].copy_from_slice(&i32::from(tos).to_ne_bytes());
    CMSG_INT_SPACE
}

/// The TOS (IPv4: a message of type [`IP_RECVTOS`] with one byte; [`IP_TOS`] is taken
/// too) or traffic class (IPv6: [`IPV6_TCLASS`], an `int`) in the control messages
/// `ctrl` of a receive. Reads only inside `ctrl`, whatever it holds; stops at the first
/// malformed message.
pub fn recv_tos(ctrl: &[u8], v6: bool) -> Option<u8> {
    let mut at = 0;
    while at + CMSG_HDR <= ctrl.len() {
        let word = |i: usize| [ctrl[i], ctrl[i + 1], ctrl[i + 2], ctrl[i + 3]];
        let len = u32::from_ne_bytes(word(at)) as usize;
        if len < CMSG_HDR || len > ctrl.len() - at {
            return None;
        }
        let level = i32::from_ne_bytes(word(at + 4));
        let ty = i32::from_ne_bytes(word(at + 8));
        let data = &ctrl[at + CMSG_HDR..at + len];
        if v6 && level == IPPROTO_IPV6 && ty == IPV6_TCLASS && data.len() >= 4 {
            return u8::try_from(i32::from_ne_bytes(word(at + CMSG_HDR))).ok();
        }
        if !v6 && level == IPPROTO_IP && (ty == IP_RECVTOS || ty == IP_TOS) {
            return match data.len() {
                0 => None,
                1..=3 => Some(data[0]),
                _ => u8::try_from(i32::from_ne_bytes(word(at + CMSG_HDR))).ok(),
            };
        }
        at += cmsg_align(len);
    }
    None
}

/// The local address a datagram arrived at, from the control messages `ctrl` of a
/// receive: IPv4, a message of type [`IP_RECVDSTADDR`] with the 4 bytes of the address;
/// IPv6, an [`IPV6_PKTINFO`] message whose first 16 bytes are the address. Reads only
/// inside `ctrl`; stops at the first malformed message.
pub fn recv_dst(ctrl: &[u8], v6: bool) -> Option<std::net::IpAddr> {
    let mut at = 0;
    while at + CMSG_HDR <= ctrl.len() {
        let word = |i: usize| [ctrl[i], ctrl[i + 1], ctrl[i + 2], ctrl[i + 3]];
        let len = u32::from_ne_bytes(word(at)) as usize;
        if len < CMSG_HDR || len > ctrl.len() - at {
            return None;
        }
        let level = i32::from_ne_bytes(word(at + 4));
        let ty = i32::from_ne_bytes(word(at + 8));
        let data = &ctrl[at + CMSG_HDR..at + len];
        if v6 && level == IPPROTO_IPV6 && ty == IPV6_PKTINFO && data.len() >= 16 {
            let a: [u8; 16] = data[..16].try_into().ok()?;
            return Some(Ipv6Addr::from(a).into());
        }
        if !v6 && level == IPPROTO_IP && ty == IP_RECVDSTADDR && data.len() >= 4 {
            let a: [u8; 4] = data[..4].try_into().ok()?;
            return Some(Ipv4Addr::from(a).into());
        }
        at += cmsg_align(len);
    }
    None
}

/// The address family of a utun packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// IPv4, `AF_INET`.
    V4,
    /// IPv6, `AF_INET6`.
    V6,
}

/// Why a packet read from a utun was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefixError {
    /// Fewer than four bytes, or a prefix and no packet.
    Short,
    /// A family other than `AF_INET` and `AF_INET6`.
    Family(u32),
    /// The family is not the one the packet's IP version says.
    Version,
}

/// The prefix to write before `packet`, from its IP version: `None` if it is neither 4
/// nor 6 (or the packet is empty).
pub fn prefix_for(packet: &[u8]) -> Option<[u8; PREFIX_LEN]> {
    let af = match packet.first()? >> 4 {
        4 => AF_INET,
        6 => AF_INET6,
        _ => return None,
    };
    Some(af.to_be_bytes())
}

/// The family of a packet read from a utun, given its prefix and the bytes after it.
/// The prefix must name `AF_INET` or `AF_INET6`, and the packet must be of that IP
/// version.
pub fn read_prefix(prefix: [u8; PREFIX_LEN], packet: &[u8]) -> Result<Family, PrefixError> {
    let fam = match u32::from_be_bytes(prefix) {
        AF_INET => Family::V4,
        AF_INET6 => Family::V6,
        other => return Err(PrefixError::Family(other)),
    };
    let version = packet.first().ok_or(PrefixError::Short)? >> 4;
    match (fam, version) {
        (Family::V4, 4) | (Family::V6, 6) => Ok(fam),
        _ => Err(PrefixError::Version),
    }
}

/// How many malformed reads in a row one [`read_utun_packet`] skips before it gives up
/// with an error, so a device that only hands over garbage can't hold the loop.
pub const SKIP_MAX: usize = 64;

/// What plain (one packet a call) utun reads came to, added to by each
/// [`read_utun_packet`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UtunReads {
    /// Read system calls made, every one counted (the ones interrupted too).
    pub read_calls: u64,
    /// Packets read.
    pub reads: u64,
    /// Reads dropped: shorter than the prefix, an unknown family, or a family that is
    /// not the packet's IP version.
    pub bad_reads: u64,
    /// Reads that found nothing (`EWOULDBLOCK`).
    pub empty_reads: u64,
    /// Reads of 0 bytes: the socket's read side has ended.
    pub closed_reads: u64,
    /// Times [`SKIP_MAX`] malformed reads in a row ended a call.
    pub skipped_out: u64,
    /// The length the last malformed read returned.
    pub last_len: u64,
}

/// One packet from a utun's socket, read one at a time with `read` (a `readv` of the
/// 4-byte family prefix and then `pkt`, its result as the system call gave it): the
/// packet's length in `pkt`. Every call of `read` is counted in `c`, and so is every
/// outcome, **none of them taken for "nothing waiting" unless the kernel said so**:
/// - a packet whose prefix and IP version agree: `reads`, and its length;
/// - nothing waiting (`WouldBlock`): `empty_reads`, and `WouldBlock`;
/// - a read of **0 bytes**: `closed_reads`, and an error of kind `UnexpectedEof` at once.
///   A utun never hands over an empty packet: 0 is the socket saying its read side has
///   ended, it stays readable, and reading again changes nothing (a macOS 26 machine's
///   loop, which took it for a malformed read and read again, spun at 100% and never
///   read a packet);
/// - a malformed read (shorter than the prefix, or a family that is not the packet's):
///   `bad_reads`, and the next is read, at most [`SKIP_MAX`] in a row; then `skipped_out`
///   and an error of kind `InvalidData`, never `WouldBlock` (the loop would wait for the
///   descriptor in poll(2), and it is still readable);
/// - `Interrupted`: read again; any other error: returned.
pub fn read_utun_packet(
    mut read: impl FnMut(&mut [u8; PREFIX_LEN], &mut [u8]) -> std::io::Result<usize>,
    pkt: &mut [u8],
    c: &mut UtunReads,
) -> std::io::Result<usize> {
    use std::io::{Error, ErrorKind};
    for _ in 0..SKIP_MAX {
        let mut prefix = [0u8; PREFIX_LEN];
        let n = loop {
            c.read_calls += 1;
            match read(&mut prefix, pkt) {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    c.empty_reads += 1;
                    return Err(e);
                }
                r => break r?,
            }
        };
        if n == 0 {
            c.closed_reads += 1;
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "the utun read 0 bytes: its socket's read side has ended",
            ));
        }
        let body = n.saturating_sub(PREFIX_LEN).min(pkt.len());
        if n < PREFIX_LEN || read_prefix(prefix, &pkt[..body]).is_err() {
            c.bad_reads += 1;
            c.last_len = n as u64;
            continue;
        }
        c.reads += 1;
        return Ok(body);
    }
    c.skipped_out += 1;
    Err(Error::new(
        ErrorKind::InvalidData,
        format!("the utun gave {SKIP_MAX} malformed reads in a row"),
    ))
}

/// A socket address in BSD's layout, and its length (16 or 28; 0 for none).
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(C, align(4))]
pub struct SockAddr {
    /// The bytes: `sin_len`, `sin_family`, the port (network order), then the address.
    pub b: [u8; SOCKADDR_IN6_LEN],
    /// How many of them the address is.
    pub len: u32,
}

impl SockAddr {
    /// No address.
    pub const EMPTY: SockAddr = SockAddr {
        b: [0; SOCKADDR_IN6_LEN],
        len: 0,
    };

    /// `a` in BSD's layout. The IPv6 flow label and scope id are kept in host byte
    /// order, as the kernel's `sockaddr_in6` holds them.
    pub fn new(a: &SocketAddr) -> SockAddr {
        let mut b = [0u8; SOCKADDR_IN6_LEN];
        b[2..4].copy_from_slice(&a.port().to_be_bytes());
        let len = match a {
            SocketAddr::V4(a) => {
                b[0] = SOCKADDR_IN_LEN as u8;
                b[1] = AF_INET as u8;
                b[4..8].copy_from_slice(&a.ip().octets());
                SOCKADDR_IN_LEN
            }
            SocketAddr::V6(a) => {
                b[0] = SOCKADDR_IN6_LEN as u8;
                b[1] = AF_INET6 as u8;
                b[4..8].copy_from_slice(&a.flowinfo().to_ne_bytes());
                b[8..24].copy_from_slice(&a.ip().octets());
                b[24..28].copy_from_slice(&a.scope_id().to_ne_bytes());
                SOCKADDR_IN6_LEN
            }
        };
        SockAddr { b, len: len as u32 }
    }

    /// The address its first `namelen` bytes hold, as the kernel wrote them back: `None`
    /// if `namelen` is too short for its family or the family is neither.
    pub fn get(&self, namelen: usize) -> Option<SocketAddr> {
        decode(&self.b, namelen)
    }
}

/// The socket address in the first `namelen` bytes of `b` (BSD's layout). Reads only
/// inside `b`, whatever it holds. The length byte is not trusted: the family byte and
/// `namelen` decide.
pub fn decode(b: &[u8], namelen: usize) -> Option<SocketAddr> {
    let b = b.get(..namelen)?;
    let fam = u32::from(*b.get(1)?);
    let w = |i: usize| -> [u8; 4] { [b[i], b[i + 1], b[i + 2], b[i + 3]] };
    match fam {
        AF_INET if namelen >= SOCKADDR_IN_LEN => {
            let port = u16::from_be_bytes([b[2], b[3]]);
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(w(4)),
                port,
            )))
        }
        AF_INET6 if namelen >= SOCKADDR_IN6_LEN => {
            let port = u16::from_be_bytes([b[2], b[3]]);
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[8..24]);
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(ip),
                port,
                u32::from_ne_bytes(w(4)),
                u32::from_ne_bytes(w(24)),
            )))
        }
        _ => None,
    }
}

/// The length of a datagram received into `room` bytes followed by one spare byte,
/// given the bytes the kernel says it copied (`msg_datalen`, or what `recvmsg`
/// returned): `None` if the datagram was longer than `room`, so cut short.
///
/// The spare byte is there because `recvmsg_x` does not set `MSG_TRUNC` on a datagram it
/// cut short (measured on macOS 26.4: a 104-byte datagram into 50 bytes came back with
/// `msg_datalen = 50` and no flag). A datagram that fills `room` exactly arrives whole;
/// one byte more and it shows.
pub fn received_len(copied: usize, room: usize) -> Option<usize> {
    (copied <= room).then_some(copied)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A utun read that comes back with `r` every time, its prefix `prefix` and the
    /// packet `body` written when it has bytes; how often it was called is `calls`.
    fn reader<'a>(
        r: impl Fn() -> std::io::Result<usize> + 'a,
        prefix: [u8; PREFIX_LEN],
        body: &'a [u8],
        calls: &'a std::cell::Cell<u64>,
    ) -> impl FnMut(&mut [u8; PREFIX_LEN], &mut [u8]) -> std::io::Result<usize> + 'a {
        move |p, pkt| {
            calls.set(calls.get() + 1);
            assert!(
                calls.get() <= 1_000,
                "read again and again: the loop would spin"
            );
            let n = r()?;
            *p = prefix;
            let b = n.saturating_sub(PREFIX_LEN).min(body.len());
            pkt[..b].copy_from_slice(&body[..b]);
            Ok(n)
        }
    }

    /// Every plain utun read's outcome is counted, and only the kernel's would-block is
    /// "nothing waiting". A read of 0 bytes (macOS 26's utun, whose loop spun) is an
    /// error at the first call, counted as such; a device that hands over only malformed
    /// reads ends the call after [`SKIP_MAX`] with an error, not a would-block.
    #[test]
    fn every_utun_read_outcome_is_counted_and_a_read_of_nothing_is_an_error() {
        use std::cell::Cell;
        use std::io::{Error, ErrorKind};
        let v4 = AF_INET.to_be_bytes();
        let ping = [
            0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        let mut pkt = [0u8; 64];
        // A packet.
        let (calls, mut c) = (Cell::new(0), UtunReads::default());
        let n = read_utun_packet(reader(|| Ok(24), v4, &ping, &calls), &mut pkt, &mut c);
        assert_eq!(n.unwrap(), 20);
        assert_eq!(&pkt[..20], &ping[..]);
        assert_eq!((c.read_calls, c.reads), (1, 1));
        // Nothing waiting.
        let (calls, mut c) = (Cell::new(0), UtunReads::default());
        let r = read_utun_packet(
            reader(|| Err(ErrorKind::WouldBlock.into()), v4, &ping, &calls),
            &mut pkt,
            &mut c,
        );
        assert_eq!(r.unwrap_err().kind(), ErrorKind::WouldBlock);
        assert_eq!((c.read_calls, c.empty_reads), (1, 1));
        // A read of 0 bytes: an error at once, counted, and read no more.
        let (calls, mut c) = (Cell::new(0), UtunReads::default());
        let r = read_utun_packet(reader(|| Ok(0), v4, &ping, &calls), &mut pkt, &mut c);
        assert_eq!(r.unwrap_err().kind(), ErrorKind::UnexpectedEof);
        assert_eq!(calls.get(), 1);
        assert_eq!(
            c,
            UtunReads {
                read_calls: 1,
                closed_reads: 1,
                ..UtunReads::default()
            }
        );
        // Only malformed reads (shorter than the prefix; a family that is not the
        // packet's): SKIP_MAX of them, then an error that is not a would-block.
        for (len, prefix) in [(3, v4), (24, AF_INET6.to_be_bytes())] {
            let (calls, mut c) = (Cell::new(0), UtunReads::default());
            let r = read_utun_packet(reader(|| Ok(len), prefix, &ping, &calls), &mut pkt, &mut c);
            assert_eq!(r.unwrap_err().kind(), ErrorKind::InvalidData, "{len}");
            assert_eq!(calls.get(), SKIP_MAX as u64);
            assert_eq!(
                (c.bad_reads, c.skipped_out, c.empty_reads),
                (SKIP_MAX as u64, 1, 0),
                "{len}"
            );
        }
        // Interrupted is read again; another error is returned as it is.
        let tries = Cell::new(0);
        let (calls, mut c) = (Cell::new(0), UtunReads::default());
        let r = read_utun_packet(
            reader(
                || {
                    tries.set(tries.get() + 1);
                    if tries.get() == 1 {
                        Err(ErrorKind::Interrupted.into())
                    } else {
                        Err(Error::from_raw_os_error(9))
                    }
                },
                v4,
                &ping,
                &calls,
            ),
            &mut pkt,
            &mut c,
        );
        assert_eq!(r.unwrap_err().raw_os_error(), Some(9));
        assert_eq!(c.read_calls, 2);
    }

    /// One control message in Darwin's layout.
    fn cmsg(level: i32, ty: i32, data: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&((CMSG_HDR + data.len()) as u32).to_ne_bytes());
        m.extend_from_slice(&level.to_ne_bytes());
        m.extend_from_slice(&ty.to_ne_bytes());
        m.extend_from_slice(data);
        m.resize(cmsg_align(m.len()), 0);
        m
    }

    #[test]
    fn the_arrival_address_is_read_after_other_messages_and_malformed_ones_stop_it() {
        let mut v4 = cmsg(IPPROTO_IP, IP_RECVTOS, &[0x2e]);
        v4.extend(cmsg(IPPROTO_IP, IP_RECVDSTADDR, &[198, 18, 0, 7]));
        assert_eq!(recv_dst(&v4, false), Some("198.18.0.7".parse().unwrap()));
        assert_eq!(recv_dst(&v4, true), None, "no IPv6 message");
        let mut info = [0u8; 20];
        info[..16].copy_from_slice(&"2001:2::7".parse::<Ipv6Addr>().unwrap().octets());
        let mut v6 = cmsg(IPPROTO_IPV6, IPV6_TCLASS, &[1, 0, 0, 0]);
        v6.extend(cmsg(IPPROTO_IPV6, IPV6_PKTINFO, &info));
        assert_eq!(recv_dst(&v6, true), Some("2001:2::7".parse().unwrap()));
        // Short data, a length past the end, an empty buffer: nothing, and no panic.
        assert_eq!(
            recv_dst(&cmsg(IPPROTO_IP, IP_RECVDSTADDR, &[1, 2]), false),
            None
        );
        let mut bad = v4.clone();
        bad[0..4].copy_from_slice(&999u32.to_ne_bytes());
        assert_eq!(recv_dst(&bad, false), None);
        assert_eq!(recv_dst(&[], false), None);
        for cut in 0..v6.len() {
            let _ = recv_dst(&v6[..cut], true);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_arrival_address_values_are_darwins() {
        assert_eq!(IP_RECVDSTADDR, libc::IP_RECVDSTADDR);
        assert_eq!(IPV6_RECVPKTINFO, libc::IPV6_RECVPKTINFO);
        assert_eq!(IPV6_PKTINFO, libc::IPV6_PKTINFO);
    }

    #[test]
    fn the_prefix_follows_the_ip_version_and_reads_back() {
        let v4 = [0x45u8, 0, 0, 20];
        let v6 = [0x60u8, 0, 0, 0];
        assert_eq!(prefix_for(&v4), Some([0, 0, 0, 2]));
        assert_eq!(prefix_for(&v6), Some([0, 0, 0, 30]));
        assert_eq!(prefix_for(&[]), None);
        assert_eq!(prefix_for(&[0x50]), None);
        assert_eq!(read_prefix([0, 0, 0, 2], &v4), Ok(Family::V4));
        assert_eq!(read_prefix([0, 0, 0, 30], &v6), Ok(Family::V6));
        assert_eq!(read_prefix([0, 0, 0, 2], &v6), Err(PrefixError::Version));
        assert_eq!(read_prefix([0, 0, 0, 30], &v4), Err(PrefixError::Version));
        assert_eq!(read_prefix([0, 0, 0, 30], &[]), Err(PrefixError::Short));
        // Linux's AF_INET6 (10), and the family in host order on a little-endian machine.
        assert_eq!(
            read_prefix([0, 0, 0, 10], &v6),
            Err(PrefixError::Family(10))
        );
        assert_eq!(
            read_prefix([30, 0, 0, 0], &v6),
            Err(PrefixError::Family(30 << 24))
        );
    }

    #[test]
    fn addresses_round_trip_in_the_bsd_layout() {
        for a in [
            "198.18.0.1:4500".parse::<SocketAddr>().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            "[2001:2::1]:65535".parse().unwrap(),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 9, 7, 3)),
        ] {
            let s = SockAddr::new(&a);
            assert_eq!(usize::from(s.b[0]), s.len as usize);
            assert_eq!(s.get(s.len as usize), Some(a));
            // A name the kernel says is shorter than its family needs is no address.
            assert_eq!(s.get(s.len as usize - 1), None);
        }
        let v4 = SockAddr::new(&"198.18.0.1:4500".parse().unwrap());
        assert_eq!(&v4.b[..8], &[16, 2, 0x11, 0x94, 198, 18, 0, 1]);
        assert_eq!(SockAddr::EMPTY.get(28), None);
        assert_eq!(decode(&[], 0), None);
        assert_eq!(decode(&[16, 2], 16), None, "namelen past the buffer");
    }

    /// The control messages: what `put_tos` writes is what a receive's IPv6 message looks
    /// like; IPv4's comes back as one byte of type `IP_RECVTOS`; a message before it is
    /// skipped; and garbage of every length is read safely.
    #[test]
    fn tos_control_messages_write_and_read_back() {
        let mut b = [0u8; 64];
        assert_eq!(put_tos(&mut b, true, 0xb9), CMSG_INT_SPACE);
        assert_eq!(recv_tos(&b[..16], true), Some(0xb9));
        assert_eq!(
            recv_tos(&b[..16], false),
            None,
            "an IPv6 message is not IPv4's"
        );
        assert_eq!(recv_tos(&b[..15], true), None, "cut short");
        // IPv4 on receive: a 13-byte message of type IP_RECVTOS, padded to 16.
        let mut r = [0u8; 32];
        r[0..4].copy_from_slice(&13u32.to_ne_bytes());
        r[4..8].copy_from_slice(&IPPROTO_IP.to_ne_bytes());
        r[8..12].copy_from_slice(&IP_RECVTOS.to_ne_bytes());
        r[12] = 0x03;
        assert_eq!(recv_tos(&r[..16], false), Some(3));
        // After another message (one of 12 + 8 bytes).
        let mut two = [0u8; 48];
        two[0..4].copy_from_slice(&20u32.to_ne_bytes());
        two[4..8].copy_from_slice(&0xffffi32.to_ne_bytes());
        two[20..36].copy_from_slice(&r[..16]);
        assert_eq!(recv_tos(&two[..36], false), Some(3));
        // What a send writes for IPv4 (an int of IP_TOS) reads back too.
        put_tos(&mut b, false, 2);
        assert_eq!(recv_tos(&b[..16], false), Some(2));
        for len in 0..48 {
            let junk = [0xffu8; 48];
            assert_eq!(recv_tos(&junk[..len], false), None);
            let mut one = [0u8; 48];
            one[0..4].copy_from_slice(&1u32.to_ne_bytes());
            assert_eq!(recv_tos(&one[..len], true), None);
        }
    }

    #[test]
    fn a_datagram_longer_than_its_room_shows_by_the_spare_byte() {
        assert_eq!(received_len(0, 2048), Some(0));
        assert_eq!(received_len(2048, 2048), Some(2048));
        assert_eq!(received_len(2049, 2048), None);
    }
}
