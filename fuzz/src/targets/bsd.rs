//! Target 22: `k5-net-io`'s macOS byte layouts (`k5net_io::bsd`), on arbitrary bytes:
//! the 4-byte family prefix of a utun read, a BSD socket address as `recvmsg_x` writes
//! one back with its `msg_namelen`, and the length of a receive given its spare byte.
//! Plain code, so the target runs on every platform.
//!
//! Besides the driver's oracles:
//! - a prefix is accepted only if it names the family of the packet's IP version, and
//!   then it is exactly the prefix the crate would write for that packet; and the
//!   prefix the crate writes for any packet is accepted back;
//! - an address is read only from the bytes `namelen` covers, and the address read,
//!   written again, reads back as the same address;
//! - a receive is whole exactly when it copied no more than its room.

use std::net::SocketAddr;

use k5net_io::bsd::{self, Family, PREFIX_LEN, SockAddr};

use crate::Target;
use crate::mutate::Shape;
use crate::reach::{Reached, hit};

fn frames(data: &[u8]) {
    // The utun prefix: the first four bytes, then the packet.
    if data.len() >= PREFIX_LEN {
        let prefix = [data[0], data[1], data[2], data[3]];
        let pkt = &data[PREFIX_LEN..];
        match bsd::read_prefix(prefix, pkt) {
            Ok(fam) => {
                hit(Reached::UtunPacket);
                let want = match fam {
                    Family::V4 => 4,
                    Family::V6 => 6,
                };
                assert_eq!(pkt[0] >> 4, want, "the family is the packet's version");
                assert_eq!(
                    bsd::prefix_for(pkt),
                    Some(prefix),
                    "the prefix written back"
                );
            }
            Err(_) => hit(Reached::UtunRefused),
        }
        if let Some(p) = bsd::prefix_for(pkt) {
            assert!(
                bsd::read_prefix(p, pkt).is_ok(),
                "a written prefix reads back"
            );
        }
    }
    // A socket address: `namelen` from the first byte (0..=40, so past 28 and past the
    // input too), the address from the bytes after it.
    if let Some((&n, rest)) = data.split_first() {
        let namelen = usize::from(n) % 41;
        match bsd::decode(rest, namelen) {
            Some(a) => {
                hit(Reached::AddrDecoded);
                assert!(namelen <= rest.len(), "read only what namelen covers");
                let s = SockAddr::new(&a);
                assert_eq!(s.get(s.len as usize), Some(a), "written again, read back");
                match a {
                    SocketAddr::V4(_) => assert!(namelen >= bsd::SOCKADDR_IN_LEN),
                    SocketAddr::V6(_) => assert!(namelen >= bsd::SOCKADDR_IN6_LEN),
                }
            }
            None => hit(Reached::AddrRefused),
        }
    }
    // A receive's length: two 16-bit numbers.
    if data.len() >= 4 {
        let copied = usize::from(u16::from_le_bytes([data[0], data[1]]));
        let room = usize::from(u16::from_le_bytes([data[2], data[3]]));
        assert_eq!(bsd::received_len(copied, room).is_some(), copied <= room);
    }
}

fn seeds() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    let mut ip4 = vec![0u8, 0, 0, 2, 0x45, 0, 0, 28];
    ip4.extend_from_slice(&[0; 20]);
    v.push(ip4);
    let mut ip6 = vec![0u8, 0, 0, 30, 0x60, 0, 0, 0];
    ip6.extend_from_slice(&[0; 36]);
    v.push(ip6);
    // A family that is not the packet's, Linux's AF_INET6, and a prefix alone.
    v.push(vec![0, 0, 0, 2, 0x60, 0, 0, 0]);
    v.push(vec![0, 0, 0, 10, 0x60, 0, 0, 0]);
    v.push(vec![0, 0, 0, 30]);
    // Addresses as the kernel writes them back, after their namelen.
    for a in [
        "198.18.0.1:4500".parse::<SocketAddr>().unwrap(),
        "[2001:2::1]:4500".parse().unwrap(),
    ] {
        let s = SockAddr::new(&a);
        let mut d = vec![s.len as u8];
        d.extend_from_slice(&s.b[..s.len as usize]);
        v.push(d);
    }
    v
}

/// The target.
pub fn targets() -> Vec<Target> {
    vec![Target {
        name: "bsd_frames",
        what: "k5-net-io: the macOS layouts (utun prefix, BSD socket address, a receive cut short); prefixes and addresses read back as written",
        run: frames,
        seeds,
        shape: Shape {
            fields: &[
                (0, 1),
                (0, 4),
                (1, 1),
                (2, 1),
                (3, 2),
                (4, 1),
                (5, 4),
                (9, 16),
            ],
            lengths: &[0, 1, 3, 4, 5, 16, 17, 28, 29, 40],
            max_len: 2048,
        },
        max_alloc: 0,
    }]
}
