//! A link-and-address snapshot read from a dump too large for one datagram, in a
//! throwaway network namespace that needs no TUN: the namespace's loopback carries
//! 1000 IPv6 addresses, set up before the test by the caller (`ip`, inside the
//! namespace; HOST-TESTS.md, "The dump test"). Compiled only with `host-tun-tests`, and
//! with it on, the host's own namespace or a missing set-up is a failure, never a skip.

#![cfg(all(target_os = "linux", feature = "host-tun-tests"))]

use std::net::{IpAddr, Ipv6Addr};

use k5net_io::linux::link_index;
use k5net_io::linux::route::{self, Monitor};
use k5net_io::netlink::Dump;

/// The addresses the set-up puts on `lo`: 2001:2:0:45::1:1000 to 2001:2:0:45::1:13e7.
fn wanted() -> Vec<IpAddr> {
    (0..1000u16)
        .map(|k| IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 0x45, 0, 0, 1, 0x1000 + k)))
        .collect()
}

#[test]
fn a_dump_of_several_datagrams_is_read_to_its_end() {
    let host = std::env::var("K5_HOST_NETNS")
        .expect("K5_HOST_NETNS is not set: run this test as HOST-TESTS.md says");
    let me = std::fs::read_link("/proc/self/ns/net").expect("readlink /proc/self/ns/net");
    assert_ne!(
        me.to_string_lossy(),
        host,
        "this is the host's network namespace"
    );
    let lo = link_index("lo").expect("lo");
    let (_, datagrams) = route::dump_datagrams(Dump::Addresses)
        .expect("the dump")
        .expect("a consistent dump");
    println!(
        "address dump: {} datagrams, {} bytes",
        datagrams.len(),
        datagrams.iter().map(Vec::len).sum::<usize>()
    );
    assert!(datagrams.len() >= 2, "the dump fitted one datagram");
    let mut m = Monitor::open().expect("the event socket");
    let snap = m.resync().expect("resync");
    assert_eq!(snap.malformed, 0, "{:?}", snap.refused);
    let missing: Vec<IpAddr> = wanted()
        .into_iter()
        .filter(|a| !snap.addrs.contains(&(lo, *a)))
        .collect();
    assert!(
        missing.is_empty(),
        "{} of 1000 missing from the snapshot, the first {:?} (was the set-up run?)",
        missing.len(),
        missing.first()
    );
    println!(
        "PASS a dump of {} datagrams: all 1000 addresses of lo in the snapshot ({} in all)",
        datagrams.len(),
        snap.addrs.len()
    );
}
