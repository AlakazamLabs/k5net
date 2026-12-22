//! Routes, the table reader, the clash check and the event socket against a real TUN
//! device, by rtnetlink. They need `/dev/net/tun`, root and a throwaway network
//! namespace, and are compiled only with the `host-tun-tests` feature; with it on, a
//! missing device or the host's own namespace is a failure, never a skip. Run them
//! in a network namespace of their own (`unshare --net`), one at a
//! time.
//!
//! Each test makes its own device `k5rN` on 198.18.4N.1/24 and 2001:2:0:4N::1/64 and
//! routes 198.19.4N.0/24 and 2001:2:0:14N::/64 through it. Everything it changes is in
//! the namespace, which goes away with the process.

#![cfg(all(target_os = "linux", feature = "host-tun-tests"))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use k5net_io::VNET_HDR_LEN;
use k5net_io::linux::route::{self, Monitor};
use k5net_io::linux::{Offloads, Tun, TunQueue, wait_readable};
use k5net_io::route::{Change, Prefix, Route, RouteError};

/// Refuses to run outside a throwaway network namespace, or without the device.
fn guard() {
    let host = std::env::var("K5_HOST_NETNS")
        .expect("K5_HOST_NETNS is not set: run these tests as RUN.md says");
    let me = std::fs::read_link("/proc/self/ns/net").expect("readlink /proc/self/ns/net");
    assert_ne!(
        me.to_string_lossy(),
        host,
        "this is the host's network namespace"
    );
    assert!(
        std::path::Path::new("/dev/net/tun").exists(),
        "/dev/net/tun is missing"
    );
}

struct Dev {
    tun: Tun,
    index: u32,
    v4: Ipv4Addr,
    v6: Ipv6Addr,
}

fn dev(n: u8) -> Dev {
    guard();
    let tun = Tun::open(&format!("k5r{n}"), 1, Offloads::NONE).expect("open the TUN");
    let v4 = Ipv4Addr::new(198, 18, 40 + n, 1);
    let v6 = Ipv6Addr::new(0x2001, 2, 0, 0x40 + u16::from(n), 0, 0, 0, 1);
    tun.set_mtu(1400).expect("SIOCSIFMTU");
    tun.set_ipv4(v4, 24).expect("SIOCSIFADDR");
    tun.set_ipv6(v6, 64).expect("SIOCSIFADDR (IPv6)");
    tun.set_up().expect("SIOCSIFFLAGS");
    let index = tun.index().expect("SIOCGIFINDEX");
    println!("{}: index {index}, {v4}/24, {v6}/64", tun.name());
    Dev { tun, index, v4, v6 }
}

/// The prefix and an address in it that test `n` routes through its device.
fn routed(n: u8, v6: bool) -> (Prefix, IpAddr) {
    if v6 {
        let net = Ipv6Addr::new(0x2001, 2, 0, 0x140 + u16::from(n), 0, 0, 0, 0);
        let at = Ipv6Addr::new(0x2001, 2, 0, 0x140 + u16::from(n), 0, 0, 0, 7);
        (Prefix::new(net.into(), 64).unwrap(), at.into())
    } else {
        let net = Ipv4Addr::new(198, 19, 40 + n, 0);
        (
            Prefix::new(net.into(), 24).unwrap(),
            Ipv4Addr::new(198, 19, 40 + n, 7).into(),
        )
    }
}

fn find<'a>(t: &'a [Route], p: &Prefix, index: u32) -> Option<&'a Route> {
    t.iter().find(|r| r.dst == *p && r.index == index)
}

/// The IP destination of a raw TUN read (virtio header first), if it is IPv4 or IPv6.
fn ip_dst(raw: &[u8]) -> Option<IpAddr> {
    let p = raw.get(VNET_HDR_LEN..)?;
    match p.first()? >> 4 {
        4 if p.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&p[16..20]).ok()?)),
        6 if p.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&p[24..40]).ok()?)),
        _ => None,
    }
}

/// Reads packets until one is to `to`, or fails after 5 s.
fn read_to(q: &mut TunQueue, to: IpAddr) {
    let mut buf = vec![0u8; 65_536];
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut other = 0;
    loop {
        assert!(
            Instant::now() < deadline,
            "no packet to {to} came from the TUN in 5 s ({other} others)"
        );
        match q.read_packet(&mut buf) {
            Ok(n) if ip_dst(&buf[..n]) == Some(to) => return,
            Ok(_) => other += 1,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                wait_readable(&[q.as_fd()], 100).expect("poll");
            }
            Err(e) => panic!("TUN read: {e}"),
        }
    }
}

/// A route added through the TUN is in the table with the TUN's name, is what the kernel
/// looks up for an address in it, and carries a packet into the TUN; adding it again is
/// `Exists`; removing it takes it out of the table; removing it again is `NotFound`. Both
/// families.
#[test]
fn routes_go_through_the_tun() {
    let mut d = dev(1);
    let name = d.tun.name().to_owned();
    for v6 in [false, true] {
        let (p, at) = routed(1, v6);
        let local = if v6 {
            IpAddr::V6(d.v6)
        } else {
            IpAddr::V4(d.v4)
        };
        assert!(
            !route::lookup(at).is_ok_and(|r| r.index == d.index),
            "{at} goes through the TUN before the route is added"
        );
        route::add_route(&p, d.index).expect("RTM_NEWROUTE");
        let e = route::add_route(&p, d.index).unwrap_err();
        assert!(matches!(e, RouteError::Exists), "adding again: {e:?}");
        let t = route::table().expect("the dump");
        let r = find(&t, &p, d.index).unwrap_or_else(|| panic!("{p} is not in the table"));
        assert_eq!(r.ifname.as_deref(), Some(name.as_str()));
        assert_eq!((r.protocol, r.table, r.gateway), (4, 254, None));
        println!("in the table: {r}");
        let l = route::lookup(at).expect("RTM_GETROUTE");
        assert_eq!(l.index, d.index, "{at}: {l}");
        let s = UdpSocket::bind(SocketAddr::new(local, 0)).expect("bind on the TUN address");
        s.send_to(b"k5net routes", SocketAddr::new(at, 9))
            .expect("send");
        read_to(&mut d.tun.queues()[0], at);
        println!("PASS {p}: a packet to {at} came out of {name}");
        route::delete_route(&p, d.index).expect("RTM_DELROUTE");
        let e = route::delete_route(&p, d.index).unwrap_err();
        assert!(matches!(e, RouteError::NotFound), "removing again: {e:?}");
        let t = route::table().expect("the dump");
        assert!(find(&t, &p, d.index).is_none(), "{p} still in the table");
        assert!(!route::lookup(at).is_ok_and(|r| r.index == d.index));
    }
}

/// The clash check sees a route the test added, both ways (a prefix holding it, and one
/// inside it), not a prefix next to it, and not the route when the TUN is named as the
/// tunnel.
#[test]
fn the_clash_check_sees_a_route_the_test_added() {
    let d = dev(2);
    for v6 in [false, true] {
        let (p, _) = routed(2, v6);
        route::add_route(&p, d.index).expect("RTM_NEWROUTE");
        let (wide, inside, next): (Prefix, Prefix, Prefix) = if v6 {
            (
                "2001:2::/48".parse().unwrap(),
                "2001:2:0:142:8000::/65".parse().unwrap(),
                "2001:2:0:143::/64".parse().unwrap(),
            )
        } else {
            (
                "198.19.0.0/16".parse().unwrap(),
                "198.19.42.128/25".parse().unwrap(),
                "198.19.43.0/24".parse().unwrap(),
            )
        };
        let c = route::clashes(&wide, None).expect("clashes");
        for r in &c {
            println!("clash with {wide}: {r}");
        }
        assert!(c.iter().any(|r| r.dst == p), "{p} not a clash for {wide}");
        assert!(
            route::clashes(&inside, None)
                .unwrap()
                .iter()
                .any(|r| r.dst == p),
            "{p} not a clash for {inside}"
        );
        assert!(
            !route::clashes(&next, None)
                .unwrap()
                .iter()
                .any(|r| r.dst == p),
            "{p} a clash for {next}"
        );
        let own = route::clashes(&wide, Some(d.index)).unwrap();
        assert!(own.iter().all(|r| r.index != d.index), "{own:?}");
        route::delete_route(&p, d.index).expect("RTM_DELROUTE");
        assert!(
            !route::clashes(&wide, None)
                .unwrap()
                .iter()
                .any(|r| r.dst == p)
        );
    }
}

/// Reads the event socket for up to `secs` seconds, until `done` says it has seen what
/// it waits for; returns every change seen. Any message the parser refuses is printed
/// at once, in hex, with the counters.
fn watch(m: &mut Monitor, secs: u64, mut done: impl FnMut(&[Change]) -> bool) -> Vec<Change> {
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline && !done(&seen) {
        wait_readable(&[m.as_fd()], 100).expect("poll");
        let refused0 = m.stats().malformed + m.stats().lost;
        let c = *m.read().expect("read the event socket");
        if m.stats().malformed + m.stats().lost != refused0 {
            println!("REFUSED {:?}; {:?}", m.stats(), m.last_refused());
        }
        assert!(
            !c.lost(),
            "events lost: {:?}; {:?}",
            m.stats(),
            m.last_refused()
        );
        seen.extend_from_slice(c.as_slice());
    }
    seen
}

/// The event socket reports the TUN's link coming up, its addresses, and a default
/// route through it, with the tunnel filter off; with the filter on, the same kinds of
/// change on the TUN are skipped and counted.
#[test]
fn events_for_the_tunnel_with_the_filter_off_and_on() {
    guard();
    let mut m = Monitor::open().expect("the event socket");
    let (port, groups) = m.port().expect("getsockname");
    println!("event socket: port {port}, groups {groups:#x}");
    assert_ne!(port, 0, "the event socket is not bound");
    let d = dev(3);
    let (i, v4, v6) = (d.index, IpAddr::V4(d.v4), IpAddr::V6(d.v6));
    let wanted = |s: &[Change]| {
        s.contains(&Change::Address {
            index: i,
            addr: v4,
            present: true,
        }) && s.contains(&Change::Address {
            index: i,
            addr: v6,
            present: true,
        }) && s.contains(&Change::Link { index: i, up: true })
    };
    let seen = watch(&mut m, 5, wanted);
    println!("filter off, set-up: {seen:?}; {:?}", m.stats());
    assert!(
        wanted(&seen),
        "missing an address or the link: {seen:?}; {:?}; {:?}",
        m.stats(),
        m.last_refused()
    );
    let default: Prefix = "0.0.0.0/0".parse().unwrap();
    route::add_route(&default, i).expect("a default route in the namespace");
    let seen = watch(&mut m, 5, |s| s.contains(&Change::DefaultRoute));
    assert!(
        seen.contains(&Change::DefaultRoute),
        "{seen:?}; {:?}",
        m.stats()
    );
    route::delete_route(&default, i).expect("remove it");
    let seen = watch(&mut m, 5, |s| s.contains(&Change::DefaultRoute));
    assert!(
        seen.contains(&Change::DefaultRoute),
        "removal: {seen:?}; {:?}",
        m.stats()
    );
    println!("PASS filter off: addresses, link up, default route added and removed");

    m.set_ignore(Some(i));
    let own0 = m.stats().own;
    d.tun
        .set_ipv6(Ipv6Addr::new(0x2001, 2, 0, 0x43, 0, 0, 0, 2), 64)
        .expect("a second IPv6 address");
    d.tun.set_down().expect("down");
    d.tun.set_up().expect("up");
    route::add_route(&default, i).expect("a default route in the namespace");
    let seen = watch(&mut m, 3, |_| false);
    route::delete_route(&default, i).expect("remove it");
    println!("filter on: {seen:?}; skipped {}", m.stats().own - own0);
    assert!(
        seen.is_empty(),
        "changes on the TUN came through the filter: {seen:?}"
    );
    assert!(m.stats().own - own0 >= 3, "{:?}", m.stats());
    assert_eq!(m.stats().malformed, 0, "{:?}", m.last_refused());
    println!(
        "PASS filter on: nothing about {} came through",
        d.tun.name()
    );
    // After a loss the loop reads everything again: the TUN is left out while it is the
    // tunnel, and is there with its addresses when it is not.
    let snap = m.resync().expect("resync");
    assert!(snap.links.iter().all(|(x, _)| *x != i), "{snap:?}");
    m.set_ignore(None);
    // Taking the link down above removed its global IPv6 addresses: the kernel keeps
    // them over a down only with `keep_addr_on_down` (off by default), and it adds the
    // link-local one again when the link comes up. IPv4 addresses stay. So the snapshot
    // has the IPv4 address and not the IPv6 ones, until they are set again.
    let keep = std::fs::read_to_string(format!(
        "/proc/sys/net/ipv6/conf/{}/keep_addr_on_down",
        d.tun.name()
    ))
    .expect("keep_addr_on_down");
    println!("keep_addr_on_down: {}", keep.trim());
    let snap = m.resync().expect("resync");
    assert!(snap.links.contains(&(i, true)), "{snap:?}");
    assert!(snap.addrs.contains(&(i, v4)), "{snap:?}");
    if keep.trim().parse::<i32>().expect("a number") <= 0 {
        assert!(
            !snap.addrs.contains(&(i, v6)),
            "the global IPv6 address survived the link going down: {snap:?}"
        );
        println!("PASS the link's down removed its global IPv6 address, and resync agrees");
    }
    d.tun.set_ipv6(d.v6, 64).expect("the IPv6 address again");
    let snap = m.resync().expect("resync");
    assert!(
        snap.addrs.contains(&(i, v4)) && snap.addrs.contains(&(i, v6)),
        "{snap:?}"
    );
    println!(
        "PASS resync: {} links, {} addresses",
        snap.links.len(),
        snap.addrs.len()
    );
}

/// A dump too large for one datagram is read to its end: 1000 addresses on one device
/// (about 80 KB of `RTM_NEWADDR`, against a 32 KB receive buffer) come in several
/// datagrams, and the snapshot has every one of them.
#[test]
fn a_dump_of_several_datagrams_is_read_to_its_end() {
    let d = dev(5);
    let mut wanted = vec![IpAddr::V4(d.v4), IpAddr::V6(d.v6)];
    for k in 0..1000u16 {
        let a = Ipv6Addr::new(0x2001, 2, 0, 0x45, 0, 0, 1, 0x1000 + k);
        d.tun.set_ipv6(a, 128).expect("one more IPv6 address");
        wanted.push(IpAddr::V6(a));
    }
    let (_, datagrams) = route::dump_datagrams(k5net_io::netlink::Dump::Addresses)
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
    let missing: Vec<&IpAddr> = wanted
        .iter()
        .filter(|a| !snap.addrs.contains(&(d.index, **a)))
        .collect();
    assert!(missing.is_empty(), "missing from the snapshot: {missing:?}");
    println!(
        "PASS a dump of {} datagrams: all {} addresses of {} in the snapshot",
        datagrams.len(),
        wanted.len(),
        d.tun.name()
    );
}

/// A route through an interface index nothing has is refused as `NoDevice`.
#[test]
fn a_route_through_no_interface_is_refused() {
    guard();
    let (p, _) = routed(4, false);
    let e = route::add_route(&p, 0x7fff_fff0).unwrap_err();
    assert!(matches!(e, RouteError::NoDevice), "{e:?}");
}
