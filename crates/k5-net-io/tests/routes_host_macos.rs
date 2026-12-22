//! Routes, the table reader, the clash check and the event socket against a real utun
//! on a Mac, by `PF_ROUTE`. They need root, and are compiled only with the
//! `host-tun-tests` feature; with it on, not being root is a failure, never a skip. Run
//! them as says, one at a time.
//!
//! Each test makes its own utun, with 198.18.6N.1/24 and 2001:2:0:6N::1/64, and routes
//! 198.19.6N.0/24 and 2001:2:0:16N::/64 through it. It refuses to run if any interface
//! has an address in 198.18.0.0/15 or 2001:2::/48, or any route overlaps them. It never
//! touches a default route or another interface.
//!
//! **The table is left as it was.** Each test reads the table before and after (with
//! its utun closed) and compares the two, leaving out the kernel's own churn: entries
//! the kernel cloned or learned (`RTF_WASCLONED`, `RTF_LLINFO`, `RTF_DYNAMIC`:
//! neighbours, path caches, redirects), compared by destination, gateway and interface
//! (flags and metrics change on their own). Any other difference fails the test, and
//! is printed; so does any route left inside the test ranges (a default route holds
//! every range and is not one).
//!
//! **Packets.** A datagram is sent without scoping it to the utun only after the
//! kernel's own lookup says the destination goes through the utun; otherwise it is
//! scoped (`IP_BOUND_IF`), so nothing the test sends can leave by another interface.

#![cfg(all(target_os = "macos", feature = "host-tun-tests"))]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use k5net_io::VNET_HDR_LEN;
use k5net_io::macos::route::{self, Monitor, RouteForm};
use k5net_io::macos::{self, Utun, wait_readable};
use k5net_io::pfroute::{RTF_DYNAMIC, RTF_LLINFO, RTF_WASCLONED};
use k5net_io::route::{Change, Prefix, Route, RouteError};

fn test_ranges() -> [Prefix; 2] {
    [
        "198.18.0.0/15".parse().unwrap(),
        "2001:2::/48".parse().unwrap(),
    ]
}

/// The stable part of the table: no cloned or learned entries, each by destination,
/// gateway and interface name, sorted.
fn stable(t: &[Route]) -> Vec<String> {
    let churn = (RTF_WASCLONED | RTF_LLINFO | RTF_DYNAMIC) as u32;
    let mut v: Vec<String> = t
        .iter()
        .filter(|r| r.flags & churn == 0)
        .map(|r| format!("{} via {:?} dev {:?}", r.dst, r.gateway, r.ifname))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Refuses to run without root, if the test ranges are in use, or if a route overlaps
/// them; returns the table's stable part before the test.
fn guard() -> Vec<String> {
    assert!(macos::is_root(), "not root: run these tests as RUN.md says");
    for (name, a) in macos::interfaces().expect("getifaddrs") {
        if let Some(a) = a {
            assert!(
                !test_ranges().iter().any(|p| p.contains(a)),
                "{name} already has {a}, in a test range: refusing to run"
            );
        }
    }
    for p in test_ranges() {
        let c = route::clashes(&p, None).expect("the table");
        assert!(c.is_empty(), "routes overlap {p}: refusing to run: {c:?}");
    }
    stable(&route::table().expect("the table"))
}

/// True if all of `r` is in `p`: same family, no shorter, and its network in `p`.
fn inside(r: &Prefix, p: &Prefix) -> bool {
    r.is_ipv6() == p.is_ipv6() && r.length() >= p.length() && p.contains(r.addr())
}

/// The table after the test (its utun closed) is the table before it, by [`stable`],
/// and no route is left inside the test ranges.
fn table_as_before(before: &[String]) {
    // The kernel removes a closed utun's routes as it detaches it; give it a moment.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let t = route::table().expect("the table");
        let after = stable(&t);
        // Routes inside a test range: not the default routes, which hold every range.
        let left: Vec<&Route> = t
            .iter()
            .filter(|r| test_ranges().iter().any(|p| inside(&r.dst, p)))
            .collect();
        if after == before && left.is_empty() {
            println!(
                "PASS the table is as it was ({} stable entries)",
                after.len()
            );
            return;
        }
        if Instant::now() > deadline {
            let gone: Vec<&String> = before.iter().filter(|r| !after.contains(r)).collect();
            let new: Vec<&String> = after.iter().filter(|r| !before.contains(r)).collect();
            panic!(
                "the table changed: gone {gone:?}, new {new:?}, left in the test ranges {left:?}"
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Dev {
    utun: Utun,
    index: u32,
    v4: Ipv4Addr,
    v6: Ipv6Addr,
}

impl Dev {
    fn local(&self, v6: bool) -> IpAddr {
        if v6 { self.v6.into() } else { self.v4.into() }
    }

    fn close(self) {
        let name = self.utun.name().to_owned();
        drop(self.utun);
        let deadline = Instant::now() + Duration::from_secs(5);
        while macos::if_index(&name).is_ok() {
            assert!(
                Instant::now() < deadline,
                "{name} still there 5 s after close"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// A utun with its addresses (the IPv4 far end is itself, as `Utun::set_ipv4` sets it:
/// ), up.
fn dev(n: u8, up: bool) -> Dev {
    let utun = Utun::open().expect("open a utun");
    let index = utun.index().expect("the utun's index");
    let v4 = Ipv4Addr::new(198, 18, 60 + n, 1);
    let v6 = Ipv6Addr::new(0x2001, 2, 0, 0x60 + u16::from(n), 0, 0, 0, 1);
    utun.set_mtu(1400).expect("SIOCSIFMTU");
    if up {
        utun.set_ipv4(v4, 24).expect("SIOCAIFADDR");
        utun.set_ipv6(v6, 64).expect("SIOCAIFADDR_IN6");
        utun.set_up().expect("SIOCSIFFLAGS");
    }
    println!("{}: index {index}", utun.name());
    Dev {
        utun,
        index,
        v4,
        v6,
    }
}

fn routed(n: u8, v6: bool) -> (Prefix, IpAddr) {
    if v6 {
        let s = 0x160 + u16::from(n);
        (
            Prefix::new(Ipv6Addr::new(0x2001, 2, 0, s, 0, 0, 0, 0).into(), 64).unwrap(),
            Ipv6Addr::new(0x2001, 2, 0, s, 0, 0, 0, 7).into(),
        )
    } else {
        (
            Prefix::new(Ipv4Addr::new(198, 19, 60 + n, 0).into(), 24).unwrap(),
            Ipv4Addr::new(198, 19, 60 + n, 7).into(),
        )
    }
}

fn ip_dst(p: &[u8]) -> Option<IpAddr> {
    match p.first()? >> 4 {
        4 if p.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&p[16..20]).ok()?)),
        6 if p.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&p[24..40]).ok()?)),
        _ => None,
    }
}

/// True if a packet to `to` comes out of the utun within 3 s.
fn came_out(u: &mut Utun, to: IpAddr) -> bool {
    let mut buf = vec![0u8; 16_384];
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match u.read_packet(&mut buf) {
            Ok(n) if ip_dst(&buf[VNET_HDR_LEN..n]) == Some(to) => return true,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wait_readable(&[u.as_fd()], 100).expect("poll");
            }
            Err(e) => panic!("utun read: {e}"),
        }
    }
    false
}

/// What one form did for one family.
#[derive(Debug)]
struct Measured {
    form: RouteForm,
    v6: bool,
    added: Result<(), String>,
    in_table: Option<String>,
    lookup_via_utun: bool,
    packet_through: bool,
    scoped_packet_through: bool,
}

/// Each form of route through a utun, both families: whether the kernel takes it, what
/// the table and the kernel's lookup then say, and whether a datagram to an address in
/// it comes out of the utun (unscoped, when the lookup says it goes there; scoped to
/// the utun otherwise). The `Link` form must route both families, unscoped: that is
/// the form `add_route` callers use. Adding it twice is `Exists`; removing it twice is
/// `NotFound`. The table is as before at the end.
#[test]
fn routes_through_a_utun_in_each_form() {
    let before = guard();
    let mut d = dev(1, true);
    let name = d.utun.name().to_owned();
    let mut all = Vec::new();
    for form in [RouteForm::Link, RouteForm::IfScope] {
        for v6 in [false, true] {
            let (p, at) = routed(1, v6);
            let mut m = Measured {
                form,
                v6,
                added: route::add_route(&p, d.index, form).map_err(|e| e.to_string()),
                in_table: None,
                lookup_via_utun: false,
                packet_through: false,
                scoped_packet_through: false,
            };
            if m.added.is_ok() {
                if form == RouteForm::Link {
                    let e = route::add_route(&p, d.index, form).unwrap_err();
                    assert!(matches!(e, RouteError::Exists), "adding again: {e:?}");
                }
                let t = route::table().expect("the table");
                m.in_table = t
                    .iter()
                    .find(|r| r.dst == p)
                    .map(|r| format!("{r} flags {:#x}", r.flags));
                m.lookup_via_utun = route::lookup(at).is_ok_and(|r| r.index == d.index);
                let s = UdpSocket::bind(SocketAddr::new(d.local(v6), 0)).expect("bind");
                if m.lookup_via_utun {
                    s.send_to(b"k5net routes", SocketAddr::new(at, 9))
                        .expect("send");
                    m.packet_through = came_out(&mut d.utun, at);
                }
                macos::bind_to_interface(&s, v6, d.index).expect("IP_BOUND_IF");
                if s.send_to(b"k5net routes", SocketAddr::new(at, 9)).is_ok() {
                    m.scoped_packet_through = came_out(&mut d.utun, at);
                }
                route::delete_route(&p, d.index, form).expect("RTM_DELETE");
                let e = route::delete_route(&p, d.index, form).unwrap_err();
                assert!(matches!(e, RouteError::NotFound), "removing again: {e:?}");
                let t = route::table().expect("the table");
                assert!(
                    !t.iter().any(|r| r.dst == p && r.index == d.index),
                    "{p} still there"
                );
            }
            println!(
                "ROUTE FORM {:?} {}: {m:?}",
                m.form,
                if m.v6 { "IPv6" } else { "IPv4" }
            );
            all.push(m);
        }
    }
    d.close();
    table_as_before(&before);
    for m in all.iter().filter(|m| m.form == RouteForm::Link) {
        assert!(
            m.added.is_ok() && m.in_table.is_some() && m.lookup_via_utun && m.packet_through,
            "the Link form through {name} failed: {m:?}"
        );
    }
    println!("PASS the Link form routes both families through {name}, unscoped");
}

/// The clash check sees a route the test added, both ways, not a prefix next to it, and
/// not the route when the utun is named as the tunnel.
#[test]
fn the_clash_check_sees_a_route_the_test_added() {
    let before = guard();
    let d = dev(2, true);
    for v6 in [false, true] {
        let (p, _) = routed(2, v6);
        route::add_route(&p, d.index, RouteForm::Link).expect("RTM_ADD");
        let (wide, inside, next): (Prefix, Prefix, Prefix) = if v6 {
            (
                "2001:2::/48".parse().unwrap(),
                "2001:2:0:162:8000::/65".parse().unwrap(),
                "2001:2:0:163::/64".parse().unwrap(),
            )
        } else {
            (
                "198.19.0.0/16".parse().unwrap(),
                "198.19.62.128/25".parse().unwrap(),
                "198.19.63.0/24".parse().unwrap(),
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
                .any(|r| r.dst == p)
        );
        assert!(
            !route::clashes(&next, None)
                .unwrap()
                .iter()
                .any(|r| r.dst == p)
        );
        let own = route::clashes(&wide, Some(d.index)).unwrap();
        assert!(own.iter().all(|r| r.index != d.index), "{own:?}");
        route::delete_route(&p, d.index, RouteForm::Link).expect("RTM_DELETE");
    }
    d.close();
    table_as_before(&before);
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

/// The event socket reports the utun's addresses and its link state with the tunnel
/// filter off; with it on, the same kinds of change on the utun are skipped and
/// counted. What `PF_ROUTE` carries on a real Mac is printed either way.
#[test]
fn events_for_the_utun_with_the_filter_off_and_on() {
    let before = guard();
    let mut m = Monitor::open().expect("the event socket");
    let d = dev(3, false);
    let i = d.index;
    let (v4, v6) = (IpAddr::V4(d.v4), IpAddr::V6(d.v6));
    d.utun.set_ipv4(d.v4, 24).expect("SIOCAIFADDR");
    d.utun.set_ipv6(d.v6, 64).expect("SIOCAIFADDR_IN6");
    d.utun.set_up().expect("SIOCSIFFLAGS");
    let addrs = |s: &[Change]| {
        s.contains(&Change::Address {
            index: i,
            addr: v4,
            present: true,
        }) && s.contains(&Change::Address {
            index: i,
            addr: v6,
            present: true,
        })
    };
    let link = |s: &[Change]| {
        s.iter()
            .any(|c| matches!(c, Change::Link { index, .. } if *index == i))
    };
    let seen = watch(&mut m, 5, |s| addrs(s) && link(s));
    println!("filter off: {seen:?}; {:?}", m.stats());
    assert!(
        addrs(&seen),
        "an address of the utun was not reported: {seen:?}; {:?}; {:?}",
        m.stats(),
        m.last_refused()
    );
    assert!(
        link(&seen),
        "the utun's link coming up was not reported: {seen:?}; {:?}",
        m.stats()
    );
    assert_eq!(m.stats().malformed, 0, "{:?}", m.last_refused());
    println!(
        "PASS filter off: both addresses and the link of {}",
        d.utun.name()
    );

    m.set_ignore(Some(i));
    let own0 = m.stats().own;
    d.utun
        .set_ipv6(Ipv6Addr::new(0x2001, 2, 0, 0x63, 0, 0, 0, 2), 64)
        .expect("a second IPv6 address");
    d.utun.set_down().expect("down");
    d.utun.set_up().expect("up");
    let seen = watch(&mut m, 3, |_| false);
    let about_utun: Vec<&Change> = seen
        .iter()
        .filter(|c| match c {
            Change::Address { index, .. } | Change::Link { index, .. } => *index == i,
            Change::DefaultRoute => false,
        })
        .collect();
    println!("filter on: {seen:?}; skipped {}", m.stats().own - own0);
    assert!(
        about_utun.is_empty(),
        "changes on the utun came through: {about_utun:?}"
    );
    assert!(m.stats().own - own0 >= 2, "{:?}", m.stats());
    assert_eq!(m.stats().malformed, 0, "{:?}", m.last_refused());
    println!("PASS filter on: nothing about the utun came through");
    // After a loss the loop reads everything again: the utun is left out while it is
    // the tunnel, and is there with its addresses when it is not.
    let snap = m.resync().expect("resync");
    assert!(snap.links.iter().all(|(x, _)| *x != i), "{snap:?}");
    m.set_ignore(None);
    let snap = m.resync().expect("resync");
    assert!(snap.links.iter().any(|(x, _)| *x == i), "{snap:?}");
    assert!(
        snap.addrs.contains(&(i, v4)) && snap.addrs.contains(&(i, v6)),
        "{snap:?}"
    );
    println!(
        "PASS resync: {} links, {} addresses",
        snap.links.len(),
        snap.addrs.len()
    );
    d.close();
    table_as_before(&before);
}
