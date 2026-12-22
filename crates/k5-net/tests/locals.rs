//! The local addresses the daemon gives its path manager, and the kind of each one's
//! interface (Paths §7.1a): "the addresses of other tunnels and
//! point-to-point interfaces" are never host candidates, and a tunnel's are never a path's
//! source. The kind is the event socket's (`k5net_io`'s `Monitor::link_kind`): read from
//! the link messages and full reads, and given to `compute_locals`.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::net::IpAddr;

use common::*;
use k5net_daemon::dataplane::{Dataplane, Settings};
use k5net_daemon::keyfile::NodeKey;
use k5net_daemon::random::OsEntropy;
use k5net_io::route::{Change, Changes, LinkKind};
use k5net_path::IfaceKind;

type Loop = Dataplane<FakeTun, OsEntropy>;

/// A data loop whose one lane socket is bound to the unspecified address: its local
/// addresses are the interfaces' (`compute_locals`' second case).
fn unbound() -> Loop {
    let key = NodeKey::generate().unwrap();
    Dataplane::new(
        &key,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
        FakeTun::default(),
        &["0.0.0.0:0".parse().unwrap()],
        Vec::new(),
        OsEntropy,
        0,
    )
    .unwrap()
}

/// An IP in the path manager's 16-byte form (IPv4 mapped).
fn ip16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => a.octets(),
    }
}

/// The local address `ip`'s kind and whether paths may start there, if it is one.
fn local(l: &Loop, ip: &str) -> Option<(IfaceKind, bool)> {
    let ip = ip16(ip.parse().unwrap());
    let locals = l.locals();
    let found: Vec<(IfaceKind, bool)> = locals
        .iter()
        .filter(|x| x.addr.ip == ip)
        .map(|x| (x.kind, x.sends()))
        .collect();
    assert!(found.len() <= 1, "{locals:?}");
    found.first().copied()
}

fn kind_of(l: &Loop, ip: &str) -> Option<IfaceKind> {
    local(l, ip).map(|x| x.0)
}

/// Addresses on a tunnel, a point-to-point link, a normal one and one whose kind no
/// message said: each local address has its interface's kind; a link's kind that changes
/// changes it; the path manager lists only the normal ones' (`Local::sends` and §7.1's
/// host candidates follow the kind).
#[test]
fn each_local_address_has_its_interfaces_kind() {
    let mut l = unbound();
    let mut c = Changes::new();
    for (index, ip) in [
        (5, "198.18.5.1"),
        (6, "198.18.6.1"),
        (7, "198.18.7.1"),
        (9, "198.18.9.1"),
    ] {
        c.push(Change::Address {
            index,
            addr: ip.parse().unwrap(),
            present: true,
        });
    }
    let kinds = [
        (5, LinkKind::Tunnel),
        (6, LinkKind::PointToPoint),
        (7, LinkKind::Normal),
    ];
    l.network_changed_with_kinds(&c, &kinds, 0);
    assert_eq!(kind_of(&l, "198.18.5.1"), Some(IfaceKind::Tunnel));
    assert_eq!(kind_of(&l, "198.18.6.1"), Some(IfaceKind::PointToPoint));
    assert_eq!(kind_of(&l, "198.18.7.1"), Some(IfaceKind::Normal));
    assert_eq!(
        kind_of(&l, "198.18.9.1"),
        Some(IfaceKind::Normal),
        "no kind said"
    );
    let sends: Vec<bool> = ["198.18.5.1", "198.18.6.1", "198.18.7.1"]
        .iter()
        .map(|ip| local(&l, ip).expect("a local address").1)
        .collect();
    assert_eq!(
        sends,
        vec![false, true, true],
        "a tunnel's address is no path's source"
    );
    // Interface 7 turns out to be another tunnel (its next link message says so).
    let mut c = Changes::new();
    c.push(Change::Link { index: 7, up: true });
    l.network_changed_with_kinds(&c, &[(7, LinkKind::Tunnel)], 1);
    assert_eq!(kind_of(&l, "198.18.7.1"), Some(IfaceKind::Tunnel));
    assert_eq!(kind_of(&l, "198.18.5.1"), Some(IfaceKind::Tunnel), "kept");
}

/// The real event socket on this machine: every local address the data loop has has the
/// kind of its interface as a full read of the kernel's links says it.
#[test]
fn the_event_sockets_kinds_reach_the_local_addresses() {
    #[cfg(target_os = "linux")]
    use k5net_io::linux::route::snapshot;
    #[cfg(target_os = "macos")]
    use k5net_io::macos::route::snapshot;
    let mut l = unbound();
    l.watch_network(None, 0).expect("the event socket");
    let snap = snapshot().expect("a full read");
    let locals = l.locals();
    assert!(
        !locals.is_empty(),
        "this machine has a usable address: {snap:?}"
    );
    for x in &locals {
        let index = snap
            .addrs
            .iter()
            .find(|(_, a)| ip16(*a) == x.addr.ip)
            .map(|(i, _)| *i)
            .unwrap_or_else(|| panic!("{x:?} is no interface address: {snap:?}"));
        let want = match snap.kinds.iter().find(|(i, _)| *i == index).map(|k| k.1) {
            Some(LinkKind::Tunnel) => IfaceKind::Tunnel,
            Some(LinkKind::PointToPoint) => IfaceKind::PointToPoint,
            Some(LinkKind::Loopback) => IfaceKind::Loopback,
            Some(LinkKind::Normal) | None => IfaceKind::Normal,
        };
        assert_eq!(x.kind, want, "{x:?} on interface {index}: {:?}", snap.kinds);
    }
    eprintln!(
        "LOCALS {} addresses; kinds {:?}",
        locals.len(),
        locals.iter().map(|x| x.kind).collect::<Vec<_>>()
    );
}
