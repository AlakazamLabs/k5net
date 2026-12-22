//! Target 23: `k5-net-io`'s routing messages, on arbitrary bytes: the rtnetlink parsers
//! (`k5net_io::netlink`) and the `PF_ROUTE` parsers (`k5net_io::pfroute`), each run on
//! the whole input as a datagram from the kernel, then their builders on fields taken
//! from it. Plain code, so the target runs on every platform.
//!
//! Besides the driver's oracles (no panic, no slow input, no allocation at all):
//! - every route parsed has a prefix no longer than its family's addresses and no host
//!   bits, and a gateway of the same family;
//! - an event read never holds more than `CHANGES_MAX` changes, nor counts more changes
//!   and refusals than messages; it loses the rest of a read at most once and says so
//!   (`Changes::lost`); a refusal is kept (`Refused`) exactly when there was one; and a
//!   second read of the same datagram counts the same messages, refusals and losses;
//! - a request built from the input parses back to the prefix, the interface and the
//!   gateway it was built from (netlink and `PF_ROUTE`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use k5net_io::fixtures;
use k5net_io::netlink::{self, RouteOp};
use k5net_io::pfroute::{self, Gateway};
use k5net_io::route::{CHANGES_MAX, Changes, MonitorStats, Prefix, REFUSED_KEEP, Refused, Route};

use crate::Target;
use crate::mutate::Shape;
use crate::reach::{Reached, hit};

fn check_route(r: &Route) {
    let max = if r.dst.is_ipv6() { 128 } else { 32 };
    assert!(r.dst.length() <= max, "a prefix longer than its family");
    assert_eq!(
        Prefix::new(r.dst.addr(), r.dst.length()),
        Some(r.dst),
        "host bits in a parsed prefix"
    );
    if let Some(g) = r.gateway {
        assert_eq!(
            g.is_ipv6(),
            r.dst.is_ipv6(),
            "a gateway of the other family"
        );
    }
}

fn check_events(changes: &Changes, st: &MonitorStats, refused: &Refused) {
    assert!(changes.as_slice().len() <= CHANGES_MAX);
    assert!(
        st.changes + st.own + st.repeats + st.malformed <= st.messages,
        "more changes and refusals than messages"
    );
    assert!(st.lost <= 1, "one read loses its rest at most once");
    if st.lost > 0 {
        assert!(changes.lost(), "a loss not reported");
    }
    assert_eq!(
        refused.is_empty(),
        st.malformed + st.lost == 0,
        "a refusal not kept, or kept without one"
    );
    assert!(refused.bytes().len() <= REFUSED_KEEP && refused.bytes().len() <= refused.len());
}

fn as_netlink(data: &[u8]) {
    let mut refused = false;
    for m in netlink::messages(data) {
        let Ok(m) = m else {
            refused = true;
            break;
        };
        match netlink::parse_route(m.payload) {
            Ok(Some(r)) => {
                hit(Reached::NetlinkRoute);
                check_route(&r);
            }
            Ok(None) => {}
            Err(_) => refused = true,
        }
        match netlink::parse_addr(m.payload) {
            Ok(Some(_)) => hit(Reached::NetlinkAddr),
            Ok(None) => {}
            Err(_) => refused = true,
        }
        let _ = netlink::parse_link(m.payload);
        if let Ok(e) = netlink::error_code(m.payload) {
            assert!(e >= 0);
        }
    }
    if refused {
        hit(Reached::NetlinkRefused);
    }
    let mut changes = Changes::new();
    let mut st = MonitorStats::default();
    let mut links = netlink::LinkStates::new();
    let mut refused = Refused::new();
    netlink::events(
        data,
        Some(3),
        &mut links,
        &mut changes,
        &mut st,
        &mut refused,
    );
    check_events(&changes, &st, &refused);
    if st.malformed > 0 && st.lost == 0 && st.changes > 0 {
        hit(Reached::NetlinkSkipped);
    }
    // The same datagram again: every link state it leaves is known, so no link message
    // in it is a change unless the datagram itself changed one.
    let mut again = Changes::new();
    let mut st2 = MonitorStats::default();
    let mut refused2 = Refused::new();
    netlink::events(
        data,
        Some(3),
        &mut links,
        &mut again,
        &mut st2,
        &mut refused2,
    );
    check_events(&again, &st2, &refused2);
    assert_eq!(
        (st2.messages, st2.malformed, st2.lost),
        (st.messages, st.malformed, st.lost)
    );
}

fn as_pfroute(data: &[u8]) {
    let mut refused = false;
    for m in pfroute::messages(data) {
        let Ok(m) = m else {
            refused = true;
            break;
        };
        match pfroute::parse_rt(m) {
            Ok(rt) => match pfroute::route_of(&rt) {
                Ok(Some(r)) => {
                    hit(Reached::PfRoute);
                    check_route(&r);
                }
                Ok(None) => {}
                Err(_) => refused = true,
            },
            Err(_) => refused = true,
        }
        if m.len() >= pfroute::IFA_MSGHDR_LEN
            && (m[3] == pfroute::RTM_NEWADDR || m[3] == pfroute::RTM_DELADDR)
            && let Ok(Some(_)) = pfroute::ifaddr(m)
        {
            hit(Reached::PfAddr);
        }
    }
    if refused {
        hit(Reached::PfRefused);
    }
    for v6 in [false, true] {
        if let Ok(len) = pfroute::mask_len(data, v6) {
            assert!(len <= if v6 { 128 } else { 32 });
        }
    }
    let _ = pfroute::sa_ip(data);
    let _ = pfroute::ifinfo(data);
    let mut changes = Changes::new();
    let mut st = MonitorStats::default();
    let mut refused = Refused::new();
    pfroute::events(data, Some(3), &mut changes, &mut st, &mut refused);
    check_events(&changes, &st, &refused);
    if st.malformed > 0 && st.lost == 0 && st.changes > 0 {
        hit(Reached::PfSkipped);
    }
}

/// A prefix, an interface and a gateway from the input's first 38 bytes.
fn fields(data: &[u8]) -> Option<(Prefix, u32, IpAddr)> {
    let d = data.get(..38)?;
    let v6 = d[0] & 1 == 1;
    let mut a = [0u8; 16];
    a.copy_from_slice(&d[2..18]);
    let mut g = [0u8; 16];
    g.copy_from_slice(&d[22..38]);
    let (addr, gw, max) = if v6 {
        (
            IpAddr::V6(Ipv6Addr::from(a)),
            IpAddr::V6(Ipv6Addr::from(g)),
            129,
        )
    } else {
        (
            IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])),
            IpAddr::V4(Ipv4Addr::new(g[0], g[1], g[2], g[3])),
            33,
        )
    };
    let p = Prefix::new(addr, d[1] % max)?;
    let index = u32::from_le_bytes([d[18], d[19], d[20], d[21]]);
    Some((p, index, gw))
}

/// `a` as the kernel's layout gives it back: an IPv6 link-local or scoped multicast
/// address loses its bytes 2 and 3, where the kernel embeds the interface (KAME).
fn descoped(a: IpAddr) -> IpAddr {
    let mut sa = [0u8; 28];
    match a {
        IpAddr::V4(_) => a,
        IpAddr::V6(v6) => {
            sa[0] = 28;
            sa[1] = 30;
            sa[8..24].copy_from_slice(&v6.octets());
            pfroute::sa_ip(&sa).expect("an IPv6 address")
        }
    }
}

fn round_trips(data: &[u8]) {
    let Some((p, index, gw)) = fields(data) else {
        return;
    };
    // netlink: the request's own payload is a struct rtmsg and its attributes.
    let mut b = [0u8; netlink::REQUEST_MAX];
    let op = if data[0] & 2 == 0 {
        RouteOp::Add
    } else {
        RouteOp::Delete
    };
    let n = netlink::route_request(&mut b, op, 7, &p, index, None).expect("room");
    let mut it = netlink::messages(&b[..n]);
    let m = it.next().expect("one message").expect("well formed");
    assert!(it.next().is_none());
    let r = netlink::parse_route(m.payload)
        .expect("parses")
        .expect("IP");
    assert_eq!((r.dst, r.index, r.table), (p, index, 254));
    // PF_ROUTE: a route through an interface, or a next hop.
    let mut b = [0u8; pfroute::MESSAGE_MAX];
    let index16 = index & 0xffff;
    let via_link = data[0] & 4 == 0;
    let g = if via_link {
        Gateway::Link(index16)
    } else {
        Gateway::Addr(gw)
    };
    let n = pfroute::route_message(
        &mut b,
        pfroute::RTM_ADD,
        9,
        99,
        &p,
        Some(g),
        pfroute::RTF_UP,
        0,
    )
    .expect("room");
    let m = pfroute::parse_rt(&b[..n]).expect("parses");
    assert!(pfroute::is_reply(&b[..n], pfroute::RTM_ADD, 9, 99));
    let r = pfroute::route_of(&m).expect("parses").expect("IP");
    assert_eq!(
        r.dst,
        Prefix::new(descoped(p.addr()), p.length()).expect("a prefix")
    );
    if via_link {
        assert_eq!((r.index, r.gateway), (index16, None));
    } else {
        assert_eq!(r.gateway, Some(descoped(gw)));
    }
}

fn routes(data: &[u8]) {
    as_netlink(data);
    as_pfroute(data);
    round_trips(data);
}

fn nl(ty: u16, flags: u16, body: &[u8]) -> Vec<u8> {
    let mut v = ((16 + body.len()) as u32).to_le_bytes().to_vec();
    v.extend_from_slice(&ty.to_le_bytes());
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    v.extend_from_slice(body);
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
    v
}

fn seeds() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    // netlink: route requests (a struct rtmsg each), a dump's end, an address, a link,
    // an acknowledgement.
    for p in ["198.18.4.0/24", "2001:2:0:9::/64", "0.0.0.0/0"] {
        let mut b = [0u8; netlink::REQUEST_MAX];
        let n = netlink::route_request(&mut b, RouteOp::Add, 1, &p.parse().unwrap(), 3, Some(9))
            .unwrap();
        v.push(b[..n].to_vec());
    }
    let mut d = Vec::new();
    let mut addr = vec![2, 24, 0, 0, 4, 0, 0, 0, 8, 0, 2, 0, 198, 18, 4, 1];
    d.extend_from_slice(&nl(netlink::RTM_NEWADDR, 0, &addr));
    let mut link = vec![0u8, 0, 0xfe, 0xff, 4, 0, 0, 0, 0x41, 0, 0, 0];
    link.extend_from_slice(&[0xff; 4]);
    d.extend_from_slice(&nl(netlink::RTM_NEWLINK, 0, &link));
    d.extend_from_slice(&nl(netlink::NLMSG_DONE, 2, &[0; 4]));
    v.push(d);
    addr[0] = 10;
    addr[8] = 20;
    addr.extend_from_slice(&[0; 12]);
    v.push(nl(netlink::RTM_DELADDR, 0, &addr));
    let mut ack = 0i32.to_le_bytes().to_vec();
    ack.extend_from_slice(&[0; 16]);
    v.push(nl(netlink::NLMSG_ERROR, 0, &ack));
    // Real kernel messages from a Linux dump (`k5net_io::fixtures::linux`), each alone,
    // then all in one datagram.
    let real = [
        fixtures::linux::LO_NEWLINK,
        fixtures::linux::LO_NEWADDR_V4,
        fixtures::linux::NEWADDR_V4,
        fixtures::linux::LO_NEWADDR_V6,
        fixtures::linux::NEWADDR_V6,
    ];
    let mut all = Vec::new();
    for h in real {
        let m = fixtures::bytes(h);
        all.extend_from_slice(&m);
        v.push(m);
    }
    v.push(all);
    // A body too short for its type, then a good link message: skipped by its length.
    let mut skip = nl(netlink::RTM_NEWADDR, 0, &[2, 24, 0, 0]);
    skip.extend_from_slice(&nl(netlink::RTM_NEWLINK, 0, &link));
    v.push(skip);
    // PF_ROUTE: requests, a lookup, an address, a link, and a fields seed for the round
    // trips with a next hop.
    let mut b = [0u8; pfroute::MESSAGE_MAX];
    for (p, g) in [
        ("198.18.4.0/24", Some(Gateway::Link(12))),
        (
            "0.0.0.0/0",
            Some(Gateway::Addr("192.0.2.1".parse().unwrap())),
        ),
        (
            "2001:2:0:9::/64",
            Some(Gateway::Addr("2001:2::1".parse().unwrap())),
        ),
        ("127.0.0.1/32", None),
    ] {
        let n =
            pfroute::route_message(&mut b, pfroute::RTM_ADD, 1, 1, &p.parse().unwrap(), g, 1, 0)
                .unwrap();
        v.push(b[..n].to_vec());
    }
    let mut ifa = 36u16.to_le_bytes().to_vec();
    ifa.extend_from_slice(&[
        5,
        pfroute::RTM_NEWADDR,
        0x20,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        7,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    ifa.extend_from_slice(&[16, 2, 0, 0, 198, 18, 4, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    v.push(ifa);
    let mut ifm = 112u16.to_le_bytes().to_vec();
    ifm.extend_from_slice(&[5, pfroute::RTM_IFINFO, 0, 0, 0, 0, 0x41, 0, 0, 0, 7, 0]);
    ifm.extend_from_slice(&[0; 98]);
    v.push(ifm.clone());
    // Real kernel messages from a macOS interface dump (`k5net_io::fixtures::macos`),
    // and the routing socket's unpadded form of one, each alone, then all together.
    let real = [
        fixtures::macos::LO0_IFINFO,
        fixtures::macos::LO0_NEWADDR_V4,
        fixtures::macos::LO0_NEWADDR_V6,
        fixtures::macos::LO0_NEWADDR_LINK_LOCAL,
        fixtures::macos::UTUN_NEWADDR_LINK_LOCAL,
        fixtures::macos::UTUN_NEWADDR_LINK_LOCAL_SOCKET,
    ];
    let mut all = Vec::new();
    for h in real {
        let m = fixtures::bytes(h);
        all.extend_from_slice(&m);
        v.push(m);
    }
    v.push(all);
    // Another version, then a good link message: skipped by its length.
    let mut skip = ifm.clone();
    skip[2] = 4;
    skip.extend_from_slice(&ifm);
    v.push(skip);
    let mut f = vec![5u8, 64];
    f.extend_from_slice(&[0x20, 1, 0, 2, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1]);
    f.extend_from_slice(&3u32.to_le_bytes());
    f.extend_from_slice(&[0x20, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    v.push(f);
    v
}

/// The target.
pub fn targets() -> Vec<Target> {
    vec![Target {
        name: "route_msgs",
        what: "k5-net-io: rtnetlink and PF_ROUTE messages (routes, addresses, links, events); requests read back as built",
        run: routes,
        seeds,
        shape: Shape {
            fields: &[
                (0, 1),
                (0, 4),
                (1, 1),
                (2, 1),
                (3, 1),
                (4, 2),
                (6, 2),
                (12, 4),
                (16, 4),
                (20, 4),
                (24, 4),
                (28, 2),
                (30, 2),
                (92, 1),
                (93, 1),
            ],
            lengths: &[0, 4, 15, 16, 20, 28, 36, 44, 91, 92, 108, 112, 144],
            max_len: 4096,
        },
        max_alloc: 0,
    }]
}
