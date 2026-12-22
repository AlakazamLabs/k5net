//! K5P §4.1 "Which suite" (drafts 88 and 89) through two real data loops, a member and a
//! hub (the member reaches the hub at the address in its record, and connects at
//! `Ready`): the suite of an INIT follows from the two machines' roster records alone.
//! Both list suite 1: suite 1. One lists suite 2 alone: suite 2, whichever of the two
//! lists it. Suite 1 alone against suite 2 alone: no INIT either way, `NotAllowed` for a
//! start by hand, the count and the log line (`no-suite-in-common`), and nothing on the
//! wire, where the same pair with a suite in common makes a session.
//!
//! What these do not show: the suite a session was made in (k5-p does not expose it,
//! ); what is checked is the suite of the INIT each would send (`suite_with`),
//! and that the pair makes a session.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::*;
use k5net_daemon::dataplane::{Dataplane, Settings};
use k5net_daemon::keyfile::NodeKey;
use k5net_daemon::node::run::Plane;
use k5net_daemon::node::{HubAddr, Lease, PeerRecord};
use k5net_daemon::random::OsEntropy;
use k5p::endpoint::Refused;
use k5p::session::{Kind, Slot};
use k5p::wire::{Suite, Suites};
use k5p_crypto::RustCrypto;

type Loop = Dataplane<FakeTun, OsEntropy>;

const BOTH: Lease = Lease {
    direct: true,
    relayed: true,
};

struct Machine {
    dp: Loop,
    key: NodeKey,
    id: [u8; 16],
    real: SocketAddr,
    virt: SocketAddr,
    suites: Suites,
    hub: bool,
}

/// A machine whose own record lists `suites`: its loop lists them (its settings) and its
/// peer is given a record that says so.
fn machine(last: u8, suites: Suites, hub: bool) -> Machine {
    let key = NodeKey::generate().unwrap();
    let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    s.suites = suites;
    s.hub = hub;
    let dp = Dataplane::new(
        &key,
        s,
        FakeTun::default(),
        &["127.0.0.1:0".parse().unwrap()],
        Vec::new(),
        OsEntropy,
        0,
    )
    .unwrap();
    let real = dp.local_addrs()[0];
    let virt = SocketAddr::from(([198, 19, 0, last], real.port()));
    Machine {
        id: key.peer_id,
        dp,
        key,
        real,
        virt,
        suites,
        hub,
    }
}

fn record(m: &Machine, v4: [u8; 4]) -> PeerRecord {
    let p = RustCrypto;
    let ip = match m.virt.ip() {
        std::net::IpAddr::V4(a) => a.octets(),
        std::net::IpAddr::V6(_) => unreachable!("the machines' addresses are IPv4"),
    };
    PeerRecord {
        hub: m.hub,
        role: if m.hub { 0 } else { 2 },
        static_key: m.key.static_public(&p),
        kem_key: m.key.kem(&p).ek.to_vec().into_boxed_slice(),
        suites: m.suites.byte(),
        v4: if m.hub { [0; 4] } else { v4 },
        v6: [0; 16],
        hub_addr: m.hub.then_some(HubAddr {
            addr4: ip,
            port4: m.virt.port(),
            addr6: [0; 16],
            port6: 0,
        }),
    }
}

/// A member (A) and a hub (B) on one path through a forwarder that counts what each
/// sends.
struct Pair {
    a: Machine,
    b: Machine,
    wire: Proxy,
    now: u64,
}

impl Pair {
    fn new(a: Suites, b: Suites) -> Pair {
        let (a, b) = (machine(1, a, false), machine(2, b, true));
        let mut wire = Proxy::new();
        wire.a = a.real;
        wire.b = b.real;
        let at = wire.addr();
        let mut n = Pair { a, b, wire, now: 0 };
        let (va, vb) = (n.a.virt, n.b.virt);
        n.a.dp.set_address_map(vec![(n.a.real, va), (at, vb)], 0);
        n.b.dp.set_address_map(vec![(n.b.real, vb), (at, va)], 0);
        let (rec_a, rec_b) = (record(&n.a, [198, 18, 0, 1]), record(&n.b, [198, 18, 0, 2]));
        let (ia, ib) = (n.a.id, n.b.id);
        let mut oa = n.a.dp.observer();
        oa.admit(&ib, &rec_b, false, BOTH, 0);
        oa.ready(&NETWORK, &[ib], 0);
        let mut ob = n.b.dp.observer();
        ob.admit(&ia, &rec_a, false, BOTH, 0);
        ob.ready(&NETWORK, &[ia], 0);
        n
    }

    fn step(&mut self, ms: u64) {
        self.now += ms;
        for _ in 0..3 {
            self.a.dp.poll(self.now).unwrap();
            self.b.dp.poll(self.now).unwrap();
            std::thread::sleep(Duration::from_micros(50));
            self.wire.pump();
        }
    }

    /// Steps 1 ms at a time until `f` holds: at most `secs` of the clock and 60 s of the
    /// wall, else a failure that says what was waited for and what the wire carried.
    fn until(&mut self, what: &str, secs: u64, mut f: impl FnMut(&Pair) -> bool) {
        let (until, t0) = (self.now + secs * 1_000, Instant::now());
        while !f(self) {
            assert!(
                self.now < until && t0.elapsed() < Duration::from_secs(60),
                "{what}: not by {} ms; types from A {:?}, from B {:?}",
                self.now,
                self.wire.types_from_a,
                self.wire.types_from_b
            );
            self.step(1);
        }
    }
}

fn normal(l: &Loop, peer: &[u8; 16]) -> bool {
    matches!(
        l.endpoint().session(peer, Slot::Current),
        Some((_, Kind::Normal))
    )
}

/// The member's start at `Ready`, and a session both ends hold.
fn session(n: &mut Pair) {
    n.until("a normal session at both ends", 10, |n| {
        normal(&n.a.dp, &n.b.id) && normal(&n.b.dp, &n.a.id)
    });
    assert_eq!(n.wire.types_from_a[1], 1, "one INIT from the member");
}

#[test]
fn both_listing_suite_1_handshake_in_suite_1() {
    let mut n = Pair::new(Suites::BOTH, Suites::BOTH);
    assert_eq!(
        n.a.dp.observer().suite_with(&n.b.id),
        Some(Some(Suite::AesGcm))
    );
    assert_eq!(
        n.b.dp.observer().suite_with(&n.a.id),
        Some(Some(Suite::AesGcm))
    );
    session(&mut n);
    assert_eq!(n.a.dp.observer().node_counts().no_suite_in_common, 0);
    assert_eq!(n.b.dp.observer().node_counts().no_suite_in_common, 0);
}

#[test]
fn one_listing_suite_2_alone_makes_suite_2_both_ways() {
    let mut n = Pair::new(Suites::BOTH, Suites::TWO);
    assert_eq!(
        n.a.dp.observer().suite_with(&n.b.id),
        Some(Some(Suite::ChaChaPoly))
    );
    assert_eq!(
        n.b.dp.observer().suite_with(&n.a.id),
        Some(Some(Suite::ChaChaPoly))
    );
    session(&mut n);
    // The other way round: the member lists suite 2 alone, the hub both.
    let mut m = Pair::new(Suites::TWO, Suites::BOTH);
    assert_eq!(
        m.a.dp.observer().suite_with(&m.b.id),
        Some(Some(Suite::ChaChaPoly))
    );
    assert_eq!(
        m.b.dp.observer().suite_with(&m.a.id),
        Some(Some(Suite::ChaChaPoly))
    );
    session(&mut m);
}

#[test]
fn suite_1_alone_against_suite_2_alone_sends_no_init_and_says_so() {
    k5net_daemon::log::capture(true);
    let mut n = Pair::new(Suites::ONE, Suites::TWO);
    let (ia, ib) = (n.a.id, n.b.id);
    assert_eq!(n.a.dp.observer().suite_with(&ib), Some(None));
    assert_eq!(n.b.dp.observer().suite_with(&ia), Some(None));
    assert_eq!(n.a.dp.observer().node_counts().no_suite_in_common, 1);
    assert_eq!(n.b.dp.observer().node_counts().no_suite_in_common, 1);
    let lines = k5net_daemon::log::take();
    for (at, peer, ours, theirs) in [(&ia, &ib, 1, 2), (&ib, &ia, 2, 1)] {
        let want = format!(
            "level=warn event=no-suite-in-common peer={} ours={ours} theirs={theirs}",
            k5net_daemon::hex::encode(peer)
        );
        assert!(
            lines.iter().any(|l| l.contains(&want)),
            "{}: no line with {want:?} in {lines:#?}",
            k5net_daemon::hex::encode(at)
        );
    }
    let now = n.now;
    assert_eq!(
        n.a.dp.observer().connect_by_hand(&ib, now),
        Err(Refused::NotAllowed)
    );
    assert_eq!(
        n.b.dp.observer().connect_by_hand(&ia, now),
        Err(Refused::NotAllowed)
    );
    // Nothing goes on the wire either way, by hand or by the endpoint's own schedule.
    for _ in 0..3000 {
        n.step(1);
    }
    assert_eq!(n.wire.types_from_a, [0; 8], "A sent");
    assert_eq!(n.wire.types_from_b, [0; 8], "B sent");
    assert!(!normal(&n.a.dp, &ib) && !normal(&n.b.dp, &ia));
}

/// A hub tried as a member at step 8 (`TryAsMember`) is given the list of the record the
/// node hands with it.
#[test]
fn a_hub_tried_as_a_member_is_taken_with_its_records_list() {
    for (hub, want) in [
        (Suites::TWO, Suite::ChaChaPoly),
        (Suites::BOTH, Suite::AesGcm),
    ] {
        let a = machine(1, Suites::BOTH, false);
        let b = machine(2, hub, true);
        let mut oa = a.dp.observer();
        oa.try_as_member(&b.id, &record(&b, [0; 4]), 0);
        assert_eq!(
            oa.suite_with(&b.id),
            Some(Some(want)),
            "the hub lists {hub:?}"
        );
    }
}

/// A static peer (`dev-static-peers`) has no record: it is taken to list what this
/// machine lists, so two loops made alike agree, in suite 1 or in suite 2 alone.
#[test]
fn a_static_peer_lists_what_this_machine_lists() {
    for (suites, want) in [
        (Suites::BOTH, Suite::AesGcm),
        (Suites::TWO, Suite::ChaChaPoly),
    ] {
        let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
        s.suites = suites;
        let w = World::new(FakeTun::default(), FakeTun::default(), 1400, s);
        assert_eq!(w.a.observer().suite_with(&w.b_id), Some(Some(want)));
        assert_eq!(w.b.observer().suite_with(&w.a_id), Some(Some(want)));
    }
}

/// A joiner's join handshakes are in suite 2 until its hub's list comes (K5P §4.9);
/// `JoinHub` (interface v2.16, at `J_NONCE`) gives it, and from then they follow §4.1.
#[test]
fn a_joiners_handshakes_follow_its_hubs_list_once_join_hub_gives_it() {
    let a = machine(1, Suites::BOTH, false);
    let hub = machine(2, Suites::BOTH, true);
    let invite_id = [0x5C; 8];
    let mut principal = [0u8; 16];
    principal[..8].copy_from_slice(&invite_id);
    let hub_addr = match record(&hub, [0; 4]).hub_addr {
        Some(h) => h,
        None => unreachable!("a hub's record has its address"),
    };
    let mut oa = a.dp.observer();
    oa.join_through(
        &hub.key.static_public(&RustCrypto),
        &hub_addr,
        &invite_id,
        &k5p_crypto::Zeroizing::new([0x77; 32]),
        0,
    );
    assert_eq!(oa.suite_with(&principal), Some(Some(Suite::ChaChaPoly)));
    oa.join_hub(Suites::BOTH.byte(), 0);
    assert_eq!(oa.suite_with(&principal), Some(Some(Suite::AesGcm)));
}
