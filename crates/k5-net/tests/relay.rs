//! The relay end to end (`spec/k5p-relay-v1.md`): a hub and two members, three data loops
//! in one process over stand-in TUNs and real UDP on loopback, each given its peers by the
//! control plane's effects (`Admit`, `Policy`, `Ready`), as a daemon is. The direct path
//! between the members is blocked: each sends what it would send to the other's address to
//! a socket nobody reads. So the handshake, the pair-key exchange, the probes and the data
//! all go through the hub, in envelopes. Then the receive side's relayed lease (§4 peer
//! step 5), and the cut-off at the hub when a member is removed (§7, §4 step 7).
//!
//! A second net puts each hub-to-member leg through a forwarder that drops what is
//! longer than the leg's size, so the hub's own size probes and a relayed path's size
//! (§5, Paths §6 and §8) can be seen. Loopback is no real path: the forwarders stand in
//! for a link's MTU with "don't fragment" set: a datagram longer than a leg's size is
//! lost there, and nothing on loopback fragments.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;
/// The reference's records, read with k5-net-relay's test reader (std only).
#[path = "../../k5-net-relay/tests/common/mod.rs"]
mod json;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use common::*;
use k5net_daemon::dataplane::{Dataplane, Settings, stored_of};
use k5net_daemon::keyfile::NodeKey;
use k5net_daemon::node::run::Plane;
use k5net_daemon::node::{HubAddr, Lease, Party, PeerRecord, PolicyMember, Rule};
use k5net_daemon::random::OsEntropy;
use k5net_path::{State, Table, Via};
use k5p::session::{Kind, Slot};
use k5p_crypto::RustCrypto;

type Loop = Dataplane<FakeTun, OsEntropy>;

thread_local! {
    static COUNT: Cell<u64> = const { Cell::new(0) };
}

/// Counts allocations on each thread, for the test that relayed data is sent from the
/// batch (`relayed_data_leaves_from_the_batch_and_allocates_nothing`).
struct Counting;

// SAFETY: every call is passed to `System` unchanged; the counter is a thread-local
// `Cell` that is only read and incremented (and `try_with` never panics during thread
// teardown).
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        // SAFETY: the caller's contract for `alloc` is `System::alloc`'s.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator, so from `System`, with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        // SAFETY: the caller's contract for `alloc_zeroed` is `System::alloc_zeroed`'s.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        // SAFETY: `ptr` came from `System` with `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn allocations() -> u64 {
    COUNT.with(Cell::get)
}

struct Machine {
    dp: Loop,
    key: NodeKey,
    id: [u8; 16],
    real: SocketAddr,
    virt: SocketAddr,
}

fn machine(hub: bool, last: u8, ceiling: Option<usize>) -> Machine {
    machine_relay(hub, last, ceiling, k5net_relay::hub::Config::default())
}

/// [`machine`] with a hub's relay settings (relay §6).
fn machine_relay(
    hub: bool,
    last: u8,
    ceiling: Option<usize>,
    relay: k5net_relay::hub::Config,
) -> Machine {
    let key = NodeKey::generate().unwrap();
    let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    s.hub = hub;
    s.relay = relay;
    s.path_ceiling = ceiling;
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
    }
}

fn record(m: &Machine, hub: bool, v4: [u8; 4]) -> PeerRecord {
    let p = RustCrypto;
    let ip = match m.virt.ip() {
        std::net::IpAddr::V4(a) => a.octets(),
        _ => unreachable!(),
    };
    PeerRecord {
        hub,
        role: if hub { 0 } else { 2 },
        static_key: m.key.static_public(&p),
        kem_key: m.key.kem(&p).ek.to_vec().into_boxed_slice(),
        suites: 1,
        v4,
        v6: [0; 16],
        hub_addr: hub.then_some(HubAddr {
            addr4: ip,
            port4: m.virt.port(),
            addr6: [0; 16],
            port6: 0,
        }),
    }
}

const BOTH: Lease = Lease {
    direct: true,
    relayed: true,
};
const A_V4: [u8; 4] = [198, 18, 0, 1];
const B_V4: [u8; 4] = [198, 18, 0, 2];

struct Net {
    h: Machine,
    a: Machine,
    b: Machine,
    /// Where each member's packets for the other's address go: read by nobody.
    _sinks: (UdpSocket, UdpSocket),
    /// The legs between the hub and A, and the hub and B, if they go through forwarders
    /// (each forwarder's A side is the hub, its B side the member).
    legs: Option<(Proxy, Proxy)>,
    /// The direct path between the members through a forwarder, in place of the sinks
    /// ([`Net::with_direct`]).
    direct: Option<Proxy>,
    /// While set, a small packet goes each way every 100 ms of the clock, so the pair has
    /// traffic (Paths §6: what measures and raises its paths' sizes).
    busy: bool,
    now: u64,
    /// While set, every step notes each change of what [`FramesLog`] looks at, and a
    /// failure of [`Net::until`] says them.
    frames: Option<FramesLog>,
}

impl Net {
    fn new() -> Net {
        Net::build(None, None)
    }

    /// Every path may be confirmed up to `ceiling`; with `legs`, the hub reaches A and B
    /// through forwarders that drop datagrams longer than those sizes (0: none).
    fn build(ceiling: Option<usize>, legs: Option<(usize, usize)>) -> Net {
        Net::with_direct(ceiling, legs, None)
    }

    /// [`build`](Self::build), and with `direct`, the members' packets for each other go
    /// through a forwarder that drops what is longer than that (0: nothing), in place of
    /// the sinks: a direct path between them.
    fn with_direct(
        ceiling: Option<usize>,
        legs: Option<(usize, usize)>,
        direct: Option<usize>,
    ) -> Net {
        let (h, a, b) = (
            machine(true, 10, ceiling),
            machine(false, 1, ceiling),
            machine(false, 2, ceiling),
        );
        Net::of(h, a, b, legs, direct)
    }

    /// As [`with_direct`](Self::with_direct) with no ceiling and no legs, the members'
    /// keys drawn until `refresher` is the pair's refresher (K5P §8.4: the smaller
    /// `peer_id`). Which one it is decides what a handshake makes while B's lease for A
    /// is out ([`control_only_at_b`]).
    fn with_refresher(refresher: Refresher, direct: Option<usize>) -> Net {
        let h = machine(true, 10, None);
        loop {
            let (a, b) = (machine(false, 1, None), machine(false, 2, None));
            if (a.id < b.id) == (refresher == Refresher::A) {
                return Net::of(h, a, b, None, direct);
            }
        }
    }

    fn of(
        h: Machine,
        a: Machine,
        b: Machine,
        legs: Option<(usize, usize)>,
        direct: Option<usize>,
    ) -> Net {
        let sa = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sb = UdpSocket::bind("127.0.0.1:0").unwrap();
        let legs = legs.map(|(la, lb)| {
            let leg = |member: SocketAddr, limit: usize| {
                let mut p = Proxy::new();
                p.a = h.real;
                p.b = member;
                p.max_len = limit;
                p
            };
            (leg(a.real, la), leg(b.real, lb))
        });
        let mut n = Net {
            h,
            a,
            b,
            _sinks: (sa, sb),
            legs,
            direct: None,
            busy: false,
            now: 0,
            frames: None,
        };
        let (ra, rb, rh) = (n.a.real, n.b.real, n.h.real);
        let (va, vb, vh) = (n.a.virt, n.b.virt, n.h.virt);
        let (mut sa, mut sb) = (
            n._sinks.0.local_addr().unwrap(),
            n._sinks.1.local_addr().unwrap(),
        );
        if let Some(limit) = direct {
            let mut p = Proxy::new();
            p.a = ra;
            p.b = rb;
            p.max_len = limit;
            (sa, sb) = (p.addr(), p.addr());
            n.direct = Some(p);
        }
        // Where the hub reaches A and B, and where each reaches the hub.
        let (ha_at, hb_at) = match &n.legs {
            Some((la, lb)) => (la.addr(), lb.addr()),
            None => (ra, rb),
        };
        let (ah_at, bh_at) = match &n.legs {
            Some((la, lb)) => (la.addr(), lb.addr()),
            None => (rh, rh),
        };
        n.h.dp
            .set_address_map(vec![(rh, vh), (ha_at, va), (hb_at, vb)], 0);
        // The direct path is blocked: each member's packets for the other go to a sink.
        n.a.dp
            .set_address_map(vec![(ra, va), (ah_at, vh), (sa, vb)], 0);
        n.b.dp
            .set_address_map(vec![(rb, vb), (bh_at, vh), (sb, va)], 0);
        let (rules, members) = (rules(), members(&n));
        let (rec_h, rec_a, rec_b) = (
            record(&n.h, true, [0; 4]),
            record(&n.a, false, A_V4),
            record(&n.b, false, B_V4),
        );
        let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
        let mut oh = n.h.dp.observer();
        oh.admit(&ha, &rec_a, false, BOTH, 0);
        oh.admit(&hb, &rec_b, false, BOTH, 0);
        oh.policy(&rules, &members, 0);
        oh.ready(&NETWORK, &[ha, hb], 0);
        let mut oa = n.a.dp.observer();
        oa.admit(&hh, &rec_h, false, BOTH, 0);
        oa.admit(&hb, &rec_b, false, BOTH, 0);
        oa.policy(&rules, &members, 0);
        oa.ready(&NETWORK, &[hh, hb], 0);
        let mut ob = n.b.dp.observer();
        ob.admit(&hh, &rec_h, false, BOTH, 0);
        ob.admit(&ha, &rec_a, false, BOTH, 0);
        ob.policy(&rules, &members, 0);
        ob.ready(&NETWORK, &[hh, ha], 0);
        n
    }

    /// The clock moves `ms`; every loop is polled until loopback has handed over what was
    /// sent (a few rounds, with a moment between them).
    fn step(&mut self, ms: u64) {
        self.now += ms;
        if self.busy && self.now.is_multiple_of(100) {
            let id = (self.now / 100) as u16;
            for a_to_b in [true, false] {
                let mut r = vec![0u8; 10];
                r.extend_from_slice(&Flow::new(false, false, a_to_b).packet(
                    id,
                    0,
                    0,
                    &[0x5A; 100],
                    false,
                ));
                let from = if a_to_b { &mut self.a } else { &mut self.b };
                from.dp.tun_mut().input.push_back(r);
            }
            self.a.dp.tun_mut().take();
            self.b.dp.tun_mut().take();
        }
        for _ in 0..3 {
            self.h.dp.poll(self.now).unwrap();
            self.a.dp.poll(self.now).unwrap();
            self.b.dp.poll(self.now).unwrap();
            std::thread::sleep(Duration::from_micros(50));
            self.pump();
        }
        if let Some(mut f) = self.frames.take() {
            f.look(self);
            self.frames = Some(f);
        }
    }

    /// What the relay frames log holds, if one is kept ([`Net::frames`]); else nothing.
    fn frames_said(&self) -> String {
        self.frames
            .as_ref()
            .map(FramesLog::said)
            .unwrap_or_default()
    }

    /// The forwarders hand on what has reached them.
    fn pump(&mut self) {
        if let Some((la, lb)) = &mut self.legs {
            la.pump();
            lb.pump();
        }
        if let Some(d) = &mut self.direct {
            d.pump();
        }
    }

    /// Steps 1 ms at a time until `f` holds: at most `secs` of the clock and 120 s of the
    /// wall, else a failure that says what was waited for.
    fn until(&mut self, what: &str, secs: u64, mut f: impl FnMut(&Net) -> bool) {
        let (until, t0) = (self.now + secs * 1_000, Instant::now());
        while !f(self) {
            if self.now >= until || t0.elapsed() >= Duration::from_secs(120) {
                let kinds = |l: &Loop, p: &[u8; 16]| -> Vec<(Slot, Option<(u32, Kind)>)> {
                    Slot::ALL
                        .iter()
                        .map(|s| (*s, l.endpoint().session(p, *s)))
                        .filter(|x| x.1.is_some())
                        .collect()
                };
                let (a, b, h) = (&self.a, &self.b, &self.h);
                // Each read takes its loop's lock and lets it go before the next.
                let ea = a.dp.endpoint().counters();
                let eh = h.dp.endpoint().counters();
                panic!(
                    "timed out at {} ms: {what}\nhub relay {:?}\nA relay {:?}\nB relay {:?}\n\
                     A {:?}\nB {:?}\nH {:?}\n\
                     A's sessions with H {:?}; H's with A {:?}; A's with B {:?}; B's with A {:?}\n\
                     A's paths to H {:?}\nH's paths to A {:?}\nA's paths to B {:?}\n\
                     B's paths to A {:?}\nA's endpoint {:?}\nH's endpoint {:?}\n\
                     A's path counters {:?}\nH's path counters {:?}\n\
                     H's paths to B {:?}\nthe legs' drops for length {:?}\n{}",
                    self.now,
                    h.dp.observer().relay_counts(),
                    a.dp.observer().relay_counts(),
                    b.dp.observer().relay_counts(),
                    a.dp.stats(),
                    b.dp.stats(),
                    h.dp.stats(),
                    kinds(&a.dp, &h.id),
                    kinds(&h.dp, &a.id),
                    kinds(&a.dp, &b.id),
                    kinds(&b.dp, &a.id),
                    a.dp.paths_of(&h.id, self.now),
                    h.dp.paths_of(&a.id, self.now),
                    a.dp.paths_of(&b.id, self.now),
                    b.dp.paths_of(&a.id, self.now),
                    ea,
                    eh,
                    a.dp.path_stats(),
                    h.dp.path_stats(),
                    h.dp.paths_of(&b.id, self.now),
                    self.legs.as_ref().map(|(x, y)| (x.too_long, y.too_long)),
                    self.frames_said(),
                );
            }
            self.step(1);
        }
    }

    /// [`until`](Self::until) with a packet each way every 100 ms meanwhile; then the
    /// packets still on their way are let through and the TUNs emptied.
    fn busy_until(&mut self, what: &str, secs: u64, f: impl FnMut(&Net) -> bool) {
        self.busy = true;
        self.until(what, secs, f);
        self.busy = false;
        for _ in 0..20 {
            self.step(1);
        }
        self.a.dp.tun_mut().take();
        self.b.dp.tun_mut().take();
    }

    /// One inner UDP packet of `len` bytes from A to B, with "don't fragment" set; what
    /// B's TUN got.
    fn send_one(&mut self, len: usize, tag: u8) -> (Vec<u8>, Vec<Vec<u8>>) {
        let f = Flow::new(false, false, true);
        let pkt = f.packet(7, 0, 0, &vec![tag; len - 28], false);
        assert_eq!(pkt.len(), len);
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&pkt);
        self.a.dp.tun_mut().input.push_back(r);
        for _ in 0..20 {
            self.step(1);
        }
        (pkt, self.b.dp.tun_mut().take())
    }

    /// `n` inner UDP packets from A to B (`a_to_b`) or back; how many the other's TUN got.
    fn send(&mut self, a_to_b: bool, n: u16, tag: u8) -> usize {
        let f = Flow::new(false, false, a_to_b);
        let from = if a_to_b { &mut self.a } else { &mut self.b };
        for i in 0..n {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&f.packet(i, 0, 0, &[tag ^ i as u8; 100], false));
            from.dp.tun_mut().input.push_back(r);
        }
        for _ in 0..20 {
            self.step(1);
        }
        let to = if a_to_b { &mut self.b } else { &mut self.a };
        to.dp.tun_mut().take().len()
    }
}

/// Every pair may talk.
fn rules() -> Vec<Rule> {
    vec![Rule {
        from: Party::Any,
        to: Party::Any,
        proto: 0,
        port_lo: 0,
        port_hi: 65535,
    }]
}

/// The two members, for the policy.
fn members(n: &Net) -> Vec<PolicyMember> {
    vec![
        PolicyMember {
            peer: n.a.id,
            name: [0; 32],
            role: 2,
            v4: A_V4,
            v6: [0; 16],
            suspended: false,
        },
        PolicyMember {
            peer: n.b.id,
            name: [0; 32],
            role: 2,
            v4: B_V4,
            v6: [0; 16],
            suspended: false,
        },
    ]
}

/// The index of `l`'s current session with `peer`, if normal.
fn normal_index(l: &Loop, peer: &[u8; 16]) -> Option<u32> {
    match l.endpoint().session(peer, Slot::Current) {
        Some((i, Kind::Normal)) => Some(i),
        _ => None,
    }
}

fn normal(l: &Loop, peer: &[u8; 16]) -> bool {
    matches!(
        l.endpoint().session(peer, Slot::Current),
        Some((_, Kind::Normal))
    )
}

/// A Validated relayed path, and no Validated direct one.
fn relayed_only(l: &Loop, peer: &[u8; 16], now: u64) -> bool {
    let p = l.paths_of(peer, now);
    let validated = |v: &&k5net_path::PathView| v.state == State::Validated;
    p.iter()
        .filter(validated)
        .any(|v| matches!(v.via, Via::Relayed(_)))
        && !p
            .iter()
            .filter(validated)
            .any(|v| matches!(v.via, Via::Direct { .. }))
}

#[test]
fn two_members_talk_through_a_hub_and_a_removal_cuts_them_off() {
    let mut n = Net::new();
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    // Each member's normal session with the hub, and the hub's validated paths to each.
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.a.dp.path_ready(&hh, n.now)
            && n.b.dp.path_ready(&hh, n.now)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    eprintln!("RELAY hub sessions at {} ms", n.now);

    // A wants B: it asks the hub for a path set, the hub grants it to both, and the
    // handshake, the pair-key exchange and the probes all go through the hub.
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until(
        "a normal session between the members, on a relayed path",
        60,
        |n| {
            normal(&n.a.dp, &hb)
                && normal(&n.b.dp, &ha)
                && relayed_only(&n.a.dp, &hb, n.now)
                && relayed_only(&n.b.dp, &ha, n.now)
        },
    );
    eprintln!("RELAY member session at {} ms", n.now);
    let a_held =
        n.a.dp
            .observer()
            .relay_held(&hh, &hb)
            .expect("A holds a set");
    let b_held =
        n.b.dp
            .observer()
            .relay_held(&hh, &ha)
            .expect("B holds a set");
    assert_eq!(a_held.set_no, b_held.set_no, "one set for the pair");
    assert_eq!(a_held.ids[0].send_id, b_held.ids[0].recv_id);
    let (hub_counts, table) = n.h.dp.observer().relay_counts();
    let (hub_table, sets) = table.expect("the hub's table");
    assert_eq!(sets, 1);
    assert!(hub_counts.forwarded > 0, "{hub_counts:?}");
    assert_eq!(hub_table.made, 1, "{hub_table:?}");

    // Data both ways, through the hub.
    let fwd = n.h.dp.observer().relay_counts().0.forwarded;
    assert_eq!(n.send(true, 10, 1), 10, "A to B through the hub");
    assert_eq!(n.send(false, 10, 2), 10, "B to A through the hub");
    assert!(n.h.dp.observer().relay_counts().0.forwarded >= fwd + 20);
    assert!(n.a.dp.stats().relayed_out >= 10);
    let (a_counts, _) = n.a.dp.observer().relay_counts();
    assert!(
        a_counts.wrapped > 0 && a_counts.member_in > 0,
        "{a_counts:?}"
    );
    // Relay §4 peer step 4 is k5-p's: nothing from the hub was another peer's.
    assert_eq!(
        n.a.dp.observer().endpoint_counters().relay_wrong_principal,
        0
    );

    // B's relayed lease for A runs out (relay draft 12, §7): B erases the set in that same
    // step and sends RELAY_CLOSE to the hub, which deletes it and tells A. Nothing A sends
    // reaches B meanwhile: the grants A's opens bring are closed by B, and A keeps none.
    let rec_a = record(&n.a, false, A_V4);
    let mut ob = n.b.dp.observer();
    let set = n.b.dp.observer().relay_held(&hh, &ha).expect("B's set");
    let b_out = n.b.dp.observer().relay_counts().0.frames_out;
    ob.admit(
        &ha,
        &rec_a,
        false,
        Lease {
            direct: true,
            relayed: false,
        },
        n.now,
    );
    assert!(
        n.b.dp.observer().relay_held(&hh, &ha).is_none(),
        "B erased the set in the step its lease ran out"
    );
    assert_eq!(
        n.b.dp.observer().relay_counts().0.frames_out,
        b_out + 1,
        "and sent its RELAY_CLOSE"
    );
    n.until("the hub deleted the set and told A", 5, |n| {
        n.a.dp
            .observer()
            .relay_held(&hh, &hb)
            .is_none_or(|h| h.set_no != set.set_no)
            && n.h
                .dp
                .observer()
                .relay_counts()
                .1
                .is_some_and(|t| t.0.deleted > 0)
    });
    assert_eq!(
        n.send(true, 10, 3),
        0,
        "no relayed data with the relayed lease out"
    );
    assert!(
        n.b.dp.observer().relay_held(&hh, &ha).is_none(),
        "B keeps no set"
    );
    let closed = n.b.dp.observer().relay_member_counters().grant_closed;
    n.until("A asked again and B closed the grant", 15, |n| {
        n.b.dp.observer().relay_member_counters().grant_closed > closed
    });
    assert!(
        n.b.dp.observer().relay_held(&hh, &ha).is_none(),
        "nor an orphan"
    );
    // The lease back: a set again, a Validated relayed path, and the data goes.
    ob.admit(&ha, &rec_a, false, BOTH, n.now);
    n.until(
        "a set again, kept by both, on a Validated relayed path",
        60,
        |n| {
            let (a, b) = (
                n.a.dp.observer().relay_held(&hh, &hb),
                n.b.dp.observer().relay_held(&hh, &ha),
            );
            a.is_some_and(|x| b.is_some_and(|y| x.set_no == y.set_no))
                && relayed_only(&n.a.dp, &hb, n.now)
                && relayed_only(&n.b.dp, &ha, n.now)
        },
    );
    assert_eq!(n.send(true, 10, 4), 10, "the relayed lease back");

    // The hub's working state stops admitting A: its set dies in that same step, B is
    // told, and nothing A sends after it reaches B.
    let mut oh = n.h.dp.observer();
    oh.forget(&ha, n.now);
    let after = n.h.dp.observer().relay_counts();
    assert_eq!(
        after.1.map(|t| t.1),
        Some(0),
        "the set died with the forget"
    );
    let forwarded = after.0.forwarded;
    assert_eq!(n.send(true, 10, 5), 0, "nothing from a removed member");
    let (hc, table) = n.h.dp.observer().relay_counts();
    assert_eq!(
        hc.forwarded, forwarded,
        "nothing forwarded after the forget"
    );
    assert!(table.unwrap().0.unknown_id >= 10, "{table:?}");
    n.until("B told the set is gone", 5, |n| {
        n.b.dp.observer().relay_held(&hh, &ha).is_none()
    });
}

/// The largest size of a Validated lane-0 path of `l` to `peer` that is relayed
/// (`relayed`) or direct.
fn size_of(l: &Loop, peer: &[u8; 16], relayed: bool, now: u64) -> Option<usize> {
    l.paths_of(peer, now)
        .iter()
        .filter(|v| v.state == State::Validated && v.lane == 0)
        .filter(|v| matches!(v.via, Via::Relayed(_)) == relayed)
        .map(|v| v.size)
        .max()
}

/// The hub's figure for the pair's set, as each member holds it.
fn figures(n: &Net) -> (Option<u16>, Option<u16>) {
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    (
        n.a.dp.observer().relay_held(&hh, &hb).map(|h| h.size),
        n.b.dp.observer().relay_held(&hh, &ha).map(|h| h.size),
    )
}

/// Relay §5 and Paths §6, §8: the hub probes upward on its path to each member, so a
/// relayed path's size follows the smaller leg (the hub's figure, `RELAY_SIZE` when it
/// changes); a member uses the smaller of that figure and what its own end-to-end probes
/// confirm; a packet of the full size crosses whole; and when a leg later carries less,
/// the members' own probes find it while the hub's figure stays (Paths §6's stated limit).
///
/// The legs: hub to A carries datagrams up to 1460 bytes (so the hub confirms 1440 toward
/// A), hub to B anything (the hub confirms the ceiling, 8944). The figure is the largest
/// listed size at most min(1440, 8944) − 10: 1408. A's own probes alone would confirm
/// 1440 toward B (its 1450-byte envelope fits both legs); the figure holds it at 1408.
#[test]
fn a_relayed_paths_size_follows_the_smaller_leg_and_its_own_probes() {
    let mut n = Net::build(Some(8944), Some((1460, 0)));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    // The hub's own size probes, with no IP traffic on its sessions (Paths §6).
    n.until("the hub's sizes: 1440 toward A, 8944 toward B", 30, |n| {
        size_of(&n.h.dp, &ha, false, n.now) == Some(1440)
            && size_of(&n.h.dp, &hb, false, n.now) == Some(8944)
    });
    eprintln!(
        "SIZE hub legs at {} ms: toward A {:?}, toward B {:?}",
        n.now,
        size_of(&n.h.dp, &ha, false, n.now),
        size_of(&n.h.dp, &hb, false, n.now)
    );
    // Members don't size-probe their paths to a hub (Paths §6).
    assert_eq!(size_of(&n.a.dp, &hh, false, n.now), Some(1232));
    assert_eq!(size_of(&n.b.dp, &hh, false, n.now), Some(1232));

    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy_until("a relayed path of size 1408, both ways", 60, |n| {
        relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
            && figures(n) == (Some(1408), Some(1408))
            && size_of(&n.a.dp, &hb, true, n.now) == Some(1408)
            && size_of(&n.b.dp, &ha, true, n.now) == Some(1408)
    });
    eprintln!("SIZE relayed path at 1408 at {} ms", n.now);
    // It stays there: A's probes don't go past the hub's figure.
    let until = n.now + 15_000;
    n.busy_until("15 s more of traffic", 16, |n| n.now >= until);
    assert_eq!(figures(&n), (Some(1408), Some(1408)));
    assert_eq!(size_of(&n.a.dp, &hb, true, n.now), Some(1408));
    assert_eq!(size_of(&n.b.dp, &ha, true, n.now), Some(1408));

    // A full-size packet: 1408 − 32 bytes inside, a 1418-byte envelope on each leg, carried
    // whole with nothing fragmented or refused on the way.
    assert_eq!(n.a.dp.inner_max(&hb), Some(1376));
    let before = (n.a.dp.stats(), n.h.dp.observer().relay_counts().0);
    let (sent, got) = n.send_one(1376, 0xC1);
    assert_eq!(got, vec![sent], "the full-size packet, whole");
    let after = (n.a.dp.stats(), n.h.dp.observer().relay_counts().0);
    assert_eq!(after.0.fragments, before.0.fragments, "not fragmented at A");
    assert_eq!(after.0.icmp_sent, before.0.icmp_sent);
    assert!(after.1.forwarded > before.1.forwarded);
    assert_eq!(after.1.forward_dropped, before.1.forward_dropped);
    assert_eq!(
        after.1.forwarded_df_clear, 0,
        "every envelope the hub forwarded went with \"don't fragment\" set"
    );
    // One byte more, with "don't fragment": refused at A with a "too big" (Paths §8).
    let (_, got) = n.send_one(1377, 0xC2);
    assert!(got.is_empty());
    assert_eq!(n.a.dp.stats().icmp_sent, after.0.icmp_sent + 1);
    n.a.dp.tun_mut().take_raw();

    // A's leg shrinks to 1400 bytes: the 1418-byte envelopes are lost, 1322 (the floor's
    // largest relayed transport packet, Paths §8) still pass. The hub doesn't watch the
    // size it confirmed; each member's 5-second size probe on its path in use does.
    n.legs.as_mut().unwrap().0.max_len = 1400;
    let shrunk = n.now;
    n.busy_until("both members' relayed paths back at 1232", 60, |n| {
        size_of(&n.a.dp, &hb, true, n.now) == Some(1232)
            && size_of(&n.b.dp, &ha, true, n.now) == Some(1232)
    });
    eprintln!(
        "SIZE the shrunk leg found {} ms after it shrank",
        n.now - shrunk
    );
    assert_eq!(
        figures(&n),
        (Some(1408), Some(1408)),
        "the hub's figure stays (Paths §6's stated limit)"
    );
    assert_eq!(size_of(&n.h.dp, &ha, false, n.now), Some(1440));
    // The floor's full-size packet still crosses whole: 1280 inside, 1322 on each leg.
    assert_eq!(n.a.dp.inner_max(&hb), Some(1280));
    let (sent, got) = n.send_one(1280, 0xC3);
    assert_eq!(got, vec![sent], "the floor's full-size packet, whole");
}

/// Relay §5: a grant made before the hub's own size probes have climbed
/// carries the smallest figure, 1232, and `RELAY_SIZE` follows when they have. The
/// relayed path then climbs by its own end-to-end probes, up to the new figure, on the
/// same set: nothing is granted again.
///
/// Every machine's ceiling is 1472, the legs carry anything. A asks for the set as soon as
/// both members' sessions with the hub are normal, before the hub has confirmed anything
/// above 1232 toward either; the grant's figure is 1232 (asserted: else the test says the
/// race went the other way). The hub then confirms 1472 both ways, so its figure is the
/// largest listed size at most 1462: 1440. The members' relayed paths must reach 1440.
#[test]
fn a_relayed_path_granted_small_climbs_when_the_hub_raises_its_figure() {
    let mut n = Net::build(Some(1472), None);
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh) && normal(&n.b.dp, &hh)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("the grant at both members", 10, |n| {
        figures(n).0.is_some() && figures(n).1.is_some()
    });
    let granted = figures(&n);
    let set = n.a.dp.observer().relay_held(&hh, &hb).map(|h| h.set_no);
    eprintln!("CLIMB granted at {} ms: figures {granted:?}", n.now);
    assert_eq!(
        granted,
        (Some(1232), Some(1232)),
        "the grant came before the hub's sizes climbed"
    );
    n.busy_until("a relayed path of 1232, both ways", 60, |n| {
        relayed_only(&n.a.dp, &hb, n.now) && relayed_only(&n.b.dp, &ha, n.now)
    });
    n.busy_until("the hub's figure 1440 at both members", 60, |n| {
        figures(n) == (Some(1440), Some(1440))
    });
    let raised = n.now;
    eprintln!(
        "CLIMB figure 1440 at {raised} ms; relayed sizes then {:?} / {:?}",
        size_of(&n.a.dp, &hb, true, n.now),
        size_of(&n.b.dp, &ha, true, n.now)
    );
    n.busy_until("both relayed paths at 1440, by their own probes", 60, |n| {
        size_of(&n.a.dp, &hb, true, n.now) == Some(1440)
            && size_of(&n.b.dp, &ha, true, n.now) == Some(1440)
    });
    eprintln!(
        "CLIMB relayed paths at 1440 {} ms after the figure",
        n.now - raised
    );
    assert_eq!(
        n.a.dp.observer().relay_held(&hh, &hb).map(|h| h.set_no),
        set,
        "the same set: climbed by probes, not by a new grant"
    );
    // A packet of the new full size crosses whole: 1440 − 32 inside.
    assert_eq!(n.a.dp.inner_max(&hb), Some(1408));
    let (sent, got) = n.send_one(1408, 0xC5);
    assert_eq!(got, vec![sent], "the full-size packet, whole");
}

/// Relayed data is sealed in the batch's slots and sent from them, its envelope's header
/// written in the slot in front of the packet (relay §1; job 30): the sender's loop
/// allocates nothing for it in steady state, as for direct data
/// (`tests/dataplane_alloc.rs`), and nothing goes through the outbox's wrapping. What
/// arrives at B is what A's TUN gave, so every envelope the hub got was whole and right.
///
/// And the hub forwards them from its receive batch where they lie (relay §4 step 6; job
/// 31): nothing copied into its outbox, nothing allocated.
///
/// Counted over A's passes and the hub's (B opens relayed packets through the endpoint),
/// in windows of 10 rounds of 3 packets. A window in which a probe went either way, or
/// anything was held or waited, or A opened anything, is start-up or timers (which
/// allocate by design) and not counted; every other window must allocate nothing in
/// either, and at least 3 such windows must come.
#[test]
fn relayed_data_leaves_from_the_batch_and_allocates_nothing() {
    let mut n = Net::new();
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.a.dp.path_ready(&hh, n.now)
            && n.b.dp.path_ready(&hh, n.now)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until(
        "a normal session between the members, on a relayed path",
        60,
        |n| {
            normal(&n.a.dp, &hb)
                && normal(&n.b.dp, &ha)
                && relayed_only(&n.a.dp, &hb, n.now)
                && relayed_only(&n.b.dp, &ha, n.now)
        },
    );
    let f = Flow::new(false, false, true);
    let reads: Vec<Vec<u8>> = (0..3u16)
        .map(|i| {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&f.packet(i, 0, 0, &[0x40 + i as u8; 200], false));
            r
        })
        .collect();
    let key = |n: &Net| {
        let (a, b) = (n.a.dp.stats(), n.b.dp.stats());
        let h = n.h.dp.stats();
        (
            a.probes_in + a.probes_out + b.probes_in + b.probes_out + h.probes_in + h.probes_out,
            a.held + b.held + a.control_waited + b.control_waited + h.control_waited,
            a.opened + h.established,
        )
    };
    let (mut quiet, mut windows) = (0, 0);
    while quiet < 3 {
        windows += 1;
        assert!(
            windows <= 300,
            "no quiet window in 300: {:?}",
            n.a.dp.stats()
        );
        let (k0, s0) = (key(&n), n.a.dp.stats());
        let w0 = n.a.dp.observer().relay_counts().0.wrapped;
        let h0 = n.h.dp.observer().relay_counts().0;
        let (mut spent, mut hub_spent) = (0, 0);
        let mut got = Vec::new();
        for _ in 0..10 {
            n.now += 1;
            n.a.dp.tun_mut().input.extend(reads.iter().cloned());
            for _ in 0..3 {
                let before = allocations();
                n.h.dp.poll(n.now).unwrap();
                hub_spent += allocations() - before;
                let before = allocations();
                n.a.dp.poll(n.now).unwrap();
                spent += allocations() - before;
                n.b.dp.poll(n.now).unwrap();
                std::thread::sleep(Duration::from_micros(50));
            }
            got.extend(n.b.dp.tun_mut().take());
        }
        // Late datagrams arrive before the window is judged.
        for _ in 0..5 {
            let before = allocations();
            n.h.dp.poll(n.now).unwrap();
            hub_spent += allocations() - before;
            n.b.dp.poll(n.now).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        got.extend(n.b.dp.tun_mut().take());
        let s1 = n.a.dp.stats();
        if key(&n) != k0 || s1.sealed - s0.sealed != 30 {
            continue;
        }
        quiet += 1;
        assert_eq!(spent, 0, "A's passes allocated in a quiet window: {s1:?}");
        let h1 = n.h.dp.observer().relay_counts().0;
        assert_eq!(
            hub_spent, 0,
            "the hub's passes allocated in a quiet window: {h1:?}"
        );
        assert_eq!(h1.forwarded - h0.forwarded, 30, "the hub forwarded all 30");
        assert_eq!(
            h1.forward_copied, h0.forward_copied,
            "none by a copy through the outbox"
        );
        assert_eq!(s1.relayed_out - s0.relayed_out, 30, "all 30 relayed");
        assert_eq!(
            n.a.dp.observer().relay_counts().0.wrapped,
            w0,
            "no data through the outbox's wrapping"
        );
        let want: Vec<Vec<u8>> = (0..10)
            .flat_map(|_| reads.iter().map(|r| r[10..].to_vec()))
            .collect();
        assert_eq!(got, want, "B got what A's TUN gave, in order");
    }
    let udp = n.h.dp.udp_stats().0;
    eprintln!("RELAY batch: {quiet} quiet windows of {windows}; the hub's IPv4 socket {udp:?}");
}

/// The daemon's hook for K5P draft 48: when the path rules move a peer's handshake
/// target to another address, K5P is told (`Endpoint::handshake_target_changed`, with the
/// new address) and uses the cookie and `small_path` mark it keeps for that address, none
/// here, and the mark is set for it if the new path is small (K5P keeps both per address,
/// §4.6, §4.8). So the first attempt to the new address on a small path starts with a
/// cookie request, not with fragments under the old address's cookie, which the
/// responder drops without an answer (K5P §4.8) until that cookie is 120 s old.
///
/// The members' first sessions are relayed, on a small relayed path: B's leg carries 1405
/// bytes, so the hub confirms 1232 toward B and its figure is 1232 (relay §5); a whole
/// INIT in an envelope (1410 bytes) doesn't fit. The direct path (a forwarder of 1300
/// bytes) is cut meanwhile. A starts a handshake by hand on the relayed path: it sends
/// fragments under the cookie it learned there (bound to the relayed path's name) and
/// makes a session, so it holds that cookie. Then the direct path opens: it is Validated, marked small (1408
/// is never confirmed, §8), written as the hint, and the target moves to it (§9: a fresh
/// hint first). The next handshake, started by hand within the relayed cookie's 120 s,
/// must start with a cookie request on the direct path, and make a session. (With the
/// hook taken out, A sends fragments under the relayed path's cookie, which B drops.)
///
/// (The other way, direct to relayed, a member pair can't reach with a live cookie: the
/// target leaves a direct hint only 10 minutes after the direct path stopped, and a
/// cookie lives 120 s. Both ways go through the same hook.)
#[test]
fn a_moved_handshake_target_starts_with_a_cookie_request_not_stale_fragments() {
    let mut n = Net::with_direct(None, Some((0, 1405)), Some(1300));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.until("the hub's size toward B: 1232", 30, |n| {
        size_of(&n.h.dp, &hb, false, n.now) == Some(1232)
    });
    // The direct path is cut at first, so the target stays the relayed path.
    n.direct.as_mut().unwrap().cut = true;
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("a session between the members", 60, |n| {
        normal(&n.a.dp, &hb) && normal(&n.b.dp, &ha)
    });
    eprintln!("MOVE member session at {} ms", n.now);
    // A handshake of A's own on the relayed path, started by hand: fragments under the
    // cookie it learned there, which it holds for 120 s from then.
    let s0 = n.a.dp.stats();
    let old = n.a.dp.endpoint().session(&hb, Slot::Current).map(|s| s.0);
    n.a.dp.connect_by_hand(&hb, n.now).unwrap();
    n.until("A's session from its start by hand, relayed", 10, |n| {
        normal(&n.a.dp, &hb) && n.a.dp.endpoint().session(&hb, Slot::Current).map(|s| s.0) != old
    });
    let cookie_at = n.now;
    let s1 = n.a.dp.stats();
    eprintln!(
        "MOVE relayed start by hand made a session at {cookie_at} ms: cookie requests {}, \
         fragments {}, CONFs {}",
        s1.out_cookie_request - s0.out_cookie_request,
        s1.out_fragments - s0.out_fragments,
        s1.out_conf - s0.out_conf
    );
    assert!(
        s1.out_fragments > s0.out_fragments && s1.out_cookie_request == s0.out_cookie_request,
        "the relayed path is small: the handshake went in fragments, under the cookie A \
         learned on it for the first session (so A holds that cookie)"
    );
    // The direct path opens: Validated, marked small (1408 never passes), and the
    // handshake target (a fresh hint, §9).
    n.direct.as_mut().unwrap().cut = false;
    n.busy_until("the direct path, Validated and marked small", 60, |n| {
        size_of(&n.a.dp, &hb, false, n.now).is_some()
            && n.a.dp.small_path(&hb) == Some(true)
            && n.a.dp.stats().target_changes > s1.target_changes
    });
    let moved = n.now;
    eprintln!(
        "MOVE target moved to the direct path at {moved} ms; A's paths to B {:?}",
        n.a.dp.paths_of(&hb, n.now)
    );
    assert!(
        moved - cookie_at < 100_000,
        "the relayed cookie is still live: {} ms after A learned it",
        moved - cookie_at
    );
    let before = n.a.dp.stats();
    eprintln!(
        "MOVE A before the start by hand: INITs {}, cookie requests {}, fragments {}, \
         endpoint {:?}, target changes {}",
        before.out_init,
        before.out_cookie_request,
        before.out_fragments,
        n.a.dp.endpoint().counters(),
        before.target_changes
    );
    let old = n.a.dp.endpoint().session(&hb, Slot::Current).map(|s| s.0);
    n.a.dp.connect_by_hand(&hb, n.now).unwrap();
    let after = n.a.dp.stats();
    assert_eq!(
        (
            after.out_cookie_request - before.out_cookie_request,
            after.out_fragments - before.out_fragments,
        ),
        (1, 0),
        "the attempt starts with a cookie request, not with fragments under the relayed \
         path's cookie"
    );
    n.until("a new session, on the direct path", 10, |n| {
        normal(&n.a.dp, &hb) && n.a.dp.endpoint().session(&hb, Slot::Current).map(|s| s.0) != old
    });
    eprintln!(
        "MOVE new session {} ms after the start by hand",
        n.now - moved
    );
    let proxy = n.direct.as_ref().unwrap();
    assert!(
        proxy.types_from_a[7] >= 1 && proxy.types_from_b[3] >= 1,
        "the cookie request and its reply crossed the direct path"
    );
}

/// Relay §3 with k5-p's `after_gap`: a member's new normal session with a hub
/// re-opens every pair it wants there at once when it came up after a gap (no other
/// normal session with the hub alive and not judged dead by `DEAD_AFTER`), and never on a
/// rekey. And the hub answers: the open reaches the hub's relay and the grant comes back.
///
/// A rekey: A starts a handshake with the hub by hand while its session is alive; the new
/// session sends no `RELAY_OPEN` and the set stays. A gap (EN44, relay draft 27): one
/// member's leg to the hub is cut while the members send to each other; its relayed path
/// dies, §3's rule sends a `RELAY_OPEN` nothing answers, and `DEAD_AFTER` judges its
/// session with the hub dead. The leg comes back at that instant; the old session is
/// answered first and counts again, so the open goes at once on it, the hub grants the
/// same set again to both, their relayed paths start probing again, and data flows; the
/// new session that follows sends no second open ([`gap`]). First at A, which asked for
/// the set; then at B, which did not (B held the set but never wanted the pair,
/// so it never opened again).
#[test]
fn a_gap_with_the_hub_reopens_the_relayed_paths_at_once_and_a_rekey_does_not() {
    let mut n = Net::build(None, Some((0, 0)));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("a relayed session between the members", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
    });
    let opens = |l: &Loop| l.observer().relay_member_counters().opens;
    let set_of = |l: &Loop| l.observer().relay_held(&hh, &hb).map(|h| h.set_no);
    let (set0, a0) = (set_of(&n.a.dp), opens(&n.a.dp));
    assert!(set0.is_some());

    // A rekey of A's session with the hub.
    let old = normal_index(&n.a.dp, &hh);
    n.a.dp.connect_by_hand(&hh, n.now).unwrap();
    n.until("A's new session with the hub, beside the old", 10, |n| {
        normal_index(&n.a.dp, &hh).is_some_and(|i| Some(i) != old)
    });
    for _ in 0..1000 {
        n.step(1);
    }
    assert_eq!(opens(&n.a.dp), a0, "no RELAY_OPEN on a rekey");
    assert_eq!(set_of(&n.a.dp), set0, "the set outlives the rekey");

    gap(&mut n, true);
    gap(&mut n, false);
    let sb = n.b.dp.observer().relay_held(&hh, &ha).map(|h| h.set_no);
    assert_eq!(set_of(&n.a.dp), sb, "both hold the hub's set");
    n.busy_until("the relayed path back, both ways", 30, |n| {
        relayed_only(&n.a.dp, &hb, n.now) && relayed_only(&n.b.dp, &ha, n.now)
    });
    // 20 small packets of one flow in one read: a latency-class flow, of
    // which 16 may wait (`k5-net-traffic`'s `latency_flow_cap`); the
    // other 4 are refused at the sender, and nothing is lost on the way.
    for (a_to_b, what) in [(true, "A to B"), (false, "B to A")] {
        let dropped = |n: &Net| {
            let s = if a_to_b {
                n.a.dp.stats()
            } else {
                n.b.dp.stats()
            };
            (s.latency_dropped, s.traffic_dropped)
        };
        let d0 = dropped(&n);
        let got = n.send(a_to_b, 20, 0x31);
        let d1 = dropped(&n);
        eprintln!(
            "REOPEN after both gaps, {what}: {got} of 20 within 20 ms; refused at the \
             sender by the latency flow cap {}",
            d1.0 - d0.0
        );
        assert_eq!(
            (got, d1.0 - d0.0, d1.1 - d0.1),
            (16, 4, 4),
            "{what} through the hub: 16 delivered, the 4 over the flow cap refused"
        );
    }
}

/// Member A's loop (`at_a`) or B's.
fn member(n: &Net, at_a: bool) -> &Loop {
    if at_a { &n.a.dp } else { &n.b.dp }
}

/// Interface v2.15's `Effect::Handshake` (job 72e; control §7, "Back through the door",
/// rule 2): the node asks for a handshake with a hub now. The daemon makes one ordinary
/// start (`Endpoint::connect`): one INIT at once. Asked again while that attempt is
/// under way, or in K5P §9.1's back-off after it was given up (the hub does not answer
/// here), it starts nothing: no second INIT, counted as held.
#[test]
fn the_nodes_handshake_is_one_ordinary_start_that_the_back_off_holds() {
    let mut n = Net::build(None, Some((0, 0)));
    let hh = n.h.id;
    n.until("A's normal session with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
    });
    leg(&mut n, true).cut = true;
    let inits = |l: &Loop| {
        let s = l.stats();
        s.out_init + s.out_fragments + s.out_cookie_request
    };
    let mut oa = n.a.dp.observer();
    let (i0, c0) = (inits(&n.a.dp), n.a.dp.observer().node_counts());
    oa.handshake(&hh, n.now);
    n.step(1);
    assert!(inits(&n.a.dp) > i0, "an INIT at once");
    let i1 = inits(&n.a.dp);
    // Again while it is under way: nothing.
    oa.handshake(&hh, n.now);
    for _ in 0..100 {
        n.step(1);
    }
    let c1 = n.a.dp.observer().node_counts();
    assert_eq!(c1.handshakes_asked, c0.handshakes_asked + 2);
    assert_eq!(
        c1.handshakes_held,
        c0.handshakes_held + 1,
        "the second held"
    );
    assert_eq!(inits(&n.a.dp), i1, "no second INIT");
    // Past the attempt's 5 s (given up: the hub answers nothing), in the back-off.
    let t = n.now + 5_100;
    n.until("the attempt given up", 6, |n| n.now >= t);
    let i2 = inits(&n.a.dp);
    oa.handshake(&hh, n.now);
    for _ in 0..50 {
        n.step(1);
    }
    let c2 = n.a.dp.observer().node_counts();
    assert_eq!(
        c2.handshakes_held,
        c1.handshakes_held + 1,
        "held by the back-off"
    );
    assert_eq!(inits(&n.a.dp), i2, "no INIT in the back-off");
}

/// The leg between the hub and member A (`at_a`) or B: its A side is the hub, its B side
/// the member.
fn leg(n: &mut Net, at_a: bool) -> &mut Proxy {
    let (la, lb) = n.legs.as_mut().expect("the legs");
    if at_a { la } else { lb }
}

/// What a member sent toward the hub that is a handshake (K5P §4: INIT, fragment, cookie
/// request), seen on its leg whether cut or not.
fn tries(n: &Net, at_a: bool) -> u64 {
    let (la, lb) = n.legs.as_ref().expect("the legs");
    let t = if at_a { la } else { lb }.types_from_b;
    t[1] + t[5] + t[7]
}

/// A log for a failure, of which nothing is asserted ([`Net::frames`]): each change, at
/// its instant in ms from `t0`, of the relay frames in, out and refused by k5-p at the
/// hub, A and B (at the hub the opens are in and the grants and refusals out; at a member
/// the other way).
struct FramesLog {
    t0: u64,
    /// When the cut leg came back, if it has.
    back: Option<u64>,
    last: [(u64, u64, u64); 3],
    changes: Vec<(u64, &'static str, u64, u64, u64)>,
}

impl FramesLog {
    fn counts(n: &Net) -> [(u64, u64, u64); 3] {
        [&n.h.dp, &n.a.dp, &n.b.dp].map(|l| {
            let c = l.observer().relay_counts().0;
            (c.frames_in, c.frames_out, c.frames_refused)
        })
    }

    fn new(n: &Net, t0: u64) -> FramesLog {
        FramesLog {
            t0,
            back: None,
            last: Self::counts(n),
            changes: Vec::new(),
        }
    }

    fn look(&mut self, n: &Net) {
        let now = Self::counts(n);
        for (k, who) in ["hub", "A", "B"].into_iter().enumerate() {
            if now[k] != self.last[k] {
                let (i, o, r) = now[k];
                self.changes.push((n.now - self.t0, who, i, o, r));
            }
        }
        self.last = now;
    }

    fn said(&self) -> String {
        format!(
            "relay frames (ms from the cut, where, in, out, refused), the leg back at {:?}: \
             {:?}",
            self.back.map(|b| b - self.t0),
            self.changes
        )
    }
}

/// One gap at member A (`at_a`) or B, as relay §3's second case and EN44 (relay draft 27)
/// say: the leg to the hub is cut while the members send to each other, and is back at
/// the instant `DEAD_AFTER` fires there and the new handshake starts (its INIT and the
/// request that goes with it, paths §6, are lost to the cut). The hub keeps its sessions
/// and its table. The member's next request on its path to the hub is answered on the
/// old session before the INIT's resend at 1 s: that session counts again, so the member
/// sends `RELAY_OPEN` at once, on it. The hub grants the set again, with the same
/// `set_no`, to both members; at both, the set's relayed paths start their probing
/// schedule again and are Validated within a second; and IP packets flow again both
/// ways. When the handshake completes, the new session is no gap: no second open.
fn gap(n: &mut Net, at_a: bool) {
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    let who = if at_a { "A" } else { "B" };
    let m = |n: &Net| member(n, at_a).observer();
    let opens = |n: &Net| m(n).relay_member_counters().opens;
    let revived = |n: &Net| m(n).relay_counts().0.opens_on_revival;
    let frames_in = |l: &Loop| l.observer().relay_counts().0.frames_in;
    let sets = |n: &Net| {
        (
            n.a.dp.observer().relay_held(&hh, &hb).map(|h| h.set_no),
            n.b.dp.observer().relay_held(&hh, &ha).map(|h| h.set_no),
        )
    };
    let set0 = sets(n);
    assert!(
        set0.0.is_some() && set0.0 == set0.1,
        "both hold the hub's set"
    );
    let old = normal_index(member(n, at_a), &hh);
    let cut = n.now;
    // A diagnostic for a failure only (nothing below asserts on it): from the cut, each
    // change of the relay frames in, out and refused at the hub, A and B, at its instant.
    n.frames = Some(FramesLog::new(n, cut));
    // Cut until DEAD_AFTER starts the handshake, and back at that instant.
    let tries0 = tries(n, at_a);
    leg(n, at_a).cut = true;
    n.busy_until(
        &format!("{who}'s session with the hub judged dead: a new attempt"),
        120,
        |n| tries(n, at_a) > tries0,
    );
    leg(n, at_a).cut = false;
    let back = n.now;
    if let Some(f) = n.frames.as_mut() {
        f.back = Some(back);
    }
    let (o0, r0) = (opens(n), revived(n));
    // The grant again at A and at B: in the step it arrives, each sends a probe (its
    // relayed path's schedule starts again from its first request). It may arrive in the
    // open's own step: a step polls the three loops and hands on what the forwarders hold
    // three times over, so the open, the hub's grants and their arrival at both can all
    // fall in one step (on a loaded machine they did). So what each member has taken in
    // and probed is read before every step, the open's included.
    let probes = |l: &Loop| l.path_stats().1.probes_sent;
    let before = |n: &Net| [&n.a.dp, &n.b.dp].map(|l| (frames_in(l), probes(l)));
    let seen = |n: &Net, b: [(u64, u64); 2], g: &mut [Option<(u64, bool)>; 2]| {
        for (k, l) in [&n.a.dp, &n.b.dp].into_iter().enumerate() {
            if g[k].is_none() && frames_in(l) > b[k].0 {
                g[k] = Some((n.now, probes(l) > b[k].1));
            }
        }
    };
    let mut g = [None, None];
    n.busy = true;
    let mut opened = None;
    while opened.is_none() {
        assert!(
            n.now < back + 5_000,
            "{who} sent no RELAY_OPEN after the gap; relay {:?}; {}",
            m(n).relay_member_counters(),
            n.frames_said()
        );
        let b = before(n);
        n.step(1);
        if opens(n) > o0 {
            opened = Some(n.now);
            seen(n, b, &mut g);
        }
    }
    let opened = opened.unwrap();
    assert_eq!(
        normal_index(member(n, at_a), &hh),
        old,
        "{who}'s open went on the old session: the new one is not up"
    );
    assert_eq!(
        revived(n),
        r0 + 1,
        "{who}'s open is the one of a session that counts again"
    );
    assert!(
        opened - back < 1_000,
        "{who}'s open {} ms after the leg came back: before the INIT's resend at 1 s",
        opened - back
    );
    while g[0].is_none() || g[1].is_none() {
        assert!(
            n.now < opened + 1_000,
            "{who}'s gap: the grant again at A {:?} and at B {:?}; its open at cut+{}; {}",
            g[0],
            g[1],
            opened - cut,
            n.frames_said()
        );
        let b = before(n);
        n.step(1);
        seen(n, b, &mut g);
    }
    let [(ta, sa), (tb, sb)] = g.map(Option::unwrap);
    let granted = ta.max(tb);
    assert_eq!(
        sets(n),
        set0,
        "the same set_no at both; {}",
        n.frames_said()
    );
    assert!(
        sa && sb,
        "{who}'s gap: A probed in the step its grant came ({sa}), and B ({sb}); {}",
        n.frames_said()
    );
    // Within a second of the grant, at both (K5P draft 100: the pair's sessions that
    // crossed earlier survive the cut, so each first restarted request is answered).
    n.until(
        &format!("both relayed paths Validated again ({who}'s gap)"),
        1,
        |n| relayed_only(&n.a.dp, &hb, n.now) && relayed_only(&n.b.dp, &ha, n.now),
    );
    let validated = n.now;
    // The new session comes up, and is no gap.
    n.until(&format!("{who}'s new session with the hub"), 10, |n| {
        normal_index(member(n, at_a), &hh).is_some_and(|i| Some(i) != old)
    });
    let up = n.now;
    for _ in 0..1000 {
        n.step(1);
    }
    n.busy = false;
    assert_eq!(
        opens(n),
        o0 + 1,
        "{who} sent no second RELAY_OPEN when its handshake completed; {}",
        n.frames_said()
    );
    // Data flows again, both ways.
    for _ in 0..20 {
        n.step(1);
    }
    n.a.dp.tun_mut().take();
    n.b.dp.tun_mut().take();
    let got = n.send(true, 5, 0x41);
    assert_eq!(got, 5, "A to B after {who}'s gap; {}", n.frames_said());
    let got = n.send(false, 5, 0x42);
    assert_eq!(got, 5, "B to A after {who}'s gap; {}", n.frames_said());
    n.frames = None;
    eprintln!(
        "EN44 gap at {who}: the leg back {} ms after the cut, at DEAD_AFTER's attempt; \
         RELAY_OPEN on the old session {} ms later; the grant at both {} ms after that; \
         both relayed paths Validated {} ms after the grant; the new session up {} ms \
         after the leg came back, with no second open",
        back - cut,
        opened - back,
        granted - opened,
        validated - granted,
        up - back
    );
}

/// The hub restarts: its data loop dropped (a process gone, its sockets closed) and made
/// again on the same port from its key, with the pair keys it kept (each `KeysChanged`
/// written to its file, as a daemon does), and given its peers again by its control
/// plane. Its relay table is gone with it (Relay §7: "the table is gone"). No legs.
fn restart_hub(n: &mut Net) {
    assert!(
        n.legs.is_none(),
        "a restart of the hub is made without legs"
    );
    for (peer, k) in n.h.dp.take_changed_keys() {
        n.h.key.set_pair(peer, k);
    }
    let real = n.h.real;
    // A loop on another port stands in while the old one is dropped.
    let stand_in = machine(true, 99, None).dp;
    drop(std::mem::replace(&mut n.h.dp, stand_in));
    let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    s.hub = true;
    let dp = Dataplane::new(
        &n.h.key,
        s,
        FakeTun::default(),
        &[real],
        Vec::new(),
        OsEntropy,
        n.now,
    )
    .unwrap();
    n.h.dp = dp;
    assert_eq!(n.h.dp.local_addrs()[0], real, "the same port");
    let (ra, rb, rh) = (n.a.real, n.b.real, n.h.real);
    let (va, vb, vh) = (n.a.virt, n.b.virt, n.h.virt);
    n.h.dp
        .set_address_map(vec![(rh, vh), (ra, va), (rb, vb)], n.now);
    let (rules, members) = (rules(), members(n));
    let (rec_a, rec_b) = (record(&n.a, false, A_V4), record(&n.b, false, B_V4));
    let (ha, hb, now) = (n.a.id, n.b.id, n.now);
    let p = RustCrypto;
    let mut oh = n.h.dp.observer();
    assert!(oh.node_admit(&ha, &rec_a, false, BOTH, stored_of(&p, &n.h.key, &ha), now));
    assert!(oh.node_admit(&hb, &rec_b, false, BOTH, stored_of(&p, &n.h.key, &hb), now));
    oh.policy(&rules, &members, now);
    oh.ready(&NETWORK, &[ha, hb], now);
}

/// Relay draft 10, EN15 and RL9a: the hub restarts while A's old session with it is
/// still alive at A; the pair has traffic and A's path to the hub is Validated. A's
/// relayed path, Validated until then, goes to Probing, and IN THAT STEP A sends
/// `RELAY_OPEN` on its old session (§3's third case, at once). Nothing answers it. 15 s
/// after that open `DEAD_AFTER` starts A's handshake (K5P §5); on the new session A opens
/// the pair (§3's second case), and the grant has a new `set_no` and replaces the set at
/// both peers. (Before draft 10 the open came 10 s after the path went to Probing, and
/// the new session that much later.)
#[test]
fn a_hub_restart_is_noticed_at_once_by_a_relayed_path_that_worked() {
    let mut n = Net::new();
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy_until("a relayed session between the members", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
    });
    let set_of = |l: &Loop, peer: &[u8; 16]| l.observer().relay_held(&hh, peer).map(|h| h.set_no);
    let opens = |l: &Loop| l.observer().relay_member_counters().opens;
    let set0 = set_of(&n.a.dp, &hb).expect("A holds the set");
    assert_eq!(set_of(&n.b.dp, &ha), Some(set0));
    let old = normal_index(&n.a.dp, &hh);
    let relayed_state = |n: &Net| {
        n.a.dp
            .paths_of(&hb, n.now)
            .iter()
            .find(|v| matches!(v.via, Via::Relayed(_)) && v.lane == 0)
            .map(|v| v.state)
    };
    restart_hub(&mut n);
    let t0 = n.now;
    let o0 = opens(&n.a.dp);
    n.busy = true;
    let wall = Instant::now();
    let (mut probing_at, mut open_at, mut session_at) = (None, None, None);
    while session_at.is_none() {
        assert!(
            n.now < t0 + 40_000 && wall.elapsed() < Duration::from_secs(120),
            "A's new session with the restarted hub: relayed path {:?}, opens {} (before {o0}), \
             probing at {probing_at:?}, open at {open_at:?}",
            relayed_state(&n),
            opens(&n.a.dp)
        );
        n.step(10);
        if probing_at.is_none() && relayed_state(&n) == Some(State::Probing) {
            probing_at = Some(n.now);
        }
        if open_at.is_none() && opens(&n.a.dp) > o0 {
            open_at = Some(n.now);
        }
        if normal_index(&n.a.dp, &hh).is_some_and(|i| Some(i) != old) {
            session_at = Some(n.now);
        }
    }
    let (probing_at, open_at, session_at) = (
        probing_at.expect("A's relayed path went to Probing"),
        open_at.expect("A opened"),
        session_at.unwrap(),
    );
    eprintln!(
        "EN15 hub restart: A's relayed path in Probing {} ms after it, A's RELAY_OPEN {} ms \
         after it, A's new session with the hub {} ms after the open (the test's clock)",
        probing_at - t0,
        open_at - t0,
        session_at - open_at
    );
    assert_eq!(
        open_at, probing_at,
        "the open went in the step the relayed path went to Probing"
    );
    assert!(
        (15_000..=16_000).contains(&(session_at - open_at)),
        "DEAD_AFTER from the open: the new session {} ms after it",
        session_at - open_at
    );
    n.busy_until("the new set at both peers, its path Validated", 10, |n| {
        let (sa, sb) = (set_of(&n.a.dp, &hb), set_of(&n.b.dp, &ha));
        sa.is_some_and(|s| s != set0) && sa == sb && relayed_only(&n.a.dp, &hb, n.now)
    });
    eprintln!(
        "EN15 the new set at both peers and A's relayed path Validated {} ms after the restart",
        n.now - t0
    );
}

/// What A's relay did while the clock ran: the times its `RELAY_OPEN`s went (resends
/// included) and the times a set it asked for was closed within 10 seconds of its grant.
#[derive(Default)]
struct AOpens {
    opens: Vec<u64>,
    unkept: Vec<u64>,
}

/// Steps the clock 100 ms at a time, with one packet from A for B every step (A needs
/// the path at once and again and again, EN33), until `stop` says so or `secs` have
/// passed; what A's relay did is added to `seen`. False if `secs` ran out.
fn a_needs_b(
    n: &mut Net,
    secs: u64,
    seen: &mut AOpens,
    mut stop: impl FnMut(&Net, &AOpens) -> bool,
) -> bool {
    let f = Flow::new(false, false, true);
    let counters = |n: &Net| n.a.dp.observer().relay_member_counters();
    let mut c = counters(n);
    for i in 0..secs * 10 {
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&f.packet(i as u16, 0, 0, &[0x33; 60], false));
        n.a.dp.tun_mut().input.push_back(r);
        n.step(100);
        n.b.dp.tun_mut().take();
        let now = counters(n);
        seen.opens
            .extend(std::iter::repeat_n(n.now, (now.opens - c.opens) as usize));
        seen.unkept.extend(std::iter::repeat_n(
            n.now,
            (now.closed_unkept - c.closed_unkept) as usize,
        ));
        c = now;
        if stop(n, seen) {
            return true;
        }
    }
    false
}

/// Relay draft 13 through three daemons: EN33 (a grant the other peer does not keep: the
/// asker waits 10, then 20 s, and the waiting ends with a grant that is kept) and EN34's
/// part a daemon can make (the close of a set that stood 10 seconds carries no wait: the
/// next need opens at once), with draft 13's doubling, which goes back to 10 seconds only
/// after a set has stood 10 seconds. B's relayed lease for A going out makes B close what
/// it holds and every grant it is sent (draft 12).
#[test]
fn en33_en34_a_grant_closed_at_once_makes_the_asker_wait_and_a_kept_set_ends_it() {
    let mut n = Net::new();
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.a.dp.path_ready(&hh, n.now)
            && n.b.dp.path_ready(&hh, n.now)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("a relayed session between the members", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
    });
    // The set A asked for has stood a while.
    for _ in 0..101 {
        n.step(100);
    }
    let rec_a = record(&n.a, false, A_V4);
    let lease = |n: &mut Net, relayed: bool| {
        let mut ob = n.b.dp.observer();
        let l = Lease {
            direct: true,
            relayed,
        };
        ob.admit(&ha, &rec_a, false, l, n.now);
    };

    // EN33: B's lease for A goes out. B closes the set; the hub tells A; that set stood
    // more than 10 s, so A opens again at its next need (EN34). Every grant from then on
    // is closed by B at once: A waits 10 s after the first such close, 20 s after the
    // second. Its lease back after the third: A's next grant is kept.
    let t0 = n.now;
    lease(&mut n, false);
    let mut seen = AOpens::default();
    let three = a_needs_b(&mut n, 60, &mut seen, |_, s| s.unkept.len() == 3);
    assert!(
        three,
        "three grants closed at once: {:?}",
        (&seen.opens, &seen.unkept)
    );
    let (o, u) = (&seen.opens, &seen.unkept);
    assert_eq!(
        o.len(),
        3,
        "one open per grant, none while waiting: {o:?} {u:?}"
    );
    assert!(
        o[0] - t0 <= 1_500,
        "after the close of a set that stood, the next need opens at once: {o:?} from {t0}"
    );
    for (k, wait) in [(1usize, 10_000u64), (2, 20_000)] {
        let gap = o[k] - u[k - 1];
        assert!(
            (wait..=wait + 1_500).contains(&gap),
            "the open after close {k} came {gap} ms after it, not {wait} ms: {o:?} {u:?}"
        );
    }
    lease(&mut n, true);
    let (u3, opens3) = (u[2], o.len());
    let kept = a_needs_b(&mut n, 45, &mut seen, |n, _| {
        let (a, b) = (
            n.a.dp.observer().relay_held(&hh, &hb),
            n.b.dp.observer().relay_held(&hh, &ha),
        );
        a.is_some_and(|x| b.is_some_and(|y| x.set_no == y.set_no))
    });
    assert!(kept, "the grant after the lease is back is kept by both");
    assert_eq!(seen.unkept.len(), 3, "and closed by nobody");
    assert!(
        seen.opens[opens3..].iter().all(|t| *t >= u3 + 40_000),
        "an open of A's after the third close waited its 40 s: {:?} from {u3}",
        seen.opens
    );

    // The kept set stands 12 s; then B's lease goes out again. That close carries no
    // wait (EN34): A opens at once; its grant is closed at once, and A waits 10 s, not
    // 80: the doubling went back to 10 seconds when the set stood 10 seconds.
    let mut idle = AOpens::default();
    a_needs_b(&mut n, 12, &mut idle, |_, _| false);
    assert!(
        n.a.dp.observer().relay_held(&hh, &hb).is_some(),
        "the set stood: {:?}",
        idle.unkept
    );
    let t1 = n.now;
    lease(&mut n, false);
    let mut again = AOpens::default();
    let two = a_needs_b(&mut n, 15, &mut again, |_, s| s.opens.len() == 2);
    let (o, u) = (&again.opens, &again.unkept);
    assert!(two, "two opens: {o:?} {u:?}");
    assert!(o[0] - t1 <= 1_500, "at once: {o:?} from {t1}");
    let gap = o[1] - u[0];
    assert!(
        (10_000..=11_500).contains(&gap),
        "10 s again after a set stood, not 80: {gap} ms ({o:?} {u:?})"
    );
}

/// Row `id` of `spec/vectors/{file}.json` (relay gap 1: the records mirrored there).
fn spec_row(file: &str, id: &str) -> json::Json {
    let path = format!(
        "{}/../../spec/vectors/{file}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    json::Json::parse(&text)
        .get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == id)
        .unwrap_or_else(|| panic!("no row {id} in {file}"))
        .clone()
}

/// EN33 (relay draft 14) and EN34 (relay group C, `spec/vectors/relay-group-c.json`)
/// replayed through three daemons, from the record's own times. B's relayed lease for A goes
/// out after the set stood (EN34: that close carries no wait, A opens at once); every grant
/// from then on B closes at once, and A waits 10 s, then 20 s (EN33). 27 s into A's next
/// wait of 40 s, B's lease holds again and B, which closed those grants only for its lease,
/// opens for the pair in that step (draft 14): the hub grants to both, the set is kept, and
/// A's wait ends with it, so A sends no open. The set stands 40 s; B's lease goes out
/// again, and A opens at once, then waits 10 s and 20 s again, not 80. (The record's close
/// reaches A 1 s after its grant, here in the same moment, so waits are compared from each
/// close. Its 100 s close is the hub's, having lost B's session; here B's lease going out
/// again closes the set, a close of a set that stood all the same. EN34's other case, a set
/// closed for forwarding nothing for 300 s, cannot be made through loops: A's need keeps
/// its relayed path's probes going through the hub, which count as forwarded.)
#[test]
fn en33_en34_replayed_the_waits_of_the_record() {
    let en33 = spec_row("relay-group-c", "EN33");
    let a_opens: Vec<u64> = en33
        .get("opens")
        .list()
        .iter()
        .map(|x| x.number())
        .collect();
    let b_opens: Vec<u64> = en33
        .get("B_opens")
        .list()
        .iter()
        .map(|x| x.number())
        .collect();
    // The record's closes reaching A, and A's waits after each young one.
    let closes: Vec<u64> = en33
        .get("steps")
        .list()
        .iter()
        .filter(|s| s.get("who").text() == "to A" && s.get("what").text() == "RELAY_CLOSE")
        .map(|s| s.get("t (s)").number())
        .collect();
    assert_eq!(closes, vec![1, 12, 33, 100, 101, 112, 133]);
    let (first_waits, b_after, later_waits) = (
        [a_opens[1] - closes[0], a_opens[2] - closes[1]],
        b_opens[0] - closes[2],
        [a_opens[4] - closes[4], a_opens[5] - closes[5]],
    );
    assert_eq!(
        (first_waits, b_after, later_waits),
        ([10, 20], 27, [10, 20])
    );
    assert!(
        !a_opens.iter().any(|t| (33..100).contains(t)),
        "A opens nothing after B's open ends its wait: {a_opens:?}"
    );
    assert_eq!(
        a_opens[3], closes[3],
        "at once after the close of a set that stood"
    );
    let en34 = spec_row("relay-group-c", "EN34");
    let at_once = en34
        .get("cases")
        .get("closed 11 s after its grant")
        .get("opens (s)")
        .list()
        .iter()
        .map(|x| x.number())
        .collect::<Vec<_>>();
    assert_eq!(
        at_once,
        vec![0, 11],
        "EN34: an open in the second of the close"
    );
    let mut n = Net::new();
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("a relayed session between the members", 60, |n| {
        normal(&n.a.dp, &hb) && relayed_only(&n.a.dp, &hb, n.now)
    });
    // EN34's set: it stands 11 s.
    let granted = n.now;
    while n.now < granted + 11_000 {
        n.step(100);
    }
    let rec_a = record(&n.a, false, A_V4);
    let lease = |n: &mut Net, relayed: bool| {
        let mut ob = n.b.dp.observer();
        ob.admit(
            &ha,
            &rec_a,
            false,
            Lease {
                direct: true,
                relayed,
            },
            n.now,
        );
    };
    let check_waits = |o: &[u64], u: &[u64], waits: &[u64], what: &str| {
        for (k, wait) in waits.iter().enumerate() {
            let gap = o[k + 1] - u[k];
            assert!(
                (wait * 1_000..=wait * 1_000 + 1_000).contains(&gap),
                "{what}: the open after close {} came {gap} ms after it, the record's wait \
                 {wait} s: {o:?} {u:?}",
                k + 1
            );
        }
    };
    lease(&mut n, false);
    let t0 = n.now;
    let mut seen = AOpens::default();
    let three = a_needs_b(&mut n, 60, &mut seen, |_, s| s.unkept.len() == 3);
    let (o, u) = (seen.opens.clone(), seen.unkept.clone());
    assert!(three, "three grants closed young: {o:?} {u:?}");
    assert!(
        o[0] - t0 <= 1_000,
        "EN34: the close of a set that stood {} s: an open at once, not {} ms later",
        at_once[1],
        o[0] - t0
    );
    check_waits(&o, &u, &first_waits, "EN33");
    // B's lease back 27 s into A's 40 s wait.
    let mut quiet = AOpens::default();
    let u2 = u[2];
    a_needs_b(&mut n, 30, &mut quiet, |n, _| n.now >= u2 + b_after * 1_000);
    assert!(quiet.opens.is_empty(), "A waits: {:?}", quiet.opens);
    let b_opens0 = n.b.dp.observer().relay_member_counters().opens;
    lease(&mut n, true);
    assert_eq!(
        n.b.dp.observer().relay_member_counters().opens,
        b_opens0 + 1,
        "B opens for the pair in the step its lease holds again"
    );
    let mut kept = AOpens::default();
    let held = a_needs_b(&mut n, 5, &mut kept, |n, _| {
        let (a, b) = (
            n.a.dp.observer().relay_held(&hh, &hb),
            n.b.dp.observer().relay_held(&hh, &ha),
        );
        a.is_some_and(|x| b.is_some_and(|y| x.set_no == y.set_no))
    });
    assert!(held, "the grant to both is kept");
    assert!(
        kept.opens.is_empty() && kept.unkept.is_empty(),
        "A sent no open: {:?}",
        kept.opens
    );
    // The set stands 40 s; B's lease goes out again.
    let stood = closes[3] - b_opens[0];
    let mut standing = AOpens::default();
    let since = n.now;
    a_needs_b(&mut n, stood + 5, &mut standing, |n, _| {
        n.now >= since + stood * 1_000
    });
    assert!(standing.opens.is_empty(), "{:?}", standing.opens);
    lease(&mut n, false);
    let t1 = n.now;
    let mut again = AOpens::default();
    let three = a_needs_b(&mut n, 60, &mut again, |_, s| s.opens.len() == 3);
    let (o, u) = (&again.opens, &again.unkept);
    assert!(three, "three opens: {o:?} {u:?}");
    assert!(
        o[0] - t1 <= 1_000,
        "at once after a set that stood: {o:?} from {t1}"
    );
    check_waits(o, u, &later_waits, "EN33 after 100 s");
}

/// Paths draft 29 (§6, §7.1, §9; PN57 to PN59) and draft 30 (PN60) through three loops:
/// a member's NAT gives it another IP address mid-session. A is behind a NAT from the
/// start (the hub sees it at 198.18.7.1:40000, not at its own address) and sends B a
/// packet every 100 ms through the hub. Then the NAT sends A's packets from
/// 198.18.7.2:40000, and what the hub sends to the old address is lost. A's control
/// frames to the hub (its resends, its relay frames) keep its path to the hub busy, and
/// K5P renews A's session with the hub every 15 seconds (`DEAD_AFTER`) from the new
/// address, its ACK marking the path alive.
/// - A sends the hub a probe request within 25 s of the move, whatever else it sends
///   (PN57); and if a handshake with the hub starts before that, with its first datagram,
///   in the same millisecond (PN58).
/// - The hub's response fails A's address check and is the hub's report, so A's list is
///   rebuilt and sent; the hub applies it and validates the new address (PN60: well
///   within the 5 seconds a list may wait).
/// - Relaying starts again right after that: the hub's request to the new address
///   restarts A's relayed path's probing schedule (PN59), and B's TUN gets A's packets
///   within a second of the hub validating the new address.
#[test]
fn a_members_nat_rebinding_is_learnt_by_the_hub_and_relaying_resumes() {
    let mut n = Net::build(None, Some((0, 0)));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    let nat1: SocketAddr = "198.18.7.1:40000".parse().unwrap();
    let nat2: SocketAddr = "198.18.7.2:40000".parse().unwrap();
    let (rh, vh, vb, ra, va) = (n.h.real, n.h.virt, n.b.virt, n.a.real, n.a.virt);
    let (la, lb) = {
        let (x, y) = n.legs.as_ref().unwrap();
        (x.addr(), y.addr())
    };
    // A behind a NAT from the start: the hub sees it at nat1.
    n.h.dp
        .set_address_map(vec![(rh, vh), (la, nat1), (lb, vb)], n.now);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy_until("a relayed session between the members", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
    });
    let hub_path = |n: &Net, at: SocketAddr| {
        n.h.dp
            .paths_of(&ha, n.now)
            .iter()
            .find(|v| matches!(v.via, Via::Direct { remote, .. } if k5net_daemon::paths::socket_of(remote) == at))
            .map(|v| v.state)
    };
    assert_eq!(
        hub_path(&n, nat1),
        Some(State::Validated),
        "the hub's path to A at nat1"
    );
    assert_eq!(n.send(true, 5, 0x91), 5, "relayed before the rebinding");
    // The rebinding: A's packets now reach the hub through another forwarder, seen as
    // nat2; the hub's own sends to nat1 go nowhere.
    let mut p2 = Proxy::new();
    p2.a = rh;
    p2.b = ra;
    let sa = n._sinks.0.local_addr().unwrap();
    n.h.dp
        .set_address_map(vec![(rh, vh), (p2.addr(), nat2), (lb, vb)], n.now);
    n.a.dp
        .set_address_map(vec![(ra, va), (p2.addr(), vh), (sa, vb)], n.now);
    n.legs.as_mut().unwrap().0 = p2;
    n.b.dp.tun_mut().take();
    let t0 = n.now;
    let address0 = n.a.dp.path_stats().0.response_address;
    let f = Flow::new(false, false, true);
    let (mut req_at, mut hs_at, mut heard_at, mut validated_at, mut back_at) =
        (None, None, None, None, None);
    let mut k = 0u16;
    while back_at.is_none() {
        assert!(
            n.now < t0 + 60_000,
            "after the rebinding: A's first request to the hub at {req_at:?} ms, its first \
             handshake datagram at {hs_at:?}, the hub's report heard at {heard_at:?}, nat2 \
             validated at {validated_at:?}; the hub's paths to A {:?}; A's paths to B {:?}; \
             A's path counters {:?}",
            n.h.dp
                .paths_of(&ha, n.now)
                .iter()
                .map(|v| (v.via, v.state))
                .collect::<Vec<_>>(),
            n.a.dp
                .paths_of(&hb, n.now)
                .iter()
                .map(|v| (v.via, v.state))
                .collect::<Vec<_>>(),
            n.a.dp.path_stats(),
        );
        if (n.now - t0).is_multiple_of(100) {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&f.packet(k, 0, 0, &[0x92; 100], false));
            k = k.wrapping_add(1);
            n.a.dp.tun_mut().input.push_back(r);
        }
        n.step(1);
        let t = n.now - t0;
        let leg = &n.legs.as_ref().unwrap().0;
        if req_at.is_none() && leg.probes_from_b > 0 {
            req_at = Some(t);
        }
        // A's handshake initiations: cookie requests, INITs and INIT fragments.
        let inits = leg.types_from_b[1] + leg.types_from_b[5] + leg.types_from_b[7];
        if hs_at.is_none() && inits > 0 {
            hs_at = Some(t);
        }
        if heard_at.is_none() && n.a.dp.path_stats().0.response_address > address0 {
            heard_at = Some(t);
        }
        if validated_at.is_none() && hub_path(&n, nat2) == Some(State::Validated) {
            validated_at = Some(t);
        }
        if validated_at.is_some() && !n.b.dp.tun_mut().take().is_empty() {
            back_at = Some(t);
        } else {
            n.b.dp.tun_mut().take();
        }
    }
    eprintln!(
        "NAT after the rebinding: A's first request to the hub at {req_at:?} ms, its first \
         handshake datagram at {hs_at:?}, the hub's new report at {heard_at:?}, nat2 \
         validated at {validated_at:?}, B's TUN got A's packets again at {back_at:?}"
    );
    let req = req_at.expect("a request");
    assert!(
        req <= 25_000,
        "a request to the hub within 25 s (PN57): {req} ms"
    );
    if let Some(hs) = hs_at.filter(|h| *h <= 25_000) {
        assert_eq!(
            req, hs,
            "the request with the handshake's first datagram (PN58)"
        );
    }
    let heard = heard_at.expect("the hub's report");
    assert!(
        heard <= req + 10,
        "the hub's response with nat2 at {heard} ms"
    );
    let validated = validated_at.unwrap();
    assert!(
        validated <= heard + 5_000,
        "the hub validates nat2 within its list's wait (PN60): {validated} ms"
    );
    let back = back_at.unwrap();
    assert!(
        back <= validated + 1_000,
        "relaying again within a second of the hub's validation (PN59): {back} ms"
    );
}

/// R5.12 (relay §5: a peer uses the smaller of the hub's figure and what its own probes
/// confirm), relay group C replayed through three daemons: A's set with B granted at
/// figure 1440; A's own end-to-end probes then confirm 1408 (A's leg to the hub stops
/// carrying the 1,450-byte envelopes); the hub's `RELAY_SIZE` 1232 (given by hand: the
/// hub does not watch a size it has confirmed, Paths §6); then A's leg carries everything
/// again and `RELAY_SIZE` 1440. A's relayed path's size after each step is the record's.
/// (Each size is waited for, A's watch taking its three misses; the record states no
/// times.)
#[test]
fn r5_12_replayed_a_relayed_paths_size_through_its_figure_and_its_probes() {
    use k5net_relay::frames::Frame;
    let row = spec_row("relay-group-c", "R5.12");
    let want: Vec<usize> = row
        .get("steps")
        .list()
        .iter()
        .map(|s| s.get("A's size").number() as usize)
        .collect();
    let mut n = Net::build(Some(1472), Some((0, 0)));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.until("the hub's sizes: 1472 toward each member", 30, |n| {
        size_of(&n.h.dp, &ha, false, n.now) == Some(1472)
            && size_of(&n.h.dp, &hb, false, n.now) == Some(1472)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy_until("a relayed path each way, the figure 1440", 60, |n| {
        relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
            && figures(n) == (Some(1440), Some(1440))
    });
    let mut got = vec![size_of(&n.a.dp, &hb, true, n.now).expect("A's relayed path")];
    // A's own probes confirm 1408: its leg carries 1,418-byte envelopes and not 1,450.
    leg(&mut n, true).max_len = 1_430;
    n.busy_until("A's own probes at 1408", 60, |n| {
        size_of(&n.a.dp, &hb, true, n.now) == Some(1408)
    });
    got.push(1408);
    let set_no =
        n.a.dp
            .observer()
            .relay_held(&hh, &hb)
            .expect("A's set")
            .set_no;
    from_hub(
        &mut n,
        true,
        &Frame::Size {
            peer: hb,
            size: 1232,
            set_no,
        },
    );
    n.busy_until("RELAY_SIZE 1232 taken", 5, |n| {
        size_of(&n.a.dp, &hb, true, n.now) == Some(1232)
    });
    got.push(1232);
    leg(&mut n, true).max_len = 0;
    from_hub(
        &mut n,
        true,
        &Frame::Size {
            peer: hb,
            size: 1440,
            set_no,
        },
    );
    n.busy_until("A's own probes up to the figure 1440", 60, |n| {
        size_of(&n.a.dp, &hb, true, n.now) == Some(1440)
    });
    got.push(1440);
    assert_eq!(got, want);
}

/// R3.11 (relay §3's fourth case: a relayed path that has never been Validated opens again
/// after 10 seconds, counted only while this machine's own path to the hub is Validated),
/// relay group C replayed through three daemons. A's grant at 0; every envelope to B is
/// lost, so A's relayed path never validates: A opens after 10 counted seconds, and again
/// 10 counted seconds later, the record's own count (its opens at 15 and 25 s count 0 to 3
/// and 8 to 15, then 15 to 25). The record's outage of A's own path to the hub (not
/// Validated from 3 s to 8 s) cannot be placed through loops: a member's path to a hub
/// leaves Validated only when a request on it goes unanswered, and with no IP traffic on a
/// hub session those are its keepalives, 25 s apart (Paths §6); a cut of A's leg for 5 s
/// leaves it Validated. So the count here runs throughout, sampled every 100 ms as A's own
/// path state gives it, and each open is compared with 10 counted seconds (within a
/// second).
#[test]
fn r3_11_replayed_a_path_never_validated_opens_after_ten_counted_seconds() {
    let row = spec_row("relay-group-c", "R3.11");
    let want: Vec<u64> = row.get("opens").list().iter().map(|x| x.number()).collect();
    assert_eq!(
        3 + (want[0] - 8),
        10,
        "the first open after 10 counted seconds"
    );
    assert_eq!(
        want[1] - want[0],
        10,
        "the second 10 s after it, all counted"
    );
    let mut n = Net::build(None, Some((0, 0)));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.a.dp.path_ready(&hh, n.now)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    leg(&mut n, false).drop_relayed_to_b = true;
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("A holds the grant", 10, |n| {
        n.a.dp.observer().relay_held(&hh, &hb).is_some()
    });
    let t0 = n.now;
    let opens = |n: &Net| n.a.dp.observer().relay_member_counters().opens;
    let (mut counted, mut open_at) = (0u64, Vec::new());
    while open_at.len() < 2 {
        assert!(
            n.now < t0 + 60_000,
            "A's opens: {open_at:?} (counted {counted} ms)"
        );
        // §3: "while the peer's own path to the hub is Validated".
        let hub_ok =
            n.a.dp
                .paths_of(&hh, n.now)
                .iter()
                .any(|v| v.lane == 0 && v.state == State::Validated);
        let before = opens(&n);
        n.step(100);
        if hub_ok {
            counted += 100;
        }
        if opens(&n) > before {
            open_at.push((n.now - t0, counted));
            counted = 0;
        }
    }
    eprintln!("R3.11 A's opens (ms after the grant, counted ms before each): {open_at:?}");
    for (k, (_, c)) in open_at.iter().enumerate() {
        assert!(
            (9_900..=11_000).contains(c),
            "open {}: after {c} counted ms, not 10 s: {open_at:?}",
            k + 1
        );
    }
}

/// R3.3 (relay §3: the relay's frames go on the peer's current normal session with the
/// hub; never on a previous one still alive, nor on another kind), relay group C replayed
/// through three daemons. A and B talk through the hub. A's relayed lease for B goes out,
/// so A closes its set: the transport packets A sends the hub in that step (its
/// `RELAY_CLOSE` among them) all carry the hub's index of A's current normal session.
/// Then A's session with the hub is rekeyed (K5P §5: A, its initiator, at `REKEY_AFTER`),
/// the old one kept alive as previous; the lease goes out again after it came back, and
/// A's close goes on the new session, none on the previous one. (The record's restricted
/// session s0 beside them is K5P's rule of which session a control frame takes, read by
/// k5-p's own tests; this machine's sessions with the hub are made by the daemon.)
#[test]
fn r3_3_replayed_the_relays_frames_go_on_the_current_normal_session() {
    let row = spec_row("relay-group-c", "R3.3");
    assert_eq!(
        (
            row.get("before_the_rekey").text(),
            row.get("after_it").text()
        ),
        ("s2", "s3")
    );
    let mut n = relayed_pair(true);
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    let rec_b = record(&n.b, false, B_V4);
    let lease = |n: &mut Net, relayed: bool| {
        let mut oa = n.a.dp.observer();
        oa.admit(
            &hb,
            &rec_b,
            false,
            Lease {
                direct: true,
                relayed,
            },
            n.now,
        );
    };
    // The indices A's packets to the hub carry in the step A closes its set.
    let close_now = |n: &mut Net| -> Vec<u32> {
        let closes = n.a.dp.observer().relay_counts().0.frames_out;
        leg(n, true).keep_index_from_b = true;
        leg(n, true).index_from_b.clear();
        lease(n, false);
        n.step(1);
        leg(n, true).keep_index_from_b = false;
        assert!(
            n.a.dp.observer().relay_counts().0.frames_out > closes,
            "A sent its RELAY_CLOSE"
        );
        assert!(n.a.dp.observer().relay_held(&hh, &hb).is_none());
        std::mem::take(&mut leg(n, true).index_from_b)
    };
    let at_hub = |n: &Net, slot: Slot| n.h.dp.endpoint().session(&ha, slot).map(|s| s.0);
    let current = at_hub(&n, Slot::Current).expect("A's session at the hub");
    let used = close_now(&mut n);
    assert!(
        !used.is_empty() && used.iter().all(|i| *i == current),
        "{used:?} vs {current}"
    );
    lease(&mut n, true);
    n.busy_until(
        "A's session with the hub rekeyed, the old one previous",
        200,
        |n| at_hub(n, Slot::Previous) == Some(current) && at_hub(n, Slot::Current) != Some(current),
    );
    n.a.dp.connect(&hb, n.now).ok();
    n.busy_until("A's set again", 30, |n| {
        n.a.dp.observer().relay_held(&hh, &hb).is_some()
    });
    let (new, previous) = (
        at_hub(&n, Slot::Current).unwrap(),
        at_hub(&n, Slot::Previous),
    );
    let used = close_now(&mut n);
    assert!(
        !used.is_empty() && used.iter().all(|i| *i == new),
        "{used:?} vs the current {new}, the previous {previous:?}"
    );
}

/// Relay draft 14 through three daemons, EN35 (a): as EN33 to the third close, after
/// which A's wait is 40 s; 10 s into that wait B's relayed lease for A holds again, and B
/// has nothing to send A. In the step of that `Admit` B sends `RELAY_OPEN` for the pair
/// (it marked the pair when it closed the grants); the hub grants to both, both keep the
/// set, and A's wait is over: A sends no `RELAY_OPEN`, and its data reaches B within a
/// few round trips of the lease, not after the 30 s left of its wait. B sends no second
/// open.
#[test]
fn en35_the_peer_whose_lease_was_out_opens_when_it_is_back_and_ends_the_askers_wait() {
    let mut n = Net::new();
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.a.dp.path_ready(&hh, n.now)
            && n.b.dp.path_ready(&hh, n.now)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("a relayed session between the members", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
    });
    for _ in 0..101 {
        n.step(100);
    }
    let rec_a = record(&n.a, false, A_V4);
    let lease = |n: &mut Net, relayed: bool| {
        let mut ob = n.b.dp.observer();
        let l = Lease {
            direct: true,
            relayed,
        };
        ob.admit(&ha, &rec_a, false, l, n.now);
    };
    let counters_a = |n: &Net| n.a.dp.observer().relay_member_counters();
    let counters_b = |n: &Net| n.b.dp.observer().relay_member_counters();

    // EN33 to the third close: A's wait is then 40 s.
    lease(&mut n, false);
    let mut seen = AOpens::default();
    let three = a_needs_b(&mut n, 60, &mut seen, |_, s| s.unkept.len() == 3);
    assert!(
        three,
        "three grants closed: {:?}",
        (&seen.opens, &seen.unkept)
    );
    let u3 = seen.unkept[2];
    assert_eq!(counters_b(&n).marked, 3, "B marked the pair at each close");
    assert_eq!(counters_b(&n).lease_opens, 0);

    // 10 s into the wait: A needs the path every 100 ms; nothing reaches B.
    let f = Flow::new(false, false, true);
    let mut i = 0u16;
    let mut a_needs = |n: &mut Net| -> usize {
        i = i.wrapping_add(1);
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&f.packet(i, 0, 0, &[0x35; 60], false));
        n.a.dp.tun_mut().input.push_back(r);
        n.step(100);
        n.b.dp.tun_mut().take().len()
    };
    let opens_a = counters_a(&n).opens;
    while n.now < u3 + 10_000 {
        assert_eq!(a_needs(&mut n), 0, "nothing reaches B while A waits");
    }
    assert_eq!(counters_a(&n).opens, opens_a, "A waits");

    // B's lease is back: B opens in that step.
    let opens_b = counters_b(&n).opens;
    let back = n.now;
    lease(&mut n, true);
    let cb = counters_b(&n);
    assert_eq!(cb.lease_opens, 1, "B opened in the step its lease returned");
    assert_eq!(cb.opens, opens_b + 1);

    // A's data reaches B within a few round trips; both keep one set; A sends no open,
    // B no second, to past the end of A's 40 s wait.
    let mut first = None;
    while n.now < u3 + 45_000 {
        if a_needs(&mut n) > 0 && first.is_none() {
            first = Some(n.now);
        }
    }
    let first = first.expect("A's data reached B");
    assert!(
        first - back <= 3_000,
        "A's data reached B {} ms after B's lease returned, not at once",
        first - back
    );
    assert_eq!(counters_a(&n).opens, opens_a, "A sent no RELAY_OPEN");
    assert_eq!(counters_b(&n).opens, opens_b + 1, "B sent no second open");
    assert_eq!(counters_a(&n).closed_unkept, 3, "nothing closed since");
    let (a, b) = (
        n.a.dp.observer().relay_held(&hh, &hb),
        n.b.dp.observer().relay_held(&hh, &ha),
    );
    assert!(
        a.is_some_and(|x| b.is_some_and(|y| x.set_no == y.set_no)),
        "both keep the set: {a:?} {b:?}"
    );
}

/// EN35's start through three daemons, as
/// [`en35_the_peer_whose_lease_was_out_opens_when_it_is_back_and_ends_the_askers_wait`]
/// has it: a relayed session between the members; then B's relayed lease for A out, and
/// A needing the path every 100 ms until the third grant B closes, after which A's wait
/// is 40 s. B marked the pair at each close. Returns the time of that third close.
fn en35_to_the_third_close(n: &mut Net) -> u64 {
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.a.dp.path_ready(&hh, n.now)
            && n.b.dp.path_ready(&hh, n.now)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("a relayed session between the members", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
    });
    for _ in 0..101 {
        n.step(100);
    }
    let rec_a = record(&n.a, false, A_V4);
    let out = Lease {
        direct: true,
        relayed: false,
    };
    n.b.dp.observer().admit(&ha, &rec_a, false, out, n.now);
    let mut seen = AOpens::default();
    let three = a_needs_b(n, 60, &mut seen, |_, s| s.unkept.len() == 3);
    assert!(
        three,
        "three grants closed: {:?}",
        (&seen.opens, &seen.unkept)
    );
    assert_eq!(
        n.b.dp.observer().relay_member_counters().marked,
        3,
        "B marked the pair at each close"
    );
    assert_eq!(n.b.dp.observer().relay_marks(), vec![(hh, ha)], "one mark");
    seen.unkept[2]
}

/// Relay drafts 16 and 17 through three daemons, EN35 (c) and (d): as (a) to the close
/// after which A's wait is 40 s; then A, B and the hub accept an entry that ends
/// `may_talk(A, B)` and one that restores it, each daemon given what its node gives for
/// such an entry: at each member a `Forget` of the other (policy §2's table: the rules
/// give the two no session, `k5-node`'s `no_session_by_policy`) and the `Policy`; the
/// rules back, the `Admit` and then the `Policy` (the node's order); at the hub the
/// `Policy` alone. A needs the path every 100 ms while the rules let the two talk.
///
/// **(c)** The rules go 2 s into the wait and come back 5 s into it, while B's lease is
/// out; B's lease holds again 10 s into it. A change of the rules forgets no mark, even
/// the `Forget` it makes: B keeps its mark through both entries and sends `RELAY_OPEN`
/// for the pair in the step its lease returns, and nothing at either entry; A sends none,
/// and its data reaches B before its wait would have ended.
///
/// **(d)** The rules go 5 s into the wait and come back 20 s into it; B's lease returns
/// 10 s into it, while they forbid the pair. B's node says nothing of A at that instant
/// (its `admit` for A is no by the rules), so B's data loop hears of the lease with the
/// `Admit` that comes back with the rules, before their `Policy`: in that step the rules
/// still forbid the pair, the mark goes and no open is sent; nor is one when the
/// `Policy` follows. A's wait runs on: its next open is 40 s after that close, and that
/// set is kept.
#[test]
fn en35_c_d_through_three_daemons_a_change_of_the_rules_forgets_no_mark() {
    for d in [false, true] {
        let case = if d { "(d)" } else { "(c)" };
        let mut n = Net::new();
        let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
        let u3 = en35_to_the_third_close(&mut n);
        let (rec_a, rec_b) = (record(&n.a, false, A_V4), record(&n.b, false, B_V4));
        let (all, members) = (rules(), members(&n));
        let none: Vec<Rule> = Vec::new();
        let counters_a = |n: &Net| n.a.dp.observer().relay_member_counters();
        let counters_b = |n: &Net| n.b.dp.observer().relay_member_counters();
        let marks_b = |n: &Net| n.b.dp.observer().relay_marks();
        let (opens_a, opens_b) = (counters_a(&n).opens, counters_b(&n).opens);
        let (go, back) = if d { (5_000, 20_000) } else { (2_000, 5_000) };
        let f = Flow::new(false, false, true);
        let mut i = 0u16;
        let mut talk = true;
        let mut first = None;
        let mut a_opened_at = Vec::new();
        while n.now < u3 + 60_000 {
            let t = n.now - u3;
            if t == go {
                let now = n.now;
                let mut oh = n.h.dp.observer();
                oh.policy(&none, &members, now);
                let mut oa = n.a.dp.observer();
                oa.forget(&hb, now);
                oa.policy(&none, &members, now);
                let mut ob = n.b.dp.observer();
                ob.forget(&ha, now);
                assert_eq!(marks_b(&n), vec![(hh, ha)], "{case}: kept at the Forget");
                ob.policy(&none, &members, now);
                assert_eq!(marks_b(&n), vec![(hh, ha)], "{case}: kept: the rules gone");
                talk = false;
            }
            if t == back {
                let now = n.now;
                let mut oh = n.h.dp.observer();
                oh.policy(&all, &members, now);
                let mut oa = n.a.dp.observer();
                oa.admit(&hb, &rec_b, false, BOTH, now);
                oa.policy(&all, &members, now);
                let mut ob = n.b.dp.observer();
                // In (d) B's relayed lease for A came back while the rules forbade them:
                // this `Admit` is the first the data loop hears of it.
                let lease = Lease {
                    direct: true,
                    relayed: d,
                };
                ob.admit(&ha, &rec_a, false, lease, now);
                if d {
                    assert!(
                        marks_b(&n).is_empty(),
                        "{case}: the marks went in the step the lease was back"
                    );
                } else {
                    assert_eq!(marks_b(&n), vec![(hh, ha)], "{case}: kept at the Admit");
                }
                ob.policy(&all, &members, now);
                assert_eq!(
                    counters_b(&n).lease_opens,
                    0,
                    "{case}: no open at the entry"
                );
                assert_eq!(counters_b(&n).opens, opens_b, "{case}: B sent nothing");
                talk = true;
            }
            if t == 10_000 && !d {
                n.b.dp.observer().admit(&ha, &rec_a, false, BOTH, n.now);
                let cb = counters_b(&n);
                assert_eq!(cb.lease_opens, 1, "{case}: B opened in the lease's step");
                assert_eq!(cb.opens, opens_b + 1);
                assert!(marks_b(&n).is_empty(), "{case}: and forgot the mark");
            }
            if talk {
                i = i.wrapping_add(1);
                let mut r = vec![0u8; 10];
                r.extend_from_slice(&f.packet(i, 0, 0, &[0x36; 60], false));
                n.a.dp.tun_mut().input.push_back(r);
            }
            let before = counters_a(&n).opens;
            n.step(100);
            if counters_a(&n).opens > before {
                a_opened_at.push(n.now - u3);
            }
            if !n.b.dp.tun_mut().take().is_empty() && first.is_none() {
                first = Some(n.now - u3);
            }
        }
        let first = first.unwrap_or_else(|| panic!("{case}: A's data never reached B"));
        let (ca, cb) = (counters_a(&n), counters_b(&n));
        if d {
            assert_eq!(cb.lease_opens, 0, "{case}: B sent no open");
            assert_eq!(cb.opens, opens_b, "{case}: B sent no open");
            assert_eq!(
                a_opened_at.len(),
                1,
                "{case}: A's one open: {a_opened_at:?}"
            );
            assert!(
                (39_900..=41_100).contains(&a_opened_at[0]),
                "{case}: A's next open 40 s after the close, at {a_opened_at:?}"
            );
            assert!(first > 40_000, "{case}: data at {first} ms, after A's open");
        } else {
            assert_eq!(cb.lease_opens, 1, "{case}: B's one open");
            assert_eq!(cb.opens, opens_b + 1, "{case}: B sent no second open");
            assert_eq!(ca.opens, opens_a, "{case}: A sent no RELAY_OPEN");
            assert!(
                (10_000..40_000).contains(&first),
                "{case}: A's data reached B at {first} ms, before A's wait was over"
            );
        }
        assert_eq!(ca.closed_unkept, 3, "{case}: nothing closed since");
        let (a, b) = (
            n.a.dp.observer().relay_held(&hh, &hb),
            n.b.dp.observer().relay_held(&hh, &ha),
        );
        assert!(
            a.is_some_and(|x| b.is_some_and(|y| x.set_no == y.set_no)),
            "{case}: both keep the set: {a:?} {b:?}"
        );
    }
}

/// Relay draft 16 through a daemon: a mark goes when this machine's own `admit` for the
/// other peer becomes no, whatever caused it. Here the cause is a notice against B itself
/// (`Effect::Suspended`: its `admit` for every member that is not a hub is no, Control
/// §6.4); its relayed lease for A and the rules are as they were.
#[test]
fn en35_a_mark_goes_when_this_machine_itself_is_suspended() {
    let mut n = Net::new();
    let (ha, hh) = (n.a.id, n.h.id);
    let _ = en35_to_the_third_close(&mut n);
    assert_eq!(n.b.dp.observer().relay_marks(), vec![(hh, ha)]);
    let now = n.now;
    n.b.dp.observer().suspended(true, now);
    assert!(
        n.b.dp.observer().relay_marks().is_empty(),
        "the mark went with B's own suspension"
    );
}

/// Job 92c, a fail-closed guard (relay §5, Paths §5): an envelope under a `recv_id` B's
/// relay holds, whose name B's path table holds no relayed path for (the two tables made
/// to disagree, as only a bug could make them), is dropped before k5-p sees it and
/// counted (`member_no_path`). It is never taken for a direct packet from that name, which
/// the direct lease (held here) would let through: nothing reaches B's TUN, and nothing
/// is judged by a lease. Its hook needs the feature `dev-relay-hooks`
/// (scripts/check.sh runs it in a step of its own).
#[cfg(feature = "dev-relay-hooks")]
#[test]
fn an_envelope_under_a_name_the_path_table_does_not_hold_is_dropped_not_judged_direct() {
    let mut n = Net::build(None, Some((0, 0)));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("a relayed session between the members", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
    });
    assert_eq!(n.send(true, 3, 0x61), 3, "A to B through the hub");

    // A's next packets for B: the hub's envelopes to B kept on B's leg, not forwarded.
    leg(&mut n, false).capture_relay = true;
    let f = Flow::new(false, false, true);
    for i in 0..3u16 {
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&f.packet(0x100 + i, 0, 0, &[0x62; 100], false));
        n.a.dp.tun_mut().input.push_back(r);
    }
    for _ in 0..5 {
        n.step(1);
    }
    let kept = std::mem::take(&mut leg(&mut n, false).kept);
    leg(&mut n, false).capture_relay = false;
    assert!(
        kept.len() >= 3,
        "the hub's envelopes to B kept: {}",
        kept.len()
    );
    assert!(
        n.b.dp.tun_mut().take().is_empty(),
        "nothing reached B meanwhile"
    );

    // B's path table loses the set's relayed paths; its relay keeps the set.
    let now = n.now;
    n.b.dp.drop_relayed_paths_for_test(&ha, &hh, now);
    assert!(
        n.b.dp.observer().relay_held(&hh, &ha).is_some(),
        "B's relay holds the set"
    );
    assert!(
        !n.b.dp
            .paths_of(&ha, now)
            .iter()
            .any(|v| matches!(v.via, Via::Relayed(_))),
        "B's path table holds no relayed path to A"
    );
    let (before, stats) = (n.b.dp.observer().relay_counts().0, n.b.dp.stats());
    let from = leg(&mut n, false).addr();
    for k in &kept {
        n.b.dp.receive_datagrams(&[(&k[..], from)], now);
    }
    let after = n.b.dp.observer().relay_counts().0;
    assert_eq!(
        after.member_no_path,
        before.member_no_path + kept.len() as u64,
        "each dropped and counted"
    );
    assert_eq!(after.member_in, before.member_in, "none given to k5-p");
    assert!(
        n.b.dp.tun_mut().take().is_empty(),
        "nothing reached B's TUN"
    );
    assert_eq!(
        n.b.dp.stats().data_no_lease,
        stats.data_no_lease,
        "nothing judged by a lease"
    );
}

/// A and B hold a set through the hub, a relayed session between them, Validated at both,
/// and data through it: the start of EN37 and EN38. With `legs`, each member's leg to
/// the hub goes through a forwarder.
fn relayed_pair(legs: bool) -> Net {
    let mut n = if legs {
        Net::build(None, Some((0, 0)))
    } else {
        Net::new()
    };
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("a relayed session between the members", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
    });
    assert_eq!(n.send(true, 3, 0x71), 3, "A to B through the hub");
    assert_eq!(n.send(false, 3, 0x72), 3, "B to A through the hub");
    n
}

/// The ids of `l`'s relayed paths to `peer`.
fn relayed_ids(l: &Loop, peer: &[u8; 16], now: u64) -> Vec<k5net_path::RelayId> {
    l.paths_of(peer, now)
        .iter()
        .filter_map(|v| match v.via {
            Via::Relayed(id) => Some(id),
            _ => None,
        })
        .collect()
}

/// A grant for {A, B} to member A (`at_a`) or B with the next `set_no` of the set the
/// member holds, `lanes` lanes, the size `size` (or the set's), and for each lane the ids
/// `change` makes of the set's (a lane the set has not: zeros). Returns it, with the
/// member's set.
fn next_grant(
    n: &Net,
    at_a: bool,
    lanes: u8,
    size: Option<u16>,
    change: impl Fn(usize, &mut k5net_relay::frames::LaneIds),
) -> (k5net_relay::frames::Frame, k5net_relay::member::Held) {
    use k5net_relay::frames::{Frame, SetNo};
    let other = if at_a { n.b.id } else { n.a.id };
    let old = member(n, at_a)
        .observer()
        .relay_held(&n.h.id, &other)
        .expect("the member's set");
    let mut set_no = old.set_no.0;
    set_no[4..].copy_from_slice(&(old.set_no.counter() + 1).to_le_bytes());
    let mut ids = old.ids;
    for (l, x) in ids.iter_mut().enumerate().take(usize::from(lanes)) {
        change(l, x);
    }
    let grant = Frame::Grant {
        req: 0,
        peer: other,
        lanes,
        size: size.unwrap_or(old.size),
        set_no: SetNo(set_no),
        ids,
    };
    (grant, old)
}

/// The hub sends `f` to member A (`at_a`) or B on its normal session with it.
fn from_hub(n: &mut Net, at_a: bool, f: &k5net_relay::frames::Frame) {
    let me = if at_a { n.a.id } else { n.b.id };
    let mut oh = n.h.dp.observer();
    oh.send(&me, f.ctype(), &f.encode(), n.now)
        .expect("a frame sent on the hub's session with the member");
}

/// [`next_grant`], sent by the hub; the member stores it. Returns the old set and the
/// new.
fn regrant(
    n: &mut Net,
    at_a: bool,
    lanes: u8,
    size: Option<u16>,
    change: impl Fn(usize, &mut k5net_relay::frames::LaneIds),
) -> (k5net_relay::member::Held, k5net_relay::member::Held) {
    use k5net_relay::frames::Frame;
    let (grant, old) = next_grant(n, at_a, lanes, size, change);
    let Frame::Grant { set_no, ids, .. } = grant else {
        unreachable!()
    };
    from_hub(n, at_a, &grant);
    let (hh, other) = (n.h.id, if at_a { n.b.id } else { n.a.id });
    n.until("the member holds the new set", 5, |n| {
        member(n, at_a)
            .observer()
            .relay_held(&hh, &other)
            .is_some_and(|h| h.set_no == set_no)
    });
    let new = member(n, at_a)
        .observer()
        .relay_held(&hh, &other)
        .expect("the member's set");
    assert_eq!(new.ids, ids, "the member stored the grant's ids");
    (old, new)
}

/// `l`'s relayed paths to `peer` in the pair table, by lane: `(lane, path, state)`.
fn lane_paths(l: &Loop, peer: &[u8; 16], now: u64) -> Vec<(u8, k5net_path::PathId, State)> {
    let mut v: Vec<_> = l
        .paths_of(peer, now)
        .iter()
        .filter(|v| v.table == Table::Pair && matches!(v.via, Via::Relayed(_)))
        .map(|v| (v.lane, v.id, v.state))
        .collect();
    v.sort_by_key(|x| x.0);
    v
}

/// EN38 at B: [`regrant`] with the set's lanes and `change` for each, then B's relayed
/// paths to A are new ones, one per lane, in Probing, the old ones removed. Returns the
/// old set and the new.
fn en38_regrant(
    n: &mut Net,
    change: impl Fn(&mut k5net_relay::frames::LaneIds),
) -> (k5net_relay::member::Held, k5net_relay::member::Held) {
    let ha = n.a.id;
    let before = lane_paths(&n.b.dp, &ha, n.now);
    let lanes =
        n.b.dp
            .observer()
            .relay_held(&n.h.id, &ha)
            .expect("B's set")
            .lanes;
    assert_eq!(before.len(), usize::from(lanes), "{before:?}");
    let (old, new) = regrant(n, false, lanes, None, |_, l| change(l));
    let now = n.now;
    let after = lane_paths(&n.b.dp, &ha, now);
    assert_eq!(
        after.len(),
        usize::from(new.lanes),
        "one path per lane: {after:?}"
    );
    assert!(
        after.iter().all(|x| x.2 == State::Probing),
        "each lane's path new, in Probing: {after:?}"
    );
    assert!(
        after.iter().all(|x| before.iter().all(|y| y.1 != x.1)),
        "the old paths removed: before {before:?}, now {after:?}"
    );
    (old, new)
}

/// Relay draft 18, EN38 (a) (§3, "Another `set_no`"; job 92d: `relay_sync_paths` compares
/// both names of each lane): B holds a set for {A, B} at the hub, its paths Validated. A
/// grant with the next `set_no` repeats each lane's `send_id` with a new `recv_id`. B
/// replaces the set, and each lane's path is a new one in Probing, the old removed. An
/// envelope under the dropped `recv_id` is dropped (none of B's `recv_id`s); one under the
/// new id (A's own packets, kept on B's leg and given the new id, as the hub would forward
/// them under the new set) reaches B's TUN. With the send name alone compared, B's path
/// table kept the old paths, Validated, with the old receive names, and the guard of job
/// 92c dropped each packet under the new id (`member_no_path`).
#[test]
fn en38_a_a_new_set_with_the_same_send_ids_and_new_recv_ids_makes_new_paths() {
    use k5net_relay::envelope::{PathId, write_header};
    let mut n = relayed_pair(true);
    let (old, new) = en38_regrant(&mut n, |l| {
        l.recv_id = PathId(l.recv_id.0.map(|b| b ^ 0x5A))
    });
    for l in 0..usize::from(old.lanes) {
        assert_eq!(new.ids[l].send_id, old.ids[l].send_id, "the same send id");
        assert_ne!(new.ids[l].recv_id, old.ids[l].recv_id, "a new receive id");
    }

    // A's next packets for B, kept on B's leg: the hub forwards them under the old ids.
    leg(&mut n, false).capture_relay = true;
    let f = Flow::new(false, false, true);
    for i in 0..3u16 {
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&f.packet(0x200 + i, 0, 0, &[0x73; 100], false));
        n.a.dp.tun_mut().input.push_back(r);
    }
    for _ in 0..5 {
        n.step(1);
    }
    let kept = std::mem::take(&mut leg(&mut n, false).kept);
    leg(&mut n, false).capture_relay = false;
    let lane_of = |k: &[u8]| {
        let id = PathId(k[2..10].try_into().unwrap());
        (0..usize::from(old.lanes)).find(|&l| old.ids[l].recv_id == id)
    };
    let under_old: Vec<Vec<u8>> = kept
        .iter()
        .filter(|k| lane_of(k).is_some())
        .cloned()
        .collect();
    assert!(
        under_old.len() >= 3,
        "A's envelopes to B kept: {} of {}",
        under_old.len(),
        kept.len()
    );
    assert!(
        n.b.dp.tun_mut().take().is_empty(),
        "nothing reached B meanwhile"
    );
    let now = n.now;
    let from = leg(&mut n, false).addr();

    // Under the dropped id: dropped, none of B's receive ids.
    let before = n.b.dp.observer().relay_counts().0;
    for k in &under_old {
        n.b.dp.receive_datagrams(&[(&k[..], from)], now);
    }
    let after = n.b.dp.observer().relay_counts().0;
    assert_eq!(
        after.member_unknown_id - before.member_unknown_id,
        under_old.len() as u64,
        "each envelope under the dropped id dropped as none of B's recv_ids"
    );
    assert!(
        n.b.dp.tun_mut().take().is_empty(),
        "nothing under the dropped id reached B's TUN"
    );

    // Under the new id: taken.
    let before = after;
    for k in &under_old {
        let mut k = k.clone();
        let l = lane_of(&k).unwrap();
        write_header(new.ids[l].recv_id, &mut k);
        n.b.dp.receive_datagrams(&[(&k[..], from)], now);
    }
    let after = n.b.dp.observer().relay_counts().0;
    let got = n.b.dp.tun_mut().take();
    assert_eq!(
        (got.len(), after.member_no_path - before.member_no_path),
        (3, 0),
        "the three packets under the new receive ids delivered, none dropped for a name the \
         path table does not hold: delivered {}, dropped by the guard {} (member_no_path), \
         taken in {}",
        got.len(),
        after.member_no_path - before.member_no_path,
        after.member_in - before.member_in
    );
}

/// Relay draft 18, EN38 (b): as (a), but the grant gives each lane a new `send_id` and
/// repeats its `recv_id`. B replaces the set, each lane's path is a new one in Probing,
/// the old removed, and the name it sends under is the new `send_id`'s: what B sends on
/// its relayed paths now goes under ids the hub never granted, so the hub drops it as an
/// unknown id and A gets none of it.
#[test]
fn en38_b_a_new_set_with_new_send_ids_and_the_same_recv_ids_makes_new_paths() {
    use k5net_relay::envelope::PathId;
    let mut n = relayed_pair(false);
    let unknown = |n: &Net| {
        n.h.dp
            .observer()
            .relay_counts()
            .1
            .expect("the hub's table")
            .0
            .unknown_id
    };
    let u0 = unknown(&n);
    let (old, new) = en38_regrant(&mut n, |l| {
        l.send_id = PathId(l.send_id.0.map(|b| b ^ 0xA5))
    });
    for l in 0..usize::from(old.lanes) {
        assert_ne!(new.ids[l].send_id, old.ids[l].send_id, "a new send id");
        assert_eq!(
            new.ids[l].recv_id, old.ids[l].recv_id,
            "the same receive id"
        );
    }
    n.until(
        "B's probes on its new paths, under the new send id, dropped at the hub",
        5,
        |n| unknown(n) > u0,
    );
    assert_eq!(n.send(false, 3, 0x74), 0, "nothing from B reaches A");
}

/// Lane 1's ids in the tests that give B's set a second lane: none the hub granted.
fn lane1(l: &mut k5net_relay::frames::LaneIds) {
    use k5net_relay::envelope::PathId;
    l.send_id = PathId([0x31; 8]);
    l.recv_id = PathId([0x32; 8]);
}

/// Relay draft 18, §3 "Another `set_no`" ("each of them a new path"; job 92d): B's set of
/// one lane, its path Validated, is replaced by one of two lanes whose lane 0 has both
/// its ids. Lane 0 keeps its path and its state; lane 1 gets a new path, in Probing.
/// (Before job 92d's fix the pair's paths were made only when it had none: lane 1 got
/// no path.)
#[test]
fn en38_a_set_replaced_by_one_with_a_lane_more_gives_the_new_lane_a_path() {
    let mut n = relayed_pair(false);
    let ha = n.a.id;
    let before = lane_paths(&n.b.dp, &ha, n.now);
    assert!(
        matches!(before[..], [(0, _, State::Validated)]),
        "one lane, Validated: {before:?}"
    );
    let (old, new) = regrant(&mut n, false, 2, None, |l, x| {
        if l == 1 {
            lane1(x)
        }
    });
    assert_eq!((old.lanes, new.lanes), (1, 2));
    let after = lane_paths(&n.b.dp, &ha, n.now);
    assert_eq!(after.len(), 2, "a path for each lane: {after:?}");
    assert_eq!(
        (after[0].1, after[0].2),
        (before[0].1, State::Validated),
        "lane 0 keeps its path and its state: {after:?}"
    );
    assert_eq!(
        (after[1].0, after[1].2),
        (1, State::Probing),
        "lane 1 a new path, in Probing: {after:?}"
    );
}

/// Relay draft 19, EN39 (a) (§3 "Another `set_no`": "A lane of the new set is the path of
/// the old lane of the same lane number, and keeps its state, only if BOTH its ids are
/// that lane's"): B holds a set of one lane, its path Validated. A grant with the next
/// `set_no` repeats both ids. B replaces the set, and the lane's path is the old one with
/// its state: the same path, Validated at every step, at no instant in Probing; an
/// envelope under the receive id is taken. The set B holds is the new one: a `RELAY_CLOSE`
/// with the first `set_no` is ignored (the ids and the path kept), and one with the new
/// `set_no` erases them.
#[test]
fn en39_a_a_grant_that_repeats_both_ids_keeps_the_path_validated_at_every_step() {
    use k5net_relay::frames::Frame;
    let mut n = relayed_pair(false);
    let (ha, hh) = (n.a.id, n.h.id);
    let before = lane_paths(&n.b.dp, &ha, n.now);
    assert!(
        matches!(before[..], [(0, _, State::Validated)]),
        "{before:?}"
    );
    let (grant, old) = next_grant(&n, false, 1, None, |_, _| {});
    let Frame::Grant { set_no, .. } = grant else {
        unreachable!()
    };
    from_hub(&mut n, false, &grant);
    let (t0, mut after) = (n.now, 0);
    while after < 50 {
        n.step(1);
        let now = lane_paths(&n.b.dp, &ha, n.now);
        assert_eq!(
            now, before,
            "at {} ms: the lane's path kept, Validated",
            n.now
        );
        if n.b
            .dp
            .observer()
            .relay_held(&hh, &ha)
            .is_some_and(|h| h.set_no == set_no)
        {
            after += 1;
        }
        assert!(n.now < t0 + 5_000, "B never stored the grant");
    }
    assert_eq!(n.send(true, 3, 0x75), 3, "envelopes under R taken");
    assert_eq!(lane_paths(&n.b.dp, &ha, n.now), before);

    from_hub(
        &mut n,
        false,
        &Frame::Close {
            peer: ha,
            set_no: old.set_no,
        },
    );
    for _ in 0..20 {
        n.step(1);
    }
    assert_eq!(
        n.b.dp.observer().relay_held(&hh, &ha).map(|h| h.set_no),
        Some(set_no),
        "the close with the first set_no ignored"
    );
    assert_eq!(lane_paths(&n.b.dp, &ha, n.now), before, "the path kept");
    from_hub(&mut n, false, &Frame::Close { peer: ha, set_no });
    n.until("the close with the new set_no erased the set", 5, |n| {
        n.b.dp.observer().relay_held(&hh, &ha).is_none()
    });
    assert!(
        lane_paths(&n.b.dp, &ha, n.now).is_empty(),
        "and its path: {:?}",
        n.b.dp.paths_of(&ha, n.now)
    );
}

/// Relay draft 19, EN39 (b) (job 92d, EN38 per lane): B holds a set of two lanes, lane 0's
/// path Validated (lane 1's in Probing: these machines run one lane each, so nothing
/// answers on lane 1). A grant with the next `set_no` gives lane 0 its two ids and lane 1
/// its `send_id` and a new `recv_id`. Each lane is judged by its own two ids: lane 0 keeps
/// its path and its state (Validated, not Probing); lane 1 is a new path in Probing, its
/// old path removed, and an envelope under its old `recv_id` is dropped. (A sync that
/// rebuilds the whole pair for one changed lane gives lane 0 a new path.)
#[test]
fn en39_b_two_lanes_are_judged_one_by_one() {
    use k5net_relay::envelope::{PathId, wrap};
    let mut n = relayed_pair(true);
    let ha = n.a.id;
    regrant(&mut n, false, 2, None, |l, x| {
        if l == 1 {
            lane1(x)
        }
    });
    let before = lane_paths(&n.b.dp, &ha, n.now);
    assert!(
        matches!(
            before[..],
            [(0, _, State::Validated), (1, _, State::Probing)]
        ),
        "two lanes, lane 0 Validated: {before:?}"
    );
    let (old, new) = regrant(&mut n, false, 2, None, |l, x| {
        if l == 1 {
            x.recv_id = PathId([0x33; 8]);
        }
    });
    assert_eq!(new.ids[0], old.ids[0], "lane 0: both ids the same");
    assert_eq!(new.ids[1].send_id, old.ids[1].send_id);
    assert_ne!(
        new.ids[1].recv_id, old.ids[1].recv_id,
        "lane 1: a new recv_id"
    );
    let after = lane_paths(&n.b.dp, &ha, n.now);
    assert_eq!(after.len(), 2, "a path for each lane: {after:?}");
    assert_eq!(
        after[0], before[0],
        "lane 0 keeps its path and its state, not Probing: before {before:?}, now {after:?}"
    );
    assert!(
        after[1].0 == 1 && after[1].1 != before[1].1 && after[1].2 == State::Probing,
        "lane 1 a new path, in Probing: before {before:?}, now {after:?}"
    );
    assert!(
        after.iter().all(|x| x.1 != before[1].1),
        "lane 1's old path removed: {after:?}"
    );
    let unknown0 = n.b.dp.observer().relay_counts().0.member_unknown_id;
    let env = wrap(old.ids[1].recv_id, &[6u8; 40]);
    let now = n.now;
    let from = leg(&mut n, false).addr();
    n.b.dp.receive_datagrams(&[(&env[..], from)], now);
    assert_eq!(
        n.b.dp.observer().relay_counts().0.member_unknown_id,
        unknown0 + 1,
        "an envelope under lane 1's old recv_id dropped: none of B's recv_ids"
    );
}

/// Relay draft 19, EN39 (c): B holds the same two lanes. A grant with the next `set_no`
/// gives lane 1 the two ids lane 0 had, and lane 0 a new `send_id` and a new `recv_id`.
/// Both lanes get a new path in Probing, both old paths are removed, and no path moves
/// between lanes: lane 1's ids are not those of the old lane 1, though they are the old
/// lane 0's.
#[test]
fn en39_c_a_lane_given_the_other_lanes_ids_gets_a_new_path() {
    use k5net_relay::envelope::PathId;
    let mut n = relayed_pair(false);
    let ha = n.a.id;
    regrant(&mut n, false, 2, None, |l, x| {
        if l == 1 {
            lane1(x)
        }
    });
    let before = lane_paths(&n.b.dp, &ha, n.now);
    assert_eq!(before.len(), 2, "{before:?}");
    let held = n.b.dp.observer().relay_held(&n.h.id, &ha).expect("B's set");
    let lane0 = held.ids[0];
    let (_, new) = regrant(&mut n, false, 2, None, move |l, x| {
        if l == 1 {
            *x = lane0;
        } else {
            x.send_id = PathId([0x34; 8]);
            x.recv_id = PathId([0x35; 8]);
        }
    });
    assert_eq!(new.ids[1], lane0, "lane 1 has the old lane 0's ids");
    let after = lane_paths(&n.b.dp, &ha, n.now);
    assert_eq!(after.len(), 2, "a path for each lane: {after:?}");
    assert!(
        after
            .iter()
            .all(|x| x.2 == State::Probing && before.iter().all(|y| y.1 != x.1)),
        "both lanes new paths, in Probing, the old ones removed: before {before:?}, now \
         {after:?}"
    );
}

/// What a by-hand handshake of A's with B put on the wire first: `(INITs, cookie
/// requests, fragments)` sent by the call itself.
fn first_of_by_hand(n: &mut Net) -> (u64, u64, u64) {
    let hb = n.b.id;
    let s0 = n.a.dp.stats();
    n.a.dp.connect_by_hand(&hb, n.now).unwrap();
    let s1 = n.a.dp.stats();
    (
        s1.out_init - s0.out_init,
        s1.out_cookie_request - s0.out_cookie_request,
        s1.out_fragments - s0.out_fragments,
    )
}

/// EN38's and EN40's world at A: a small relayed path (B's leg carries 1405 bytes, so the
/// set's size is 1232, below 1408: a whole INIT doesn't fit, relay §5). A holds the cookie
/// it learned under the name it sends under (S's) and the `small_path` mark: its handshake
/// started by hand goes in fragments, with no cookie request.
fn cookie_world() -> Net {
    let mut n = Net::build(None, Some((0, 1405)));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.until("the hub's size toward B: 1232", 30, |n| {
        size_of(&n.h.dp, &hb, false, n.now) == Some(1232)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("a session between the members, relayed", 60, |n| {
        normal(&n.a.dp, &hb) && normal(&n.b.dp, &ha) && relayed_only(&n.a.dp, &hb, n.now)
    });
    let old_session = n.a.dp.endpoint().session(&hb, Slot::Current).map(|s| s.0);
    let (inits, requests, fragments) = first_of_by_hand(&mut n);
    assert!(
        fragments > 0 && requests == 0 && inits == 0,
        "on the small relayed path A holds S's cookie and the mark: fragments {fragments}, \
         cookie requests {requests}, INITs {inits}"
    );
    n.until("A's session from its start by hand", 10, |n| {
        normal(&n.a.dp, &hb)
            && n.a.dp.endpoint().session(&hb, Slot::Current).map(|s| s.0) != old_session
    });
    assert_eq!(
        n.a.dp.small_path(&hb),
        Some(true),
        "S's path is marked small"
    );
    n
}

/// Relay draft 18, EN38 (b) at A, in [`cookie_world`]: a grant with the next `set_no`
/// gives A's lane a new `send_id` S′ and the same `recv_id`, with the size `size`. A's
/// handshake target moves to the new path (its name is S′'s), and K5P uses what it keeps
/// for S′'s name, not the cookie and the mark held for S's name (K5P §4.6, §4.8; relay
/// §5: each relayed path has its own; `Wire::TargetChanged`):
/// - the new path small (`size` 1232): the next handshake starts with a cookie request,
///   not fragments under S's cookie, and the mark A holds is the new path's own;
/// - the new path not small (`size` 1452: it starts at the hub's figure, Paths §1): since
///   relay §5: "A member marks every relayed handshake target small (K5P §4.8), whatever the
///   size confirmed for it", its own mark as well: a cookie request first, not fragments
///   under S's cookie (before, a whole INIT).
fn en38_b_cookie_and_mark(size: u16) {
    use k5net_relay::envelope::PathId;
    let mut n = cookie_world();
    let hb = n.b.id;
    let moves = n.a.dp.stats().target_changes;
    let (old, new) = regrant(&mut n, true, 1, Some(size), |_, x| {
        x.send_id = PathId(x.send_id.0.map(|b| b ^ 0xA5));
    });
    assert_ne!(new.ids[0].send_id, old.ids[0].send_id, "a new send id");
    assert_eq!(new.ids[0].recv_id, old.ids[0].recv_id, "the same recv id");
    assert!(
        n.a.dp.stats().target_changes > moves,
        "A's handshake target moved to the new name"
    );
    let first = first_of_by_hand(&mut n);
    // Whatever the new path's size: a relayed handshake target is always marked small
    // (relay §5, "A member marks every relayed handshake target small … whatever the size
    // confirmed for it"), and the new name holds no cookie of S's: a cookie request first,
    // never fragments under S's cookie nor a whole INIT. (Before that sentence, a new path
    // of 1452 went whole.)
    assert_eq!(
        first,
        (0, 1, 0),
        "the new path ({size}): a cookie request first, not fragments under S's cookie \
         (INITs, cookie requests, fragments)"
    );
    assert_eq!(
        n.a.dp.small_path(&hb),
        Some(true),
        "the new path's own mark ({size})"
    );
}

/// [`en38_b_cookie_and_mark`] with a small new path: S's cookie is not used for it.
#[test]
fn en38_b_the_new_send_name_uses_no_cookie_of_the_old() {
    en38_b_cookie_and_mark(1232);
}

/// [`en38_b_cookie_and_mark`] with a new path that is not small: S's `small_path` mark is
/// not used for it.
#[test]
fn en38_b_the_new_send_name_uses_no_small_path_mark_of_the_old() {
    en38_b_cookie_and_mark(1452);
}

/// A's whole INITs to B sent on its leg since `from` (of the leg's kept envelopes): their
/// `mac2` (K5P §4.1: the INIT's last 16 bytes, zeros when no cookie was held).
fn init_mac2s(n: &Net, from: usize) -> Vec<[u8; 16]> {
    let (la, _) = n.legs.as_ref().expect("the legs");
    la.kept_from_b[from..]
        .iter()
        .filter(|k| k.len() == 10 + 1400 && k[10] == 1)
        .map(|k| k[10 + 1384..].try_into().unwrap())
        .collect()
}

/// Relay draft 20, EN40 (a) and (b) (§3 "Another `set_no`"; K5P draft 86 §4.8), at A in
/// [`cookie_world`]: EN38 (a)'s grant (`send_id` S, a new `recv_id` R′) with the size
/// `size`. The old path under S's name is removed and a new path sends under that name.
/// (a) `size` 1440 and (b) `size` 1232 alike since relay §5: "A member marks every relayed handshake target small (K5P §4.8), whatever the size confirmed for it": the
/// mark is set again in that step and the cookie is kept, so the handshake goes as
/// fragments under it, with no cookie request. (Before, (a) held no mark and went whole,
/// with a `mac2` from the kept cookie.) The handshake target does not move.
fn en40_a_b(size: u16) {
    use k5net_relay::envelope::PathId;
    let mut n = cookie_world();
    let hb = n.b.id;
    let moves = n.a.dp.stats().target_changes;
    let (old, new) = regrant(&mut n, true, 1, Some(size), |_, x| {
        x.recv_id = PathId(x.recv_id.0.map(|b| b ^ 0x5A));
    });
    assert_eq!(new.ids[0].send_id, old.ids[0].send_id, "S repeated");
    assert_eq!(
        n.a.dp.stats().target_changes,
        moves,
        "the target name is the same"
    );
    // Relay §5: every relayed handshake target is marked small, whatever its size: the
    // mark is set again in the grant's step at either size (before, only below 1408).
    assert_eq!(
        n.a.dp.small_path(&hb),
        Some(true),
        "in the grant's step: the new path's own mark ({size})"
    );
    let kept0 = n.legs.as_ref().unwrap().0.kept_from_b.len();
    leg(&mut n, true).keep_from_b = true;
    let first = first_of_by_hand(&mut n);
    for _ in 0..3 {
        n.step(1);
    }
    leg(&mut n, true).keep_from_b = false;
    let _ = kept0;
    // At either size: fragments under S's kept cookie (the cookie kept is seen in that no
    // cookie request goes first), the mark set again (relay §5).
    assert!(
        first.0 == 0 && first.1 == 0 && first.2 > 0,
        "fragments under S's kept cookie and the mark set again ({size}): (INITs, cookie \
         requests, fragments) {first:?}"
    );
}

/// [`en40_a_b`] (a).
#[test]
fn en40_a_a_new_path_under_the_old_name_has_no_mark_and_the_cookie() {
    en40_a_b(1440);
}

/// [`en40_a_b`] (b).
#[test]
fn en40_b_a_new_small_path_under_the_old_name_has_the_mark_again_and_the_cookie() {
    en40_a_b(1232);
}

/// EN39 (c)'s world and grant at A in [`cookie_world`], with the size `size`: A's set of
/// two lanes (lane 1's ids 0x31…, 0x32…); then a grant that gives lane 1 the ids lane 0
/// had (S and R) and lane 0 new ones. Returns S, and the handshake target's moves in the
/// second grant's step.
fn en40_c_world(n: &mut Net, size: u16) -> (k5net_relay::envelope::PathId, u64) {
    use k5net_relay::envelope::PathId;
    let hb = n.b.id;
    regrant(n, true, 2, None, |l, x| {
        if l == 1 {
            lane1(x)
        }
    });
    assert_eq!(
        n.a.dp.small_path(&hb),
        Some(true),
        "lane 0 kept, and its mark"
    );
    let held = n.a.dp.observer().relay_held(&n.h.id, &hb).expect("A's set");
    let lane0 = held.ids[0];
    let moves = n.a.dp.stats().target_changes;
    let (_, new) = regrant(n, true, 2, Some(size), move |l, x| {
        if l == 1 {
            *x = lane0;
        } else {
            x.send_id = PathId([0x34; 8]);
            x.recv_id = PathId([0x35; 8]);
        }
    });
    assert_eq!(new.ids[1], lane0, "lane 1 has S and R");
    (lane0.send_id, n.a.dp.stats().target_changes - moves)
}

/// Relay draft 20, EN40 (c), the mark: [`en40_c_world`] with the size 1440. Both old paths
/// are removed; lane 1's new path sends under S's name and has no mark from the step the
/// old path is removed. A's handshake target, lane 0's new name, is marked small as every
/// relayed target is (relay §5). (EN40 (c)'s cookie, "the cookie kept", is
/// [`en40_c_lane_1_under_the_old_name_keeps_the_cookie`].)
#[test]
fn en40_c_lane_1_under_the_old_name_has_no_mark() {
    let mut n = cookie_world();
    let hb = n.b.id;
    en40_c_world(&mut n, 1440);
    // The handshake target moved to lane 0's new name in the grant's step, and a relayed
    // target is always marked small (relay §5, whatever its size): A holds the mark for
    // that name, and its next handshake starts with a cookie request (no cookie is held
    // for the new name). S's name, lane 1's, holds none: an INIT under it goes whole
    // ([`en40_c_lane_1_under_the_old_name_keeps_the_cookie`]). (Before, the target's
    // name at 1440 held no mark and the handshake went whole.)
    assert_eq!(
        n.a.dp.small_path(&hb),
        Some(true),
        "the target's mark in the grant's step"
    );
    let first = first_of_by_hand(&mut n);
    assert_eq!(
        first,
        (0, 1, 0),
        "a cookie request first (INITs, cookie requests, fragments)"
    );
}

/// What the hook's start made: each datagram, and whether it went.
#[cfg(feature = "dev-relay-hooks")]
type Made = Vec<(Vec<u8>, bool)>;

/// A handshake of A's with B started by hand through the hook whose packets go to the
/// relayed path A sends under `send_id` (its name, relay §5: K5P's address for that
/// path), whatever A's handshake target is: `(INITs, cookie requests, fragments)` the
/// call counted, as [`first_of_by_hand`], and each datagram it made with whether it went
/// (only if a path set of A's sends under that name).
#[cfg(feature = "dev-relay-hooks")]
fn first_on_name_by_hand(
    n: &mut Net,
    send_id: &k5net_relay::envelope::PathId,
) -> ((u64, u64, u64), Made) {
    let (hb, hh) = (n.b.id, n.h.id);
    let name = k5net_relay::name::name(&RustCrypto, &hh, &hb, send_id);
    let s0 = n.a.dp.stats();
    let made =
        n.a.dp
            .connect_by_hand_on_relayed_for_test(&hb, &name, n.now)
            .unwrap();
    let s1 = n.a.dp.stats();
    (
        (
            s1.out_init - s0.out_init,
            s1.out_cookie_request - s0.out_cookie_request,
            s1.out_fragments - s0.out_fragments,
        ),
        made,
    )
}

/// Relay draft 20, EN40 (c), the cookie: [`en40_c_world`] with the size 1440. Lane 1's
/// new path sends under S's name, and A still holds the cookie it learned under that
/// name: an INIT A sends under S's name (in an envelope under S, lane 1's `send_id`) goes
/// whole, with `mac2` from that cookie (not zeros), while it is younger than 120 s
/// (K5P §4.6).
///
/// As the reference's record does (`relay-draft-20` EN40 (c): "At 3 s A starts a handshake
/// whose packets go to S's name"), the handshake is started on S's name through the hook
/// (`connect_by_hand_on_relayed_for_test`, feature `dev-relay-hooks`) 1 s after the grant:
/// relay L245's "an INIT it sends under that name" says what such an INIT carries, not
/// that the daemon must send its handshakes there. The daemon's own choice is kept and
/// checked: its handshake target moves to lane 0's new name in the grant's step, and that
/// does not touch S's cookie. What the record says of S's name is compared: no mark after
/// the grant's step (the INIT whole), the cookie kept, `mac2` from it.
#[cfg(feature = "dev-relay-hooks")]
#[test]
fn en40_c_lane_1_under_the_old_name_keeps_the_cookie() {
    let rec = ref_row("relay-draft-20", "EN40");
    let case = rec
        .get("cases")
        .get("(c) EN39 (c)'s world and grant, size 1440");
    let size = case.get("the grant's size").number() as u16;
    let under_s_after = case.get("under S's name after the grant's step (2 s)");
    let flag = |j: &json::Json, what: &str| match j {
        json::Json::Bool(b) => *b,
        j => panic!("the record's {what} is not a boolean: {j:?}"),
    };
    let rec_mark = flag(under_s_after.get("the small_path mark"), "mark");
    let rec_cookie = !matches!(under_s_after.get("the cookie"), json::Json::Null);
    let rec_init = case.get("the INIT sent under S's name at 3 s");
    let rec_whole = rec_init.get("goes").text() == "whole";
    let rec_from_cookie = flag(
        rec_init.get("mac2 from that cookie"),
        "mac2 from the cookie",
    );
    let rec_zero = flag(rec_init.get("mac2 zero"), "mac2 zero");
    assert!(
        !rec_mark && rec_cookie && rec_whole && rec_from_cookie && !rec_zero,
        "the record's (c): no mark, the cookie kept, the INIT whole with mac2 from it"
    );

    let mut n = cookie_world();
    let (s, moves) = en40_c_world(&mut n, size);
    // The daemon's own choice: its handshake target moved to lane 0's new name in the
    // grant's step. Allowed (relay L245 asks nothing of where handshakes go), and below
    // S's cookie is still what the INIT under S's name carries.
    assert_eq!(
        moves, 1,
        "the handshake target moved once, to lane 0's new name"
    );
    // At 3 s: 1 s after the grant.
    for _ in 0..1_000 {
        n.step(1);
    }
    let kept0 = n.legs.as_ref().unwrap().0.kept_from_b.len();
    leg(&mut n, true).keep_from_b = true;
    let (first, made) = first_on_name_by_hand(&mut n, &s);
    for _ in 0..3 {
        n.step(1);
    }
    leg(&mut n, true).keep_from_b = false;
    assert!(
        made.iter().all(|(_, went)| *went),
        "every datagram made for S's name went (lane 1's path sends under it): {} made",
        made.len()
    );
    // Relay §5 marks every relayed handshake *target* small; S's name is not A's target
    // (that moved to lane 0's new name), and the hook sends on S's name without making it
    // one: no mark under S's name, as recorded, and the INIT whole.
    assert_eq!(
        first,
        (1, 0, 0),
        "as recorded, no mark under S's name: one whole INIT (INITs, cookie requests, \
         fragments)"
    );
    let (la, _) = n.legs.as_ref().unwrap();
    let inits: Vec<([u8; 8], [u8; 16])> = la.kept_from_b[kept0..]
        .iter()
        .filter(|k| k.len() == 10 + 1400 && k[10] == 1)
        .map(|k| {
            (
                k[2..10].try_into().unwrap(),
                k[10 + 1384..].try_into().unwrap(),
            )
        })
        .collect();
    let under_s: Vec<[u8; 16]> = inits
        .iter()
        .filter(|(id, _)| *id == s.0)
        .map(|(_, m)| *m)
        .collect();
    assert!(
        !under_s.is_empty() && under_s.iter().all(|m| *m != [0; 16]),
        "an INIT under S's name, whole, with mac2 from the cookie kept: under S {under_s:?}; \
         every INIT (path id, mac2) {inits:?}; (INITs, cookie requests, fragments) {first:?}; \
         the handshake target moved {moves} time(s) in the grant's step"
    );
}

/// Relay draft 20, EN40 "in the same step": B's relayed path to A is small and B's
/// handshakes to A go to its name, so B holds the `small_path` mark. B's relayed lease for
/// A runs out: in that very step (the `Admit`, before any pass of the loop) B erases the
/// set and its path, and holds no mark.
#[test]
fn en40_the_mark_is_forgotten_in_the_step_its_path_is_removed() {
    let mut n = Net::build(None, Some((0, 1405)));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.until("the hub's size toward B: 1232", 30, |n| {
        size_of(&n.h.dp, &hb, false, n.now) == Some(1232)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("a relayed session, and B's mark", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && relayed_only(&n.b.dp, &ha, n.now)
            && n.b.dp.small_path(&ha) == Some(true)
    });
    let rec_a = record(&n.a, false, A_V4);
    let mut ob = n.b.dp.observer();
    ob.admit(
        &ha,
        &rec_a,
        false,
        Lease {
            direct: true,
            relayed: false,
        },
        n.now,
    );
    assert!(
        n.b.dp.observer().relay_held(&hh, &ha).is_none(),
        "the set erased"
    );
    assert!(
        lane_paths(&n.b.dp, &ha, n.now).is_empty(),
        "its path removed"
    );
    assert_ne!(
        n.b.dp.small_path(&ha),
        Some(true),
        "the mark forgotten in that step"
    );
}

/// A row of the reference's own records (`tools/k5p-ref/vectors/{file}.json`, whose
/// `rows` are a list, each with its `id`), read with k5-net-relay's test reader.
fn ref_row(file: &str, id: &str) -> json::Json {
    let path = format!(
        "{}/../../tools/k5p-ref/vectors/{file}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    json::Json::parse(&text)
        .get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == id)
        .unwrap_or_else(|| panic!("no row {id} in {file}"))
        .clone()
}

/// The number after `before` in a record's text, up to the next space or comma.
fn number_after(text: &str, before: &str) -> u64 {
    let at = text
        .find(before)
        .unwrap_or_else(|| panic!("no {before:?} in {text:?}"))
        + before.len();
    text[at..]
        .split([' ', ',', ';'])
        .next()
        .unwrap()
        .parse()
        .unwrap_or_else(|_| panic!("no number after {before:?} in {text:?}"))
}

/// Relay draft 20 (EN40): the line relay-draft-18's EN38 records in A's log when the old
/// path goes, in the step of the grant. k5-net-relay's replay leaves it out by this text;
/// [`en38_replayed_through_three_daemons_the_path_and_k5ps_cookie_and_mark`] checks it.
const EN40_REMOVED: &str =
    "t=2 path 1 removed: the small_path mark under its send name forgotten; the cookie kept";

/// Relay draft 18's EN38 (the reference's `relay-draft-18` rows.EN38) through three
/// daemons, in the fields the daemon and K5P decide (k5-net-relay's
/// `en38_replayed_a_lane_is_kept_only_on_both_ids` reads the others: the ids, `set_no`,
/// the names, A's log). The record's world: A holds a cookie and a `small_path` mark
/// under S's name ([`cookie_world`]). A grant with the next `set_no` changes the ids the
/// record's new ids change (by their place: S or R), with the lanes and size of A's log
/// line for the new set. Then, as recorded: what A sent in that step; `set_no`'s
/// relation to the one before (its process bytes, its counter's step); the lane's path
/// a new one, and its state; K5P's cookie and mark under the send name (the mark seen in
/// the path manager and in whether A's next INIT goes whole, the cookie in that INIT's
/// `mac2`); the envelopes under the dropped id and the new `recv_id`.
#[test]
fn en38_replayed_through_three_daemons_the_path_and_k5ps_cookie_and_mark() {
    use json::Json;
    use k5net_relay::envelope::{PathId, wrap};
    let r = ref_row("relay-draft-18", "EN38");
    for name in ["(a) send_id S, recv_id R'", "(b) send_id S', recv_id R"] {
        let case = r.get("cases").get(name);
        let ids = |k: &str| {
            let l = case.get(k).list();
            (l[0].bytes(), l[1].bytes())
        };
        let (s0, r0) = ids("old ids (send, recv)");
        let (s1, r1) = ids("new ids (send, recv)");
        let log = case.get("A's log").list();
        let (first, last) = (log[0].text(), log[log.len() - 1].text());
        let lanes = number_after(last, ", ") as u8;
        let size = number_after(last, "size ") as u16;
        assert_eq!(
            case.get("the grant's size").number(),
            u64::from(size),
            "{name}: the grant's size, as its log line's"
        );
        // Every line of A's log is a stored set's, or the old path's removal (relay draft
        // 20, EN40), which is checked below through the daemon.
        let removal = log.iter().filter(|l| l.text() == EN40_REMOVED).count();
        assert!(
            log.iter()
                .all(|l| l.text() == EN40_REMOVED || l.text().contains(" stored set ")),
            "{name}: A's log has a line this replay does not read: {log:?}"
        );
        let set_of = |t: &str| {
            let at = t.find("stored set ").expect("a set stored") + "stored set ".len();
            json::unhex(&t[at..at + 16])
        };
        let (rec_old, rec_new) = (set_of(first), set_of(last));
        assert_eq!(
            json::unhex(case.get("A's set_no").text()),
            rec_new,
            "{name}: the record's set_no is its log's"
        );
        let counter = |s: &[u8]| u32::from_le_bytes(s[4..8].try_into().unwrap());

        let mut n = cookie_world();
        let hb = n.b.id;
        let before = lane_paths(&n.a.dp, &hb, n.now);
        let sent0 = n.a.dp.observer().relay_counts().0.frames_out;
        let (send_new, recv_new) = (s1 != s0, r1 != r0);
        let (old, new) = regrant(&mut n, true, lanes, Some(size), |_, x| {
            if send_new {
                x.send_id = PathId(x.send_id.0.map(|b| b ^ 0xA5));
            }
            if recv_new {
                x.recv_id = PathId(x.recv_id.0.map(|b| b ^ 0x5A));
            }
        });
        assert_eq!(
            n.a.dp.observer().relay_counts().0.frames_out - sent0,
            case.get("A sent").number(),
            "{name}: A sent"
        );
        assert_eq!(
            (
                new.set_no.process() == old.set_no.process(),
                counter(&new.set_no.0).wrapping_sub(counter(&old.set_no.0))
            ),
            (
                rec_new[..4] == rec_old[..4],
                counter(&rec_new).wrapping_sub(counter(&rec_old))
            ),
            "{name}: set_no, as the record's follows the one before"
        );

        // The lane's path: the record's numbers say whether it is another path.
        let num = |k: &str| case.get(k).list()[0].number();
        let renumbered = num("the lane's path after (number, send name, recv name)")
            != num("the lane's path before (number, send name, recv name)");
        let after = lane_paths(&n.a.dp, &hb, n.now);
        assert!(
            before.len() == 1 && after.len() == 1,
            "{name}: one path: before {before:?}, after {after:?}"
        );
        assert_eq!(
            after[0].1 != before[0].1,
            renumbered,
            "{name}: a new path: before {before:?}, after {after:?}"
        );
        assert_eq!(
            format!("{:?}", after[0].2),
            case.get("its state after").text(),
            "{name}: its state"
        );
        // The record's line "path 1 removed: the small_path mark under its send name
        // forgotten; the cookie kept" (relay draft 20, EN40), through the daemon, in the
        // grant's step: the old path is gone, and the mark is not held. The cookie kept is
        // seen below in the `mac2` of A's next INIT under the send name, in (a). In (b) K5P
        // keeps S's cookie for S's name too (it keeps one for each name), but the record's
        // world cannot show it: after (b)'s grant no path sends under S's name, so no INIT
        // goes under it, and what goes under S′'s name is S′'s own (none, as recorded).
        if removal == 1 {
            assert!(
                after.iter().all(|x| x.1 != before[0].1),
                "{name}: the old path removed in the grant's step: before {before:?}, after \
                 {after:?}"
            );
            // The mark is forgotten with the old path, and in the same step set again for
            // the new path the handshake target now names: every relayed handshake target
            // is marked small (relay §5, whatever its size; the record predates that).
            assert_eq!(
                n.a.dp.small_path(&hb),
                Some(true),
                "{name}: the mark, set again for the new path in the grant's step"
            );
        } else {
            assert_eq!(removal, 0, "{name}: the removal recorded once");
            assert!(!renumbered, "{name}: no removal recorded, so no new path");
        }

        // K5P's cookie and mark under the send name.
        let k = case
            .get("K5P: cookie and small_path under the send name")
            .list();
        let cookie = match &k[0] {
            Json::Null => None,
            c => Some(c.bytes()),
        };
        let mark = match k[1] {
            Json::Bool(b) => b,
            ref j => panic!("{name}: the recorded mark is not a boolean: {j:?}"),
        };
        // The record (relay draft 18, before relay §5's "A member marks every relayed
        // handshake target small … whatever the size confirmed for it") holds a mark only
        // below 1408; the daemon now always holds it for its relayed target.
        let _ = mark;
        let mark = true;
        assert_eq!(
            n.a.dp.small_path(&hb),
            Some(true),
            "{name}: the small_path mark under the send name (relay §5: always)"
        );
        let kept0 = n.legs.as_ref().unwrap().0.kept_from_b.len();
        leg(&mut n, true).keep_from_b = true;
        let first_out = first_of_by_hand(&mut n);
        for _ in 0..3 {
            n.step(1);
        }
        leg(&mut n, true).keep_from_b = false;
        if mark {
            // With the mark: never a whole INIT. With the record's cookie held for the send
            // name, fragments under it; with none, a cookie request first.
            assert_eq!(
                first_out.0, 0,
                "{name}: with the mark, no whole INIT: {first_out:?}"
            );
            if cookie.is_some() {
                assert!(
                    first_out.2 > 0,
                    "{name}: with the mark and the cookie, fragments: {first_out:?}"
                );
            } else {
                assert_eq!(
                    first_out,
                    (0, 1, 0),
                    "{name}: with the mark and no cookie, a cookie request first"
                );
            }
        } else {
            assert_eq!(
                first_out,
                (1, 0, 0),
                "{name}: no mark: a whole INIT (INITs, cookie requests, fragments)"
            );
            // The record's cookie is the reference's own responder's; this one is B's
            // K5P's, from its own secret: whether one is held is compared, and that it is
            // a cookie (16 bytes, as mac2 is), not its bytes.
            let macs = init_mac2s(&n, kept0);
            assert!(!macs.is_empty(), "{name}: A's INIT on its leg");
            if let Some(c) = &cookie {
                assert_eq!(c.len(), 16, "{name}: the record's cookie");
            }
            assert!(
                macs.iter().all(|m| (*m != [0; 16]) == cookie.is_some()),
                "{name}: the cookie under the send name, as recorded ({cookie:?}): the INIT's \
                 mac2 {macs:?}"
            );
        }

        // The envelopes.
        let env = case.get("envelopes");
        let from = leg(&mut n, true).addr();
        let now = n.now;
        let counts = |n: &Net| {
            let c = n.a.dp.observer().relay_counts().0;
            (c.member_unknown_id, c.member_no_path)
        };
        if let Some(d) = env.opt("under the dropped id") {
            assert!(recv_new, "{name}: a recv_id dropped");
            assert!(d.text().starts_with("dropped"), "{name}: {d:?}");
            let c0 = counts(&n);
            let e = wrap(old.ids[0].recv_id, &[6u8; 40]);
            n.a.dp.receive_datagrams(&[(&e[..], from)], now);
            assert_eq!(
                counts(&n),
                (c0.0 + 1, c0.1),
                "{name}: under the dropped id: dropped, none of A's recv_ids"
            );
        }
        assert_eq!(env.get("under the new recv_id").text(), "taken");
        let c0 = counts(&n);
        let e = wrap(new.ids[0].recv_id, &[6u8; 40]);
        n.a.dp.receive_datagrams(&[(&e[..], from)], now);
        assert_eq!(
            counts(&n),
            c0,
            "{name}: under the new recv_id: taken, its path held"
        );

        // (b): the record's "the cookie kept" for S's old name (its log line), through the
        // hook (feature `dev-relay-hooks`): a handshake started by hand under S's old name
        // makes a whole INIT with `mac2` from that cookie. No path set of A's sends under
        // that name any more, so it does not go on the wire; the INIT K5P made for it is
        // read as made. (In (a) the send name is S's, and the INIT above showed it.)
        #[cfg(feature = "dev-relay-hooks")]
        if send_new {
            assert_eq!(removal, 1, "{name}: the record keeps S's cookie (its log)");
            let t_end = n.now + 10_000;
            let made = loop {
                match n
                    .a
                    .dp
                    .connect_by_hand_on_relayed_for_test(&hb, &old_name(&n, &old), n.now)
                {
                    Ok(m) => break m,
                    // A's handshake started above is still under way: wait for its end.
                    Err(k5p::endpoint::Refused::Busy) if n.now < t_end => {
                        for _ in 0..100 {
                            n.step(1);
                        }
                    }
                    Err(e) => panic!("{name}: the start under S's old name refused: {e:?}"),
                }
            };
            let inits: Vec<&(Vec<u8>, bool)> = made
                .iter()
                .filter(|(b, _)| b.len() == 1400 && b[0] == 1)
                .collect();
            assert!(
                inits.len() == 1 && made.len() == 1,
                "{name}: one whole INIT made under S's old name (no mark): {} datagram(s), \
                 {} INIT(s)",
                made.len(),
                inits.len()
            );
            assert!(
                !inits[0].1,
                "{name}: no path set sends under S's old name: the INIT does not go"
            );
            assert_ne!(
                inits[0].0[1384..],
                [0u8; 16],
                "{name}: S's old name keeps its cookie: the INIT's mac2 is from it"
            );
        }
    }
}

/// The name A sends under for lane 0 of the set `old` (relay §5), from A to B through
/// the hub: S's, before a grant that changes it.
#[cfg(feature = "dev-relay-hooks")]
fn old_name(n: &Net, old: &k5net_relay::member::Held) -> [u8; 16] {
    k5net_relay::name::name(&RustCrypto, &n.h.id, &n.b.id, &old.ids[0].send_id)
}

/// Relay draft 18, EN37 (a) (§3 "behind the door", §7): A and B hold a set through the
/// hub, Validated at both, with traffic both ways. A notice against A is given to A alone
/// (`Effect::Suspended`). In that step A erases its ids and its relayed paths for the set
/// and sends no relay frame at all (no `RELAY_CLOSE`: none handed to k5-p, neither sent
/// nor refused), and nothing after. In the step the hub acts on the notice (its own
/// `admit` for A suspended), it deletes the set and sends `RELAY_CLOSE` to B, and B erases
/// its ids: exactly one relay frame, from the hub to B, and none from A.
#[test]
fn en37_a_a_machine_suspended_itself_erases_its_sets_and_sends_no_relay_close() {
    let mut n = relayed_pair(false);
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    let sent = |l: &Loop| {
        let c = l.observer().relay_counts().0;
        c.frames_out + c.frames_refused
    };
    let (a0, h_in0) = (sent(&n.a.dp), n.h.dp.observer().relay_counts().0.frames_in);
    assert!(n.a.dp.observer().relay_held(&hh, &hb).is_some());
    let now = n.now;
    n.a.dp.observer().suspended(true, now);
    assert!(
        n.a.dp.observer().relay_held(&hh, &hb).is_none(),
        "A erased its ids in the step the notice is in force"
    );
    assert!(
        relayed_ids(&n.a.dp, &hb, now).is_empty(),
        "and its relayed paths: {:?}",
        n.a.dp.paths_of(&hb, now)
    );
    assert_eq!(sent(&n.a.dp), a0, "A handed k5-p no relay frame");
    for _ in 0..50 {
        n.step(1);
    }
    assert_eq!(sent(&n.a.dp), a0, "nor after");
    assert_eq!(
        n.h.dp.observer().relay_counts().0.frames_in,
        h_in0,
        "the hub took no relay frame"
    );
    assert!(
        n.h.dp.observer().relay_counts().1.is_some_and(|t| t.1 == 1),
        "the hub still holds the set"
    );

    // The hub acts on the notice: one RELAY_CLOSE, to B.
    let rec_a = record(&n.a, false, A_V4);
    let h_out0 = n.h.dp.observer().relay_counts().0.frames_out;
    let mut oh = n.h.dp.observer();
    oh.admit(&ha, &rec_a, true, BOTH, n.now);
    let (hc, table) = n.h.dp.observer().relay_counts();
    assert_eq!(table.map(|t| t.1), Some(0), "the hub deleted the set");
    assert_eq!(hc.frames_out, h_out0 + 1, "one RELAY_CLOSE from the hub");
    n.until("B erased its ids", 5, |n| {
        n.b.dp.observer().relay_held(&hh, &ha).is_none()
    });
    assert_eq!(sent(&n.a.dp), a0, "and none from A");
}

/// Relay draft 18, EN37 (b): as (a), but the hub is not told: it still holds the set, and
/// B goes on needing the path. What B sends is forwarded and dropped at A (none of A's
/// `recv_id`s); B's relayed path goes to Probing and B sends `RELAY_OPEN` (§3's third
/// case); the hub's grant that reaches A is dropped and counted there (behind the door:
/// K5P's table refuses its `ctype`, or the relay drops it) and answered with nothing, no
/// `RELAY_CLOSE` among it. So the hub keeps the set, B keeps it, and B's wait of §3 does
/// not begin (no set is closed).
#[test]
fn en37_b_a_grant_that_reaches_a_machine_suspended_itself_is_answered_with_nothing() {
    let mut n = relayed_pair(false);
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    let sent = |l: &Loop| {
        let c = l.observer().relay_counts().0;
        c.frames_out + c.frames_refused
    };
    // Each read takes A's lock and lets it go before the next.
    let dropped_at_a = |n: &Net| {
        let refused = n.a.dp.endpoint().counters().ctype_refused;
        let behind = n.a.dp.observer().relay_member_counters().behind_dropped;
        refused + behind
    };
    let b_set = n.b.dp.observer().relay_held(&hh, &ha).expect("B's set");
    let a0 = sent(&n.a.dp);
    let now = n.now;
    n.a.dp.observer().suspended(true, now);
    assert!(n.a.dp.observer().relay_held(&hh, &hb).is_none());
    let (unknown0, drop0) = (
        n.a.dp.observer().relay_counts().0.member_unknown_id,
        dropped_at_a(&n),
    );
    let (opens0, unkept0) = {
        let c = n.b.dp.observer().relay_member_counters();
        (c.opens, c.closed_unkept)
    };
    let h_out0 = n.h.dp.observer().relay_counts().0.frames_out;
    n.busy_until("B's RELAY_OPEN, the hub's grant, and A drops it", 60, |n| {
        n.b.dp.observer().relay_member_counters().opens > opens0
            && n.h.dp.observer().relay_counts().0.frames_out >= h_out0 + 2
            && dropped_at_a(n) > drop0
    });
    assert!(
        n.a.dp.observer().relay_counts().0.member_unknown_id > unknown0,
        "what B sent was forwarded and dropped at A, none of its recv_ids"
    );
    assert_eq!(sent(&n.a.dp), a0, "A answered with nothing, no RELAY_CLOSE");
    assert!(
        n.a.dp.observer().relay_held(&hh, &hb).is_none(),
        "A keeps no set"
    );
    let (hc, table) = n.h.dp.observer().relay_counts();
    let (t, sets) = table.expect("the hub's table");
    assert_eq!((sets, t.deleted), (1, 0), "the hub keeps the set: {hc:?}");
    let c = n.b.dp.observer().relay_member_counters();
    assert_eq!(
        n.b.dp.observer().relay_held(&hh, &ha).map(|h| h.set_no),
        Some(b_set.set_no),
        "B keeps the set"
    );
    assert_eq!(c.closed_unkept, unkept0, "B's wait did not begin: {c:?}");
}

/// Paths §9 (job 72b): the hint the key store kept for a roster peer is
/// given to the path manager with the peer's `Admit` (`node_admit_hinted`, the daemon's
/// `DaemonPlane::admit` reading the key file), with its age; one for a peer the data loop
/// already has changes nothing.
#[test]
fn a_kept_hint_reaches_the_path_manager_with_the_admit() {
    let n = Net::new();
    let c = machine(false, 3, None);
    let rec_c = record(&c, false, [198, 18, 0, 3]);
    let hint = k5net_path::Hint {
        addr: k5net_path::addr::Addr {
            ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 18, 0, 33],
            port: 41_000,
        },
        kind: k5net_path::wire::CandKind::Host,
    };
    let o = n.a.dp.observer();
    assert!(n.a.dp.hint_of(&c.id, 1_000).is_none());
    assert!(o.node_admit_hinted(
        &c.id,
        &rec_c,
        false,
        BOTH,
        Default::default(),
        Some((hint, 90_000)),
        1_000
    ));
    assert_eq!(n.a.dp.hint_of(&c.id, 1_000), Some((hint, 90_000)));
    assert_eq!(
        n.a.dp.hint_of(&c.id, 5_000),
        Some((hint, 94_000)),
        "it ages"
    );
    // A peer the loop has: nothing changes.
    let other = k5net_path::Hint {
        kind: k5net_path::wire::CandKind::Reflexive,
        ..hint
    };
    let hb = n.b.id;
    let before = n.a.dp.hint_of(&hb, 1_000);
    let rec_b = record(&n.b, false, B_V4);
    o.node_admit_hinted(
        &hb,
        &rec_b,
        false,
        BOTH,
        Default::default(),
        Some((other, 0)),
        1_000,
    );
    assert_eq!(n.a.dp.hint_of(&hb, 1_000), before);
}

/// A gate run's soak (seed 3301, a member restarting while the signer is silent):
/// a handshake made while this machine's lease for the peer is out gives a control-only
/// session (K5P §2), which never carries data and is never current. With the hint kept
/// in the key file (paths §9, job 72) a restarted machine has a target for its INIT at
/// once, before its node is re-armed; it must not use it for its held data while the
/// lease is out. B "restarts": it forgets A and admits it again with the lease out, its
/// pair key and its hint for A kept; data for A is held at B for 3 s. (The whole restart,
/// with its key file and its node re-armed, and the data after it, is the soak's:
/// `tests/soak_stack.rs`, event 1 of seed 3301.)
#[test]
fn a_restart_with_a_kept_hint_starts_no_handshake_while_the_lease_is_out() {
    let mut n = Net::with_direct(None, None, Some(0));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh) && normal(&n.b.dp, &hh)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy_until(
        "a normal session between the members, and a hint at B for A",
        60,
        |n| normal(&n.a.dp, &hb) && normal(&n.b.dp, &ha) && n.b.dp.hint_of(&ha, n.now).is_some(),
    );
    assert_eq!(n.send(true, 10, 0x41), 10, "A to B before");
    let rec_a = record(&n.a, false, A_V4);
    let mut ob = n.b.dp.observer();
    for (peer, k) in n.b.dp.take_changed_keys() {
        n.b.key.set_pair(peer, k);
    }
    let hint = n.b.dp.hint_of(&ha, n.now);
    let kept = stored_of(&RustCrypto, &n.b.key, &ha);
    ob.forget(&ha, n.now);
    let out = Lease {
        direct: false,
        relayed: false,
    };
    assert!(ob.node_admit_hinted(&ha, &rec_a, false, out, kept, hint, n.now));
    assert!(n.b.dp.hint_of(&ha, n.now).is_some(), "the hint kept");
    let sessions = |l: &Loop, p: &[u8; 16]| -> Vec<Kind> {
        Slot::ALL
            .iter()
            .filter_map(|s| l.endpoint().session(p, *s).map(|x| x.1))
            .collect()
    };
    // Data for A is held at B for 3 s: no handshake from B (an INIT whole, in fragments,
    // or after a cookie request), so no session at all.
    let inits = |l: &Loop| {
        let s = l.stats();
        s.out_init + s.out_fragments + s.out_cookie_request
    };
    let init0 = inits(&n.b.dp);
    for i in 0..30u16 {
        let f = Flow::new(false, false, false);
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&f.packet(i, 0, 0, &[0x44; 60], false));
        n.b.dp.tun_mut().input.push_back(r);
        for _ in 0..100 {
            n.step(1);
        }
    }
    n.a.dp.tun_mut().take();
    assert_eq!(
        inits(&n.b.dp),
        init0,
        "no INIT from B while its lease is out"
    );
    assert!(
        !sessions(&n.b.dp, &ha).contains(&Kind::ControlOnly),
        "no control-only session: {:?}",
        sessions(&n.b.dp, &ha)
    );
}

/// Which member of the pair refreshes its pair key (K5P §8.4).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Refresher {
    A,
    B,
}

/// What the promotion tests share: A and B have a normal session and a Validated direct
/// path, and each has sent the other data (so B's lane holds a sending handle of that
/// session); B's lease for A goes out; A starts a handshake by hand (its INIT goes to
/// the direct path's address, its hint), which makes a session control-only at B and
/// normal and current at A. The control-only session's index at B.
///
/// Whichever member is the refresher (`n` was made with it, [`Net::with_refresher`]),
/// and it is asserted, B then holds no restricted session with A. Before K5P draft 91,
/// with A the refresher, A's first attempt (its INIT naming no key, sent before the
/// exchange committed) was kept when B's handshake overtook it and was resent at 1 s,
/// which gave B a `RestrictedTheirs`; draft 91 erases such an attempt.
/// A restricted session held at the promotion is made on purpose where a
/// test needs one ([`restricted_at_b_from_as_key`]).
fn control_only_at_b(n: &mut Net, rec_a: &PeerRecord, refresher: Refresher) -> u32 {
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh) && normal(&n.b.dp, &hh)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy_until(
        "a normal session between the members and A's hint for B",
        60,
        |n| normal(&n.a.dp, &hb) && normal(&n.b.dp, &ha) && n.a.dp.hint_of(&hb, n.now).is_some(),
    );
    assert_eq!(n.send(true, 10, 0x51), 10, "A to B before");
    assert_eq!(n.send(false, 10, 0x50), 10, "B to A before");
    assert_eq!(
        n.b.dp.endpoint().pair_keys(&ha).map(|k| k.refresher),
        Some(refresher == Refresher::B),
        "B's role in the pair"
    );
    let mut ob = n.b.dp.observer();
    let out = Lease {
        direct: false,
        relayed: false,
    };
    ob.admit(&ha, rec_a, false, out, n.now);
    // A's new handshake: control-only at B (its lease is out), normal and current at A.
    let old = normal_index(&n.a.dp, &hb);
    let t0 = n.now;
    while !kinds(&n.b.dp, &ha).iter().any(|x| x.2 == Kind::ControlOnly) {
        assert!(
            n.now < t0 + 30_000,
            "no control-only session at B: {:?}",
            kinds(&n.b.dp, &ha)
        );
        let _ = n.a.dp.connect_by_hand(&hb, n.now);
        for _ in 0..10 {
            n.step(1);
        }
    }
    let co = kinds(&n.b.dp, &ha)
        .into_iter()
        .find(|x| x.2 == Kind::ControlOnly)
        .unwrap()
        .1;
    n.until("A's new session current", 5, |n| {
        normal_index(&n.a.dp, &hb).is_some_and(|i| Some(i) != old)
    });
    assert_eq!(
        n.send(true, 10, 0x52),
        0,
        "A's data on a session B holds control-only"
    );
    let restricted: Vec<Slot> = kinds(&n.b.dp, &ha)
        .into_iter()
        .filter(|x| x.2 == Kind::Restricted)
        .map(|x| x.0)
        .collect();
    assert_eq!(
        restricted,
        Vec::<Slot>::new(),
        "B's restricted sessions with A"
    );
    co
}

/// A restricted session at B in A's name (B's `RestrictedTheirs`): a second loop holding
/// A's static keys and no pair key (A after losing its pair keys, or anyone who holds A's
/// X25519 key, K5P §5) starts a handshake with B by hand, from a socket of its own. Its
/// INIT names no key, so B answers it restricted (§8.5), and no normal session overtakes
/// it (K5P draft 91 erases only an attempt overtaken in AwaitResp). Returns that loop.
fn restricted_at_b_from_as_key(n: &mut Net) -> Loop {
    let p = RustCrypto;
    let mut k = NodeKey::generate().unwrap();
    k.peer_id = n.a.key.peer_id;
    k.static_secret = n.a.key.static_secret.clone();
    k.kem_seed = n.a.key.kem_seed.clone();
    k.pairs.clear();
    let b = k5net_daemon::Peer {
        id: n.b.id,
        static_key: n.b.key.static_public(&p),
        kem_key: Box::new(n.b.key.kem(&p).ek),
        endpoint: n.b.real,
        also: Vec::new(),
        inner: vec![std::net::IpAddr::from(B_V4)],
        path_size: 1400,
    };
    let mut a2 = Dataplane::new(
        &k,
        Settings::new(NETWORK, k5net_io::GroConfig::ALL),
        FakeTun::default(),
        &["127.0.0.1:0".parse().unwrap()],
        vec![b],
        OsEntropy,
        n.now,
    )
    .unwrap();
    let (ha, hb) = (n.a.id, n.b.id);
    a2.observer().connect_by_hand(&hb, n.now).unwrap();
    let t0 = n.now;
    while !kinds(&n.b.dp, &ha)
        .iter()
        .any(|x| x.0 == Slot::RestrictedTheirs && x.2 == Kind::Restricted)
    {
        assert!(
            n.now < t0 + 5_000,
            "no restricted session at B from A's key: {:?}",
            kinds(&n.b.dp, &ha)
        );
        n.step(1);
        a2.poll(n.now).unwrap();
    }
    a2
}

/// Each session the loop's endpoint holds with `p`: its slot, index and kind.
fn kinds(l: &Loop, p: &[u8; 16]) -> Vec<(Slot, u32, Kind)> {
    Slot::ALL
        .iter()
        .filter_map(|s| l.endpoint().session(p, *s).map(|(i, k)| (*s, i, k)))
        .collect()
}

/// After a promotion at B: data both ways within 5 s, and no handshake at either end
/// since `s0` and `a0`.
fn data_both_ways_with_no_handshake(
    n: &mut Net,
    s0: &k5net_daemon::dataplane::Stats,
    a0: &k5net_daemon::dataplane::Stats,
) {
    let t1 = n.now;
    let mut both = (0, 0);
    while n.now < t1 + 5_000 {
        both = (n.send(true, 5, 0x53), n.send(false, 5, 0x54));
        if both == (5, 5) {
            break;
        }
        n.step(100);
    }
    assert_eq!(
        both,
        (5, 5),
        "data both ways after the promotion ({} ms)",
        n.now - t1
    );
    let (s2, a2) = (n.b.dp.stats(), n.a.dp.stats());
    let hs = |s: &k5net_daemon::dataplane::Stats| {
        s.established + s.out_init + s.out_resp + s.out_conf + s.out_fragments
    };
    assert_eq!(hs(&s2), hs(s0), "no handshake at B");
    assert_eq!(hs(&a2), hs(a0), "no handshake at A");
}

/// K5P draft 69 (N69; job 72d, `Event::Promoted`) through three daemons: a session made
/// while B's lease for A is out is control-only at B and normal at A, so what A sends on
/// it is dropped at B; when B's lease returns that same session is normal at B, current
/// there (the most recent to become Established), and data goes both ways with no
/// handshake and nothing sent to make it so ([`control_only_at_b`]). Job 72f: B's lane
/// takes the promoted session's sending handle at once (else the old session's handle
/// answers `Gone` and the lane seals through the endpoint for `TX_HANDLE_RETRY_MS`): the
/// peer's epoch moved at the control-only session's `Established`, and B's lane took no
/// handle since; and the path manager is told (B's limited table is taken into the pair
/// table, counted). B is the pair's refresher, so B holds no restricted session with A
/// and the promotion erases none: nothing else moves the epoch ([`control_only_at_b`]).
#[test]
fn a_session_made_while_the_lease_is_out_is_normal_when_it_returns() {
    let mut n = Net::with_refresher(Refresher::B, Some(0));
    let ha = n.a.id;
    let rec_a = record(&n.a, false, A_V4);
    let co = control_only_at_b(&mut n, &rec_a, Refresher::B);
    let mut ob = n.b.dp.observer();
    // B's lease returns: the same session is normal at B, and current; no handshake.
    let (s0, a0, p0) = (n.b.dp.stats(), n.a.dp.stats(), n.b.dp.path_stats().0);
    ob.admit(&ha, &rec_a, false, BOTH, n.now);
    for _ in 0..5 {
        n.step(1);
    }
    let (s1, p1) = (n.b.dp.stats(), n.b.dp.path_stats().0);
    assert_eq!(
        s1.promoted,
        s0.promoted + 1,
        "promoted once: {:?}",
        kinds(&n.b.dp, &ha)
    );
    assert_eq!(
        normal_index(&n.b.dp, &ha),
        Some(co),
        "the same session, normal and current"
    );
    // B's control-only table holds no path here (no candidate list on a limited session,
    // paths §7.1; no relayed path, draft 23; and A started this handshake, so B, the
    // responder, has no RESP's address, §1 cause 3): the table is taken, empty. The case
    // where B started it is `pn52a_replays_the_reference_record`.
    assert_eq!(
        (
            p1.tables_promoted - p0.tables_promoted,
            p1.paths_promoted - p0.paths_promoted
        ),
        (1, 0),
        "the path manager took B's limited table into the pair table"
    );
    data_both_ways_with_no_handshake(&mut n, &s0, &a0);
    let s2 = n.b.dp.stats();
    assert_eq!(
        s2.handle_handed_back, s1.handle_handed_back,
        "no packet of B's handed back by the old session's handle (the epoch moved)"
    );
    assert!(
        s2.handle_sealed > s1.handle_sealed,
        "B's lane sealed through the promoted session's handle"
    );
}

/// The promotion's other shape ([`control_only_at_b`], A the pair's refresher): B holds
/// a restricted session in A's name beside the control-only one when B's lease returns
/// (made by a holder of A's key, [`restricted_at_b_from_as_key`]). The promotion erases it
/// (K5P §8.5: a normal session with the peer became Established), the same session is
/// normal and current at B, and data goes both ways with no handshake and no packet of
/// B's handed back by an old handle.
#[test]
fn a_restricted_session_held_at_the_promotion_is_erased_by_it() {
    let mut n = Net::with_refresher(Refresher::A, Some(0));
    let ha = n.a.id;
    let rec_a = record(&n.a, false, A_V4);
    let co = control_only_at_b(&mut n, &rec_a, Refresher::A);
    let _holder = restricted_at_b_from_as_key(&mut n);
    assert!(
        kinds(&n.b.dp, &ha)
            .iter()
            .any(|x| x.0 == Slot::RestrictedTheirs && x.2 == Kind::Restricted),
        "B holds a restricted session in A's name before the promotion"
    );
    let mut ob = n.b.dp.observer();
    let (s0, a0) = (n.b.dp.stats(), n.a.dp.stats());
    ob.admit(&ha, &rec_a, false, BOTH, n.now);
    for _ in 0..5 {
        n.step(1);
    }
    let s1 = n.b.dp.stats();
    assert_eq!(s1.promoted, s0.promoted + 1, "promoted once");
    assert_eq!(normal_index(&n.b.dp, &ha), Some(co));
    assert!(
        !kinds(&n.b.dp, &ha).iter().any(|x| x.2 == Kind::Restricted),
        "the promotion erased B's restricted session: {:?}",
        kinds(&n.b.dp, &ha)
    );
    data_both_ways_with_no_handshake(&mut n, &s0, &a0);
    let s2 = n.b.dp.stats();
    assert_eq!(s2.handle_handed_back, s1.handle_handed_back);
    assert!(s2.handle_sealed > s1.handle_sealed);
}

/// Job 72f (feature `dev-owed-events`): `node_send` acts on the events its output
/// carries, at once and in order. The tick the daemon runs after `set_member` is held,
/// so the promotion of B's lease is still owed when B's node sends A a control frame;
/// the output of that call carries `Event::Promoted`, and before any tick B counts it,
/// and the path manager has taken the limited table. Data then goes both ways.
#[cfg(feature = "dev-owed-events")]
#[test]
fn node_send_acts_on_the_promotion_its_output_carries() {
    let mut n = Net::with_refresher(Refresher::B, Some(0));
    let ha = n.a.id;
    let rec_a = record(&n.a, false, A_V4);
    let co = control_only_at_b(&mut n, &rec_a, Refresher::B);
    let mut ob = n.b.dp.observer();
    let (s0, a0, p0) = (n.b.dp.stats(), n.a.dp.stats(), n.b.dp.path_stats().0);
    ob.hold_owed_events(true);
    ob.admit(&ha, &rec_a, false, BOTH, n.now);
    assert_eq!(
        n.b.dp.stats().promoted,
        s0.promoted,
        "held: the promotion is owed"
    );
    ob.send(&ha, 0x10, &[0xB0; 32], n.now)
        .expect("a control frame for A");
    ob.hold_owed_events(false);
    let (s1, p1) = (n.b.dp.stats(), n.b.dp.path_stats().0);
    assert_eq!(
        (s1.promoted, p1.tables_promoted),
        (s0.promoted + 1, p0.tables_promoted + 1),
        "node_send acted on the promotion its output carried"
    );
    assert_eq!(normal_index(&n.b.dp, &ha), Some(co));
    data_both_ways_with_no_handshake(&mut n, &s0, &a0);
}

/// N84 (K5P draft 80, §2 and §9.3), the daemon's half: a session's kind follows the two
/// leases, never the paths. B's direct-path lease for A goes out and its relayed-path
/// lease holds, with no relayed path granted: the session stays normal, a handshake B
/// starts makes a normal session (no control-only one), and B sends A no IP packet until
/// a relayed path is granted; then B's IP packets go on the relayed path and no
/// session's kind changes. When the relayed lease goes too, the answer is control-only:
/// a handshake then makes a control-only session at B.
#[test]
fn n84_a_sessions_kind_follows_both_leases_not_the_paths() {
    let mut n = Net::with_direct(None, None, Some(0));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh) && normal(&n.b.dp, &hh)
    });
    n.b.dp.connect(&ha, n.now).unwrap();
    n.busy_until(
        "a normal session between the members on a Validated direct path",
        60,
        |n| normal(&n.a.dp, &hb) && normal(&n.b.dp, &ha) && n.b.dp.hint_of(&ha, n.now).is_some(),
    );
    let relayed = |n: &Net| {
        n.b.dp
            .paths_of(&ha, n.now)
            .into_iter()
            .filter(|v| matches!(v.via, Via::Relayed(_)))
            .count()
    };
    assert_eq!(n.send(false, 10, 0x61), 10, "B to A before");
    let rec_a = record(&n.a, false, A_V4);
    let mut ob = n.b.dp.observer();
    // The relayed path the first handshake was granted is closed (relay §7: the relayed
    // lease out a moment), so that none is granted when the direct lease goes.
    let relayed_out = Lease {
        direct: true,
        relayed: false,
    };
    ob.admit(&ha, &rec_a, false, relayed_out, n.now);
    n.until("B's relayed path to A closed", 10, |n| relayed(n) == 0);
    let direct_out = Lease {
        direct: false,
        relayed: true,
    };
    ob.admit(&ha, &rec_a, false, direct_out, n.now);
    let first = normal_index(&n.b.dp, &ha).expect("the session stays normal at B");
    // B starts a handshake: the session it makes is normal at B, and current.
    let t0 = n.now;
    while normal_index(&n.b.dp, &ha) == Some(first) {
        assert!(
            n.now < t0 + 30_000,
            "no new session at B: {:?}",
            kinds(&n.b.dp, &ha)
        );
        assert!(
            !kinds(&n.b.dp, &ha).iter().any(|x| x.2 == Kind::ControlOnly),
            "a control-only session at B: {:?}",
            kinds(&n.b.dp, &ha)
        );
        let _ = n.b.dp.connect_by_hand(&ha, n.now);
        for _ in 0..10 {
            n.step(1);
        }
    }
    let second = normal_index(&n.b.dp, &ha).expect("the new session normal at B");
    assert!(
        !kinds(&n.b.dp, &ha).iter().any(|x| x.2 == Kind::ControlOnly),
        "no control-only session at B: {:?}",
        kinds(&n.b.dp, &ha)
    );
    // No IP packet from B until a relayed path is granted; then they go on it.
    let s0 = n.b.dp.stats();
    let t1 = n.now;
    let mut got = 0;
    while got == 0 {
        assert!(
            n.now < t1 + 30_000,
            "no data from B on a relayed path: {:?}",
            n.b.dp.paths_of(&ha, n.now)
        );
        got = n.send(false, 1, 0x62);
        if relayed(&n) == 0 {
            assert_eq!(
                (got, n.b.dp.stats().sealed),
                (0, s0.sealed),
                "no IP packet for A sealed at B with no relayed path granted"
            );
        }
        n.step(50);
    }
    // From the grant on, B's IP packets for A go on the relayed path (from the batch, each
    // in an envelope): none on the direct one, whose lease is out.
    let s1 = n.b.dp.stats();
    assert_eq!(n.send(false, 5, 0x64), 5, "B to A on the relayed path");
    let s2 = n.b.dp.stats();
    assert_eq!(
        (s2.sealed - s1.sealed, s2.relayed_out - s1.relayed_out),
        (5, 5),
        "every IP packet B sealed went on a relayed path"
    );
    assert_eq!(
        normal_index(&n.b.dp, &ha),
        Some(second),
        "no session's kind changed at the grant: {:?}",
        kinds(&n.b.dp, &ha)
    );
    assert!(
        !kinds(&n.b.dp, &ha).iter().any(|x| x.2 == Kind::ControlOnly),
        "no control-only session at B: {:?}",
        kinds(&n.b.dp, &ha)
    );
    // The relayed lease goes too: a handshake now makes a control-only session at B.
    let out = Lease {
        direct: false,
        relayed: false,
    };
    ob.admit(&ha, &rec_a, false, out, n.now);
    n.until("no relayed path at B (relay §7)", 10, |n| relayed(n) == 0);
    let t2 = n.now;
    while !kinds(&n.b.dp, &ha).iter().any(|x| x.2 == Kind::ControlOnly) {
        assert!(
            n.now < t2 + 30_000,
            "no control-only session at B with both leases out: {:?}",
            kinds(&n.b.dp, &ha)
        );
        let _ = n.a.dp.connect_by_hand(&hb, n.now);
        for _ in 0..10 {
            n.step(1);
        }
    }
    assert_eq!(n.send(false, 5, 0x63), 0, "no IP packet from B");
}

/// K5P drafts 69 and 74 (N70; job 72d): a door is never made normal. The hub suspends A,
/// and A knows itself suspended; A starts a handshake with the hub (behind the door a
/// machine starts one when its node asks, interface v2.15; by hand here): that session
/// is the door, control-only at both ends. The suspension ends at the hub: it sends one
/// last `HEAD` on the door (the node's latest, the daemon's frame), then erases it. It
/// ends at A: every session A holds with the hub is erased, and A's handshake with the
/// hub starts at that instant (the daemon's tick right after `set_suspended`); the
/// session it makes is normal at both ends.
#[test]
fn a_door_is_erased_at_both_ends_when_the_suspension_ends() {
    let mut n = Net::new();
    let (ha, hh) = (n.a.id, n.h.id);
    n.until("A's normal session with the hub", 30, |n| {
        normal(&n.a.dp, &hh) && normal(&n.h.dp, &ha)
    });
    let rec_a = record(&n.a, false, A_V4);
    let (mut oh, mut oa) = (n.h.dp.observer(), n.a.dp.observer());
    // The hub's node sent a `HEAD` (to anyone): the daemon keeps the latest.
    let head = vec![0x5A; 120];
    let _ = oh.send(&ha, 0x10, &head, n.now);
    oh.admit(&ha, &rec_a, true, BOTH, n.now);
    oa.suspended(true, n.now);
    n.a.dp
        .connect_by_hand(&hh, n.now)
        .expect("A's handshake with the hub");
    let kind_at = |l: &Loop, p: &[u8; 16]| -> Vec<Kind> {
        Slot::ALL
            .iter()
            .filter_map(|s| l.endpoint().session(p, *s).map(|x| x.1))
            .collect()
    };
    // The door at both ends: the hub's end is Established at A's CONF; A's own waits
    // after its CONF for the first packet of the hub's on it (K5P §5, `awaiting`), so
    // it comes later, and on a fast machine the hub's end is seen in a step before it.
    n.until("the door: a control-only session at both ends", 10, |n| {
        kind_at(&n.h.dp, &ha).contains(&Kind::ControlOnly)
            && kind_at(&n.a.dp, &hh).contains(&Kind::ControlOnly)
    });
    let heads0 = n.h.dp.observer().node_counts().door_last_heads;
    oh.admit(&ha, &rec_a, false, BOTH, n.now);
    assert_eq!(
        n.h.dp.observer().node_counts().door_last_heads,
        heads0 + 1,
        "one last HEAD on the door"
    );
    assert!(
        !kind_at(&n.h.dp, &ha).contains(&Kind::ControlOnly),
        "the hub erased the door: {:?}",
        kind_at(&n.h.dp, &ha)
    );
    // At A: every session with the hub is erased at once, and its handshake starts.
    let slots = |l: &Loop, p: &[u8; 16]| -> Vec<(Slot, u32, Kind)> {
        Slot::ALL
            .iter()
            .filter_map(|s| l.endpoint().session(p, *s).map(|x| (*s, x.0, x.1)))
            .collect()
    };
    assert!(
        kind_at(&n.a.dp, &hh).contains(&Kind::ControlOnly),
        "A's end of the door at {} ms: A's sessions with the hub {:?}, the hub's with A {:?}; \
         A {:?}; hub {:?}",
        n.now,
        slots(&n.a.dp, &hh),
        slots(&n.h.dp, &ha),
        n.a.dp.stats(),
        n.h.dp.stats()
    );
    let inits = |l: &Loop| {
        let s = l.stats();
        s.out_init + s.out_fragments + s.out_cookie_request
    };
    let i0 = inits(&n.a.dp);
    oa.suspended(false, n.now);
    assert_eq!(
        kind_at(&n.a.dp, &hh),
        Vec::<Kind>::new(),
        "A erased every session with the hub"
    );
    assert!(inits(&n.a.dp) > i0, "A's handshake at that instant");
    n.until("a normal session at both ends", 10, |n| {
        normal(&n.a.dp, &hh) && normal(&n.h.dp, &ha)
    });
    assert!(!kind_at(&n.a.dp, &hh).contains(&Kind::ControlOnly));
    assert!(!kind_at(&n.h.dp, &ha).contains(&Kind::ControlOnly));
}

/// Both members' normal sessions with the hub, and the hub's paths to them ready.
fn hub_sessions_up(n: &mut Net) {
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
}

/// A's relayed lease for B out (`false`) or holding again, its direct lease holding: the
/// control plane's `Admit` of B at A.
fn a_relayed_lease(n: &mut Net, relayed: bool) {
    let rec_b = record(&n.b, false, B_V4);
    let (hb, now) = (n.b.id, n.now);
    let l = Lease {
        direct: true,
        relayed,
    };
    n.a.dp.observer().admit(&hb, &rec_b, false, l, now);
}

/// One packet from A for B, into A's TUN (A needs B).
fn a_packet_for_b(n: &mut Net, i: u16) {
    let f = Flow::new(false, false, true);
    let mut r = vec![0u8; 10];
    r.extend_from_slice(&f.packet(i, 0, 0, &[0x41; 60], false));
    n.a.dp.tun_mut().input.push_back(r);
}

/// The relay frames A has handed k5-p, sent or refused.
fn a_relay_frames(n: &Net) -> u64 {
    let c = n.a.dp.observer().relay_counts().0;
    c.frames_out + c.frames_refused
}

fn a_counters(n: &Net) -> k5net_relay::member::Counters {
    n.a.dp.observer().relay_member_counters()
}

/// The path sets the hub holds.
fn hub_sets(n: &Net) -> usize {
    n.h.dp
        .observer()
        .relay_counts()
        .1
        .expect("the hub's table")
        .1
}

/// The rest of a second of the clock after its first millisecond, 100 ms at a time.
fn rest_of_second(n: &mut Net) {
    n.step(99);
    for _ in 0..9 {
        n.step(100);
    }
}

/// Relay draft 22 through three daemons, EN41 (a) and (c) in one run: A's relayed lease
/// for B is out and B's for A is not; both hold a normal session with the hub and no set
/// exists. A is given a packet for B every second from 0 s to 35 s. (a) To 29 s: A sends
/// no `RELAY_OPEN` (no relay frame at all), the hub makes no set, and B is sent nothing.
/// (c) At 30 s, after that second's packet, A's relayed lease for B holds again: no
/// `RELAY_OPEN` in that step (A holds no mark: it closed no grant), nor in the rest of
/// that second. At 31 s A's packet opens at once (in the step it is read, with no wait);
/// the grant reaches both and both keep the set to 40 s. A sends one `RELAY_OPEN` in the
/// run and no `RELAY_CLOSE`.
#[test]
fn en41_a_c_a_peer_whose_relayed_lease_is_out_asks_for_nothing_then_opens_at_its_need() {
    let mut n = Net::new();
    hub_sessions_up(&mut n);
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    a_relayed_lease(&mut n, false);
    let (c0, f0) = (a_counters(&n), a_relay_frames(&n));
    let b_in0 = n.b.dp.observer().relay_counts().0.frames_in;
    for s in 0..=35u16 {
        a_packet_for_b(&mut n, s);
        n.step(1);
        if s == 31 {
            assert_eq!(
                a_counters(&n).opens,
                c0.opens + 1,
                "(c): at 31 s A opens in the step the packet is read"
            );
            assert_eq!(a_relay_frames(&n), f0 + 1, "(c): its one RELAY_OPEN");
        }
        if s == 30 {
            a_relayed_lease(&mut n, true);
            let c = a_counters(&n);
            assert_eq!(
                (c.opens, c.lease_opens),
                (c0.opens, c0.lease_opens),
                "(c): no RELAY_OPEN in the step the lease returns"
            );
        }
        rest_of_second(&mut n);
        if s <= 30 {
            let c = a_counters(&n);
            assert_eq!(c.opens, c0.opens, "no RELAY_OPEN by {s} s");
            assert_eq!(a_relay_frames(&n), f0, "no relay frame from A by {s} s");
            assert_eq!(hub_sets(&n), 0, "the hub made no set by {s} s");
            assert_eq!(
                n.b.dp.observer().relay_counts().0.frames_in,
                b_in0,
                "B was sent nothing by {s} s"
            );
        }
    }
    for _ in 36..=40 {
        n.step(1);
        rest_of_second(&mut n);
    }
    let (a, b) = (
        n.a.dp.observer().relay_held(&hh, &hb),
        n.b.dp.observer().relay_held(&hh, &ha),
    );
    assert!(
        a.is_some_and(|x| b.is_some_and(|y| x.set_no == y.set_no)),
        "(c): the set granted and kept by both: {a:?} {b:?}"
    );
    let c = a_counters(&n);
    assert_eq!(c.opens, c0.opens + 1, "one RELAY_OPEN in the run");
    assert_eq!(c.grant_closed, c0.grant_closed, "no grant closed");
    assert_eq!(a_relay_frames(&n), f0 + 1, "and no RELAY_CLOSE");
    assert_eq!(hub_sets(&n), 1);
}

/// What A sent toward the hub on its leg that is a handshake (K5P §4: INIT, fragment,
/// cookie request).
fn a_tries(n: &Net) -> u64 {
    tries(n, true)
}

/// A gap in A's session with the hub, through the leg: the leg cut, a frame A's node
/// sends the hub every minute (`HEAD`, Control §4.1) sealed on the session so that
/// nothing answering it starts K5P's `DEAD_AFTER`, until A starts a handshake of its own;
/// then the leg back, until A's new normal session with the hub is up, A having held
/// none that counts (the old one judged dead). `each` runs after every step of the clock
/// (a packet a second, a check). Returns the instant the new session was seen.
fn a_gap_with_the_hub(n: &mut Net, mut each: impl FnMut(&mut Net)) -> u64 {
    let hh = n.h.id;
    let old = normal_index(&n.a.dp, &hh);
    let tries0 = a_tries(n);
    leg(n, true).cut = true;
    let now = n.now;
    n.a.dp
        .observer()
        .send(&hh, 0x10, &[0u8; 16], now)
        .expect("a HEAD sealed on A's session with the hub");
    let t0 = n.now;
    while a_tries(n) <= tries0 {
        assert!(n.now < t0 + 60_000, "A's session with the hub judged dead");
        n.step(100);
        each(n);
    }
    leg(n, true).cut = false;
    let t1 = n.now;
    while !normal_index(&n.a.dp, &hh).is_some_and(|i| Some(i) != old) {
        assert!(n.now < t1 + 30_000, "A's new session with the hub");
        n.step(10);
        each(n);
    }
    n.now
}

/// Relay draft 22 through three daemons, EN41 (b): as (a), and A's session with the hub
/// is lost and a new one becomes Established with A holding none that counts (§3's
/// second case; here by a gap on A's leg, from 10 s: the old session judged dead by
/// `DEAD_AFTER`). A sends no `RELAY_OPEN` on the new session either, nor to 5 s after it;
/// the hub makes no set and B is sent nothing.
#[test]
fn en41_b_a_session_with_the_hub_after_a_gap_opens_nothing_for_a_peer_whose_lease_is_out() {
    let mut n = Net::build(None, Some((0, 0)));
    hub_sessions_up(&mut n);
    a_relayed_lease(&mut n, false);
    let (c0, f0) = (a_counters(&n), a_relay_frames(&n));
    let b_in0 = n.b.dp.observer().relay_counts().0.frames_in;
    let t0 = n.now;
    let (mut i, mut last) = (0u16, None::<u64>);
    let mut each = move |n: &mut Net| {
        if last.is_none_or(|l| n.now >= l + 1_000) {
            last = Some(n.now);
            i = i.wrapping_add(1);
            a_packet_for_b(n, i);
        }
        assert_eq!(
            a_counters(n).opens,
            c0.opens,
            "no RELAY_OPEN at {} ms",
            n.now - t0
        );
    };
    while n.now < t0 + 10_000 {
        n.step(100);
        each(&mut n);
    }
    let up = a_gap_with_the_hub(&mut n, &mut each);
    while n.now < up + 5_000 {
        n.step(100);
        each(&mut n);
    }
    assert_eq!(a_counters(&n).opens, c0.opens, "none on the new session");
    assert_eq!(a_relay_frames(&n), f0, "no relay frame from A");
    assert_eq!(hub_sets(&n), 0, "the hub made no set");
    assert_eq!(
        n.b.dp.observer().relay_counts().0.frames_in,
        b_in0,
        "B was sent nothing"
    );
}

/// A's open for B sent and taken by the hub, whose grant to A is held on A's leg (the
/// leg's `capture`: the hub's transport packets to A kept, not forwarded); B has its
/// grant. Returns A's counters before the open.
fn a_open_in_flight(n: &mut Net) -> k5net_relay::member::Counters {
    let (ha, hh) = (n.a.id, n.h.id);
    let c0 = a_counters(n);
    leg(n, true).capture = true;
    a_packet_for_b(n, 1);
    n.until("A's RELAY_OPEN taken by the hub and B's grant", 2, |n| {
        n.b.dp.observer().relay_held(&hh, &ha).is_some()
    });
    assert_eq!(a_counters(n).opens, c0.opens + 1, "A's one open");
    assert!(
        n.a.dp.observer().relay_held(&hh, &n.b.id).is_none(),
        "A's grant held on the way"
    );
    c0
}

/// Relay draft 22 through three daemons: the lease goes out with an open in flight
/// (reading 2: L88 and L100 as they stand). A opens for B; the hub's
/// grant to A is held on the way; A's relayed lease for B goes out in that same moment.
/// For 8 s A sends no resend (none at 1, 3 or 7 s) and the hub takes nothing more from
/// A. Then the grant reaches A: A closes it with exactly one `RELAY_CLOSE` and marks the
/// pair at that hub, its lease alone being out (L88, L100). At the lease's return the
/// mark opens: one `RELAY_OPEN` in that step, by the lease's rule (`lease_back`), and that
/// set is kept by both.
#[test]
fn en41_an_open_in_flight_is_not_resent_after_the_lease_goes_out_and_its_grant_is_marked() {
    let mut n = Net::build(None, Some((0, 0)));
    hub_sessions_up(&mut n);
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    let c0 = a_open_in_flight(&mut n);
    a_relayed_lease(&mut n, false);
    // B's own frames reach the hub too (its relayed path to A in Probing re-opens):
    // what A hands k5-p is counted at A.
    let f_lease = a_relay_frames(&n);
    for _ in 0..80 {
        n.step(100);
    }
    assert_eq!(
        a_counters(&n).opens,
        c0.opens + 1,
        "no resend after the lease went out"
    );
    assert_eq!(a_relay_frames(&n), f_lease, "A sent the hub nothing more");

    // The grant reaches A.
    let kept = std::mem::take(&mut leg(&mut n, true).kept);
    leg(&mut n, true).capture = false;
    assert!(!kept.is_empty(), "the hub's packets to A held");
    let from = leg(&mut n, true).addr();
    let (c1, f1) = (a_counters(&n), a_relay_frames(&n));
    let now = n.now;
    for k in &kept {
        n.a.dp.receive_datagrams(&[(&k[..], from)], now);
    }
    for _ in 0..5 {
        n.step(1);
    }
    let c = a_counters(&n);
    assert_eq!(c.grant_closed, c1.grant_closed + 1, "the grant closed");
    assert_eq!(a_relay_frames(&n), f1 + 1, "with exactly one RELAY_CLOSE");
    assert_eq!(c.marked, c1.marked + 1, "the pair marked");
    assert_eq!(
        n.a.dp.observer().relay_marks(),
        vec![(hh, hb)],
        "at that hub"
    );
    assert!(
        n.a.dp.observer().relay_held(&hh, &hb).is_none(),
        "nothing kept"
    );

    // The lease's return: the mark opens in that step.
    a_relayed_lease(&mut n, true);
    let c = a_counters(&n);
    assert_eq!(c.lease_opens, c1.lease_opens + 1, "the mark's open");
    assert_eq!(c.opens, c1.opens + 1, "one RELAY_OPEN in that step");
    assert!(
        n.a.dp.observer().relay_marks().is_empty(),
        "the mark forgotten"
    );
    n.until("the set kept by both", 5, |n| {
        let (a, b) = (
            n.a.dp.observer().relay_held(&hh, &hb),
            n.b.dp.observer().relay_held(&hh, &ha),
        );
        a.is_some_and(|x| b.is_some_and(|y| x.set_no == y.set_no))
    });
    assert_eq!(a_counters(&n).opens, c1.opens + 1, "no other open");
}

/// Relay draft 22 through three daemons: an old want and a session with the hub after a
/// gap. A opens for B and its grant is lost on the way (the want stands, its request in
/// flight); A's relayed lease for B goes out. Then a gap on A's leg and a new normal
/// session with the hub, A having held none that counts: A sends no `RELAY_OPEN` on it
/// (§3's second case opens only pairs it still wants, and it wants none it may not hold
/// a relayed path to), nor in the 5 s after it. B holds the hub's set and its relayed path
/// to A goes to Probing, so B opens again and the hub sends A the set's grant again; A
/// closes each such grant (L88: its lease is out) and sends nothing else.
#[test]
fn en41_an_old_want_opens_nothing_on_a_session_after_a_gap_while_the_lease_is_out() {
    let mut n = Net::build(None, Some((0, 0)));
    hub_sessions_up(&mut n);
    let c0 = a_open_in_flight(&mut n);
    a_relayed_lease(&mut n, false);
    leg(&mut n, true).capture = false;
    leg(&mut n, true).kept.clear();
    let (f1, closed1) = (a_relay_frames(&n), a_counters(&n).grant_closed);
    let mut each = |n: &mut Net| {
        assert_eq!(
            a_counters(n).opens,
            c0.opens + 1,
            "no other open, at {} ms",
            n.now
        );
    };
    let up = a_gap_with_the_hub(&mut n, &mut each);
    while n.now < up + 5_000 {
        n.step(100);
        each(&mut n);
    }
    let closed = a_counters(&n).grant_closed - closed1;
    assert_eq!(
        a_relay_frames(&n) - f1,
        closed,
        "A sent the hub nothing but a RELAY_CLOSE for each grant it was sent ({closed})"
    );
}

/// Relay draft 22 through three daemons: the lease back with an old want and no mark. A
/// opens for B and its grant is lost on the way; A's relayed lease for B goes out, and
/// comes back 2 s later (A closed no grant, so it holds no mark). No `RELAY_OPEN` in that
/// step, nor in the 5 s after it while A has nothing for B (the old want's request is not
/// resent). A's next packet opens at once (no wait: no refusal and no close came), and
/// the set is kept by both.
#[test]
fn en41_the_lease_back_with_an_old_want_and_no_mark_opens_nothing_until_the_next_need() {
    let mut n = Net::build(None, Some((0, 0)));
    hub_sessions_up(&mut n);
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    let c0 = a_open_in_flight(&mut n);
    a_relayed_lease(&mut n, false);
    for _ in 0..20 {
        n.step(100);
    }
    leg(&mut n, true).capture = false;
    leg(&mut n, true).kept.clear();
    a_relayed_lease(&mut n, true);
    let c = a_counters(&n);
    assert_eq!(
        (c.opens, c.lease_opens),
        (c0.opens + 1, c0.lease_opens),
        "no RELAY_OPEN in the step the lease returns"
    );
    for _ in 0..50 {
        n.step(100);
        assert_eq!(
            a_counters(&n).opens,
            c0.opens + 1,
            "none with no need, at {} ms",
            n.now
        );
    }
    a_packet_for_b(&mut n, 2);
    n.step(1);
    assert_eq!(
        a_counters(&n).opens,
        c0.opens + 2,
        "the next need opens at once"
    );
    n.until("the set kept by both", 5, |n| {
        let (a, b) = (
            n.a.dp.observer().relay_held(&hh, &hb),
            n.b.dp.observer().relay_held(&hh, &ha),
        );
        a.is_some_and(|x| b.is_some_and(|y| x.set_no == y.set_no))
    });
}

/// the authors' ruling on job 92f (relay L66, L76,
/// L98) through three daemons: a wait of §3 is the pair's and the hub's, not the want's.
/// B never reaches the hub (its leg cut), so A's open is refused with code 3 and A waits
/// 10 s. 1 s into the wait A's relayed lease for B goes out (its want is forgotten), and
/// it comes back 3 s into the wait. A is given a packet for B every second: no
/// `RELAY_OPEN` until the wait's end; then one, at the first packet after it, which is
/// refused again, and the next wait is doubled (20 s): no open before its end either.
#[test]
fn draft22_a_wait_after_a_refusal_outlives_the_lease_going_out_and_back() {
    let mut n = Net::build(None, Some((0, 0)));
    leg(&mut n, false).cut = true;
    let hh = n.h.id;
    let ha = n.a.id;
    n.until("A's normal session with the hub", 30, |n| {
        normal(&n.a.dp, &hh) && n.h.dp.path_ready(&ha, n.now)
    });
    assert!(!normal(&n.b.dp, &hh), "B has no session with the hub");
    let c0 = a_counters(&n);
    a_packet_for_b(&mut n, 1);
    n.step(1);
    assert_eq!(a_counters(&n).opens, c0.opens + 1, "A's open");
    // The refusal comes back within the step: the wait runs from about here.
    for _ in 0..5 {
        n.step(1);
    }
    let refused = n.now;
    let mut opened = Vec::new();
    let mut i = 1u16;
    while n.now < refused + 40_000 {
        let t = n.now - refused;
        if t == 1_000 - 5 {
            a_relayed_lease(&mut n, false);
        }
        if t == 3_000 - 5 {
            a_relayed_lease(&mut n, true);
        }
        if t.is_multiple_of(1_000) {
            i = i.wrapping_add(1);
            a_packet_for_b(&mut n, i);
        }
        let before = a_counters(&n).opens;
        n.step(5);
        if a_counters(&n).opens > before {
            opened.push(n.now - refused);
        }
    }
    assert_eq!(
        opened.len(),
        2,
        "two opens, each at a wait's end: {opened:?}"
    );
    assert!(
        (10_000..=11_100).contains(&opened[0]),
        "the first at the end of the 10 s wait, not before: {opened:?}"
    );
    assert!(
        opened[1] >= opened[0] + 20_000 && opened[1] <= opened[0] + 21_100,
        "the next after the doubled wait: {opened:?}"
    );
}

/// Relay draft 21's EN37 (c) through three daemons (§3, the list of opens, and "behind
/// the door"): A's relayed lease for B is out and B's for A is not. At 0 s B opens
/// once (its `RELAY_OPEN` sent by hand on its session with the hub: B needs the path once
/// and no more): the hub grants to both, A closes its grant and holds §3's mark for the
/// pair at the hub, and the hub closes to B. At 5 s a notice against A is given to A
/// alone, and the hub acts on it: in that step the mark goes and A sends no relay frame.
/// From 6 s to 29 s A is given a packet for B every second: no `RELAY_OPEN`. At 30 s A,
/// B and the hub accept an entry that ends the suspension; at 35 s A starts a handshake
/// with the hub by hand, and that session is normal at both ends. At 40 s A's relayed
/// lease for B holds again, A having nothing for B: no `RELAY_OPEN` (no mark). At 50 s A
/// is given a packet for B: it opens at once, and that set is kept to 55 s. A sends one
/// `RELAY_CLOSE` in the run, at 0 s, and one `RELAY_OPEN`, at 50 s.
#[test]
fn en37_c_a_machine_suspended_itself_opens_nothing_and_opens_at_its_need_after() {
    use k5net_relay::frames::Frame;
    let mut n = Net::new();
    hub_sessions_up(&mut n);
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    a_relayed_lease(&mut n, false);
    let (c0, f0) = (a_counters(&n), a_relay_frames(&n));
    let t0 = n.now;
    let at = |n: &Net, s: u64| n.now == t0 + s * 1_000;

    // 0 s: B opens.
    let open = Frame::Open {
        req: 9,
        peer: ha,
        lanes: 1,
    };
    let now = n.now;
    n.b.dp
        .observer()
        .send(&hh, open.ctype(), &open.encode(), now)
        .expect("B's open on its session with the hub");
    for _ in 0..20 {
        n.step(1);
    }
    let c = a_counters(&n);
    assert_eq!(c.grant_closed, c0.grant_closed + 1, "A closed its grant");
    assert_eq!(c.marked, c0.marked + 1, "and marked the pair");
    assert_eq!(n.a.dp.observer().relay_marks(), vec![(hh, hb)]);
    assert_eq!(a_relay_frames(&n), f0 + 1, "A's one RELAY_CLOSE");
    assert_eq!(hub_sets(&n), 0, "the hub closed the set");
    assert!(
        n.b.dp.observer().relay_held(&hh, &ha).is_none(),
        "B holds none"
    );
    while !at(&n, 5) {
        n.step(1);
    }

    // 5 s: the notice against A, at A and at the hub.
    let rec_a = record(&n.a, false, A_V4);
    let now = n.now;
    n.a.dp.observer().suspended(true, now);
    assert!(
        n.a.dp.observer().relay_marks().is_empty(),
        "the mark went at the notice"
    );
    assert_eq!(a_relay_frames(&n), f0 + 1, "no relay frame at the notice");
    n.h.dp.observer().admit(&ha, &rec_a, true, BOTH, now);
    let check = |n: &Net| {
        let c = a_counters(n);
        assert_eq!(c.opens, c0.opens, "no RELAY_OPEN at {} ms", n.now - t0);
        assert_eq!(
            a_relay_frames(n),
            f0 + 1,
            "no relay frame at {} ms",
            n.now - t0
        );
        assert!(
            n.a.dp.observer().relay_marks().is_empty(),
            "no mark at {} ms",
            n.now - t0
        );
    };
    n.step(1);
    check(&n);
    while !at(&n, 6) {
        n.step(1);
    }
    for s in 6..=55u64 {
        if (6..=29).contains(&s) || s == 50 {
            a_packet_for_b(&mut n, s as u16);
        }
        if s == 30 {
            let now = n.now;
            n.a.dp.observer().suspended(false, now);
            n.h.dp.observer().admit(&ha, &rec_a, false, BOTH, now);
            n.b.dp.observer().admit(&ha, &rec_a, false, BOTH, now);
        }
        if s == 35 {
            let now = n.now;
            n.a.dp.connect_by_hand(&hh, now).unwrap();
        }
        if s == 40 {
            assert!(
                normal(&n.a.dp, &hh) && normal(&n.h.dp, &ha),
                "the session of 35 s normal at both ends"
            );
            a_relayed_lease(&mut n, true);
            check(&n);
            assert_eq!(
                a_counters(&n).lease_opens,
                c0.lease_opens,
                "no RELAY_OPEN at the lease's return (no mark)"
            );
        }
        n.step(1);
        if s == 50 {
            assert_eq!(
                a_counters(&n).opens,
                c0.opens + 1,
                "at 50 s A opens at once"
            );
        } else if s < 50 {
            check(&n);
        }
        n.step(99);
        for _ in 0..9 {
            if s < 50 {
                check(&n);
            }
            n.step(100);
        }
        if s < 50 {
            check(&n);
        }
    }
    let (a, b) = (
        n.a.dp.observer().relay_held(&hh, &hb),
        n.b.dp.observer().relay_held(&hh, &ha),
    );
    assert!(
        a.is_some_and(|x| b.is_some_and(|y| x.set_no == y.set_no)),
        "the set of 50 s kept by both: {a:?} {b:?}"
    );
    let c = a_counters(&n);
    assert_eq!(c.opens, c0.opens + 1, "one RELAY_OPEN in the run");
    assert_eq!(
        c.grant_closed,
        c0.grant_closed + 1,
        "one RELAY_CLOSE in the run"
    );
    assert_eq!(a_relay_frames(&n), f0 + 2, "and nothing else");
}

// ---- The paths records PN52 to PN55 (`spec/vectors/paths/`), replayed through the
// loops. Every value asserted is read from the record. What a real data loop can't
// reproduce of the reference's own choices is named where it is mapped: its tags (its
// generator's), its addresses (each read as the role it names: A's address as B has
// it), its byte counts (read as the relation they state: the bytes of the datagrams
// counted) and its clock (the events run in the record's order, each at the record's
// time from the moment the run starts, or later where the loop's own timer decides it,
// as a path probe does).

/// A paths record.
fn paths_record(name: &str) -> json::Json {
    json::vector(&format!("paths/{name}"))
}

/// The members of a record's object, in order.
fn members_of(j: &json::Json) -> &[(String, json::Json)] {
    match j {
        json::Json::Object(m) => m,
        other => panic!("not an object: {other:?}"),
    }
}

/// A record's time: `1,000 ms: …` or `   2000 > …`.
fn ms_of(s: &str) -> u64 {
    let digits: String = s
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == ',')
        .filter(char::is_ascii_digit)
        .collect();
    digits
        .parse()
        .unwrap_or_else(|_| panic!("no time in {s:?}"))
}

/// One member's direct path to `peer`, Validated in the pair table.
fn direct_view(l: &Loop, peer: &[u8; 16], now: u64) -> Option<k5net_path::PathView> {
    l.paths_of(peer, now).into_iter().find(|p| {
        p.table == Table::Pair && matches!(p.via, Via::Direct { .. }) && p.state == State::Validated
    })
}

/// One member's relayed path to `peer`, Validated.
fn relayed_view(l: &Loop, peer: &[u8; 16], now: u64) -> Option<k5net_path::PathView> {
    l.paths_of(peer, now)
        .into_iter()
        .find(|p| matches!(p.via, Via::Relayed(_)) && p.state == State::Validated)
}

/// An inner UDP packet from A to B (`a_to_b`) or back, as the TUN gives it.
fn pn_packet(a_to_b: bool, id: u16, fill: u8) -> Vec<u8> {
    let mut r = vec![0u8; 10];
    r.extend_from_slice(&Flow::new(false, false, a_to_b).packet(id, 0, 0, &[fill; 100], false));
    r
}

/// PN55 (paths draft 24, §5): IP that arrives on a direct path whose lease is out at the
/// receiver is dropped after it authenticates, and counted. The reference's record
/// `pn55-ip-lease-out`, each of its runs on a net of its own: a hub, A and B, with a
/// direct path between the members (a forwarder) and a relayed one through the hub, both
/// Validated at both ends. The leases change where the record's lines say (`LEASE`); the
/// events are its `<t> ms: …` members, each checked against its value.
#[test]
fn pn55_replays_the_reference_record() {
    let rec = paths_record("pn55-ip-lease-out");
    let runs: Vec<&(String, json::Json)> = members_of(&rec)
        .iter()
        .filter(|(k, _)| k.starts_with('('))
        .collect();
    assert_eq!(runs.len(), 3, "the record's runs (a), (b), (c)");
    for (name, run) in runs {
        pn55_run(name, run);
    }
}

fn pn55_run(name: &str, run: &json::Json) {
    let mut n = Net::with_direct(None, None, Some(0));
    let (ha, hb) = (n.a.id, n.b.id);
    n.busy_until(
        &format!("{name}: a direct and a relayed path, Validated at both ends"),
        90,
        |n| {
            normal(&n.a.dp, &hb)
                && normal(&n.b.dp, &ha)
                && direct_view(&n.a.dp, &hb, n.now).is_some_and(|v| v.tag.is_some())
                && direct_view(&n.b.dp, &ha, n.now).is_some()
                && relayed_view(&n.a.dp, &hb, n.now).is_some()
                && relayed_view(&n.b.dp, &ha, n.now).is_some()
        },
    );
    // The record's paths: its ids, by kind. Its direct path's remote is A's address as B
    // has it (the reference's 198.18.0.1:51820 is its own).
    let paths: Vec<(String, String, String, String)> = run
        .get("B's paths to A (id, kind, remote, state)")
        .list()
        .iter()
        .map(|p| {
            let f = p.list();
            (
                f[0].text().to_string(),
                f[1].text().to_string(),
                f[2].text().to_string(),
                f[3].text().to_string(),
            )
        })
        .collect();
    let kind_of = |id: &str| -> String {
        paths
            .iter()
            .find(|p| p.0 == id)
            .unwrap_or_else(|| panic!("{name}: no path {id} in the record"))
            .1
            .clone()
    };
    let a_tag = direct_view(&n.a.dp, &hb, n.now).unwrap().tag.unwrap();
    let b_direct = direct_view(&n.b.dp, &ha, n.now).unwrap().id;
    let rx = |n: &Net| {
        n.b.dp
            .path_manager()
            .tag_counts(&ha, a_tag)
            .expect("A has named its direct path's tag to B")
    };
    // The leases, from the record's lines at A and B.
    let mut leases: Vec<(u64, bool, bool)> = Vec::new(); // (t, at A, direct holds)
    for (who, key) in [(true, "lines at A"), (false, "lines at B")] {
        for l in run.get(key).list() {
            let l = l.text();
            if l.contains(" LEASE direct for ") {
                let holds = l.contains("holds again");
                assert!(holds || l.contains(" out; relayed holds"), "{name}: {l}");
                leases.push((ms_of(l), who, holds));
            }
        }
    }
    leases.sort();
    let rec_a = record(&n.a, false, A_V4);
    let rec_b = record(&n.b, false, B_V4);
    let lease = |direct| Lease {
        direct,
        relayed: true,
    };
    let d = n.direct.as_mut().expect("the direct forwarder");
    d.keep_transport = true;
    let non_probe = |n: &Net| -> Vec<Vec<u8>> {
        n.direct
            .as_ref()
            .unwrap()
            .kept_transport
            .iter()
            .filter(|d| d[1] & 4 == 0)
            .cloned()
            .collect()
    };
    // The record starts with A's direct path as the one its data goes on: until A's
    // IP goes there, more traffic (both ways, as the setup's), then the TUNs emptied.
    let (until, wall) = (n.now + 60_000, Instant::now());
    let mut i = 0u16;
    loop {
        let before = non_probe(&n).len();
        n.a.dp.tun_mut().input.push_back(pn_packet(true, i, 0x11));
        n.b.dp.tun_mut().input.push_back(pn_packet(false, i, 0x22));
        for _ in 0..100 {
            n.step(1);
        }
        i = i.wrapping_add(1);
        if non_probe(&n).len() > before {
            break;
        }
        assert!(
            n.now < until && wall.elapsed() < Duration::from_secs(120),
            "{name}: A's data never went on the direct path: A's paths {:?}",
            n.a.dp.paths_of(&hb, n.now)
        );
    }
    for _ in 0..20 {
        n.step(1);
    }
    n.a.dp.tun_mut().take();
    n.b.dp.tun_mut().take();
    let t0 = n.now;
    // One lock at a time: each read is a statement of its own, so the guard a loop's
    // read takes is let go before the next read of that loop.
    let base_no_lease = n.b.dp.stats().data_no_lease;
    let base_rx = rx(&n);
    let base_np = non_probe(&n).len();
    let base_a = n.a.dp.path_stats().0;
    let base = (base_no_lease, base_rx, base_np, base_a);
    // When B's direct path to A was last heard, as its view says, after each event the
    // record has arrive on that path: (the record's time, ours).
    let alive = |n: &Net| {
        n.b.dp
            .paths_of(&ha, n.now)
            .iter()
            .find(|p| p.id == b_direct)
            .and_then(|p| p.alive_at)
            .expect("B's direct path, heard")
    };
    let mut tun_b: Vec<(u64, String, String, String)> = Vec::new();
    let mut tun_a: Vec<(u64, String, String, String)> = Vec::new();
    let mut heard: Vec<(u64, u64)> = Vec::new(); // (record time, our clock) on the direct path
    // Datagrams A sent on the direct path that never reached B from that path: (b)'s
    // first IP packet, handed to B from another address.
    let mut not_on_path: Vec<Vec<u8>> = Vec::new();
    // The record's sends A made on the direct path: they are among what B counts.
    let mut named: Vec<Vec<u8>> = Vec::new();
    let mut last_a: Option<(Vec<u8>, u64, String)> = None; // A's last IP: bytes, time, path
    // B before A's last IP was sent: (data_no_lease, k5-p's dropped, its paths to A).
    let mut b_before = (0u64, 0u64, 0usize);
    let mut sent_b: Option<(u64, String)> = None;
    // The address the record's (b) has A's packet come from, if it does.
    let unknown: Option<SocketAddr> = run.get("lines at B").list().iter().find_map(|l| {
        let l = l.text();
        l.contains("(no path)").then(|| {
            let at = l.find(" on ").unwrap() + 4;
            l[at..].split_whitespace().next().unwrap().parse().unwrap()
        })
    });
    let mut pending_leases = leases.clone().into_iter().peekable();
    for (key, value) in members_of(run) {
        if !key.chars().next().unwrap().is_ascii_digit() {
            continue;
        }
        let t = ms_of(key);
        let what = key.split_once(" ms: ").unwrap().1;
        while pending_leases.peek().is_some_and(|l| l.0 <= t) {
            let (_, at_a, holds) = pending_leases.next().unwrap();
            if at_a {
                n.a.dp
                    .observer()
                    .admit(&hb, &rec_b, false, lease(holds), n.now);
            } else {
                n.b.dp
                    .observer()
                    .admit(&ha, &rec_a, false, lease(holds), n.now);
            }
        }
        if n.now < t0 + t {
            n.step(t0 + t - n.now);
        }
        let ctx = format!("{name}, {key}");
        match what {
            "A's IP packet, sent on" | "A's second IP packet, sent on" => {
                let kind = kind_of(value.text());
                let np = non_probe(&n).len();
                let out = n.a.dp.stats().relayed_out;
                let no_lease = n.b.dp.stats().data_no_lease;
                let dropped = n.b.dp.endpoint().counters().dropped;
                let paths0 = n.b.dp.paths_of(&ha, n.now).len();
                b_before = (no_lease, dropped, paths0);
                if unknown.is_some() && last_a.is_none() {
                    n.direct.as_mut().unwrap().capture_transport = true;
                }
                n.a.dp
                    .tun_mut()
                    .input
                    .push_back(pn_packet(true, t as u16, 0x55));
                for _ in 0..10 {
                    n.step(1);
                }
                n.direct.as_mut().unwrap().capture_transport = false;
                let now_np = non_probe(&n);
                match kind.as_str() {
                    "direct" => {
                        named.push(now_np.last().unwrap().clone());
                        let out1 = n.a.dp.stats().relayed_out;
                        let a_paths = n.a.dp.paths_of(&hb, n.now);
                        assert_eq!(
                            now_np.len(),
                            np + 1,
                            "{ctx}: on the direct path; A relayed {out} -> {out1}; A's paths \
                             {a_paths:?}"
                        );
                        last_a = Some((now_np.last().unwrap().clone(), t, value.text().into()));
                    }
                    "relayed" => {
                        assert_eq!(now_np.len(), np, "{ctx}: nothing on the direct path");
                        assert!(n.a.dp.stats().relayed_out > out, "{ctx}: relayed");
                        last_a = Some((Vec::new(), t, value.text().into()));
                    }
                    k => panic!("{ctx}: a path of kind {k}"),
                }
            }
            "at B" => {
                let (bytes, sent_at, path) = last_a.clone().expect("A's packet first");
                let v = value.text();
                let tun = |n: &mut Net| n.b.dp.tun_mut().take();
                if v == "dropped and counted" {
                    let (no_lease, dropped, paths0) = b_before;
                    if let Some(from) = unknown.filter(|_| sent_at == ms_of(key)) {
                        not_on_path.push(bytes.clone());
                        assert_eq!(n.b.dp.receive_datagrams(&[(&bytes, from)], n.now), 1);
                        let there = k5net_daemon::paths::addr_of(from);
                        let after = n.b.dp.paths_of(&ha, n.now);
                        assert!(
                            !after.iter().any(
                                |p| matches!(p.via, Via::Direct { remote, .. } if remote == there)
                            ),
                            "{ctx}: no path made for {from}"
                        );
                        assert_eq!(after.len(), paths0, "{ctx}");
                    } else {
                        heard.push((sent_at, alive(&n)));
                    }
                    let got = tun(&mut n);
                    assert!(got.is_empty(), "{ctx}: nothing reaches B's TUN");
                    let no_lease1 = n.b.dp.stats().data_no_lease;
                    assert_eq!(no_lease1, no_lease + 1, "{ctx}: counted");
                    let dropped1 = n.b.dp.endpoint().counters().dropped;
                    assert_eq!(dropped1, dropped, "{ctx}: it authenticated");
                } else if let Some(on) = v
                    .strip_prefix("delivered (on ")
                    .and_then(|r| r.strip_suffix(')'))
                {
                    assert_eq!(on, path, "{ctx}: on the path it was sent on");
                    let got = tun(&mut n);
                    assert_eq!(got.len(), 1, "{ctx}: delivered to B's TUN");
                    tun_b.push((sent_at, "A".into(), kind_of(on), on.into()));
                    if kind_of(on) == "direct" {
                        heard.push((sent_at, alive(&n)));
                    }
                } else {
                    panic!("{ctx}: {v}");
                }
            }
            "the same bytes again, at B" => {
                assert!(
                    value.text().starts_with("never arrived (K5P: 6/replay"),
                    "{ctx}: {value:?}"
                );
                // k5-p's reason (6/replay) is its test hooks' to name; here it is its
                // `dropped`, and nothing else of B moves.
                let (bytes, _, _) = last_a.clone().unwrap();
                let no_lease = n.b.dp.stats().data_no_lease;
                let dropped = n.b.dp.endpoint().counters().dropped;
                let counts = rx(&n);
                n.direct.as_mut().unwrap().inject_to_b(&bytes);
                for _ in 0..5 {
                    n.step(1);
                }
                let dropped1 = n.b.dp.endpoint().counters().dropped;
                assert_eq!(dropped1, dropped + 1, "{ctx}");
                let no_lease1 = n.b.dp.stats().data_no_lease;
                assert_eq!(no_lease1, no_lease, "{ctx}");
                let counts1 = rx(&n);
                assert_eq!(counts1, counts, "{ctx}: not counted for the tag");
                let got = n.b.dp.tun_mut().take();
                assert!(got.is_empty(), "{ctx}");
            }
            "A's HEAD at B" => {
                let v = value.list();
                let on = v[0]
                    .text()
                    .strip_prefix("delivered (on ")
                    .and_then(|r| r.strip_suffix(')'))
                    .unwrap_or_else(|| panic!("{ctx}: {v:?}"));
                assert_eq!(v[1].text(), "control", "{ctx}");
                assert_eq!(kind_of(on), "direct", "{ctx}");
                let np = non_probe(&n).len();
                // Delivered: k5-p hands the frame up to the data loop, which gives a node
                // frame to its control plane; these loops run none, so they count it as
                // `control_ignored` (a frame for no layer here) in its place.
                let frames = n.b.dp.observer().node_counts().frames;
                let ignored = n.b.dp.stats().control_ignored;
                n.a.dp
                    .observer()
                    .send(&hb, 0x10, &[0x48; 120], n.now)
                    .expect("A sends a HEAD");
                for _ in 0..10 {
                    n.step(1);
                }
                let now_np = non_probe(&n);
                assert_eq!(now_np.len(), np + 1, "{ctx}: on the direct path");
                named.push(now_np.last().unwrap().clone());
                let frames1 = n.b.dp.observer().node_counts().frames;
                let ignored1 = n.b.dp.stats().control_ignored;
                assert_eq!(
                    (frames1 - frames) + (ignored1 - ignored),
                    1,
                    "{ctx}: delivered: handed up for B's control plane"
                );
                heard.push((t, alive(&n)));
            }
            "A's probe request at B" => {
                let v = value.list();
                assert!(v[0].text().starts_with("delivered (on "), "{ctx}: {v:?}");
                assert_eq!(v[1].text(), "probe", "{ctx}");
                let to = v[2].text().strip_prefix("answered to ").expect("answered");
                assert_eq!(
                    paths[0].2, to,
                    "{ctx}: to A's address, the record's p1 remote"
                );
                // A's path manager probes on its own timer (§6): the next request.
                let asked = n.b.dp.path_stats().0.requests_answered;
                let back = n.direct.as_ref().unwrap().to_a;
                n.until(&format!("{ctx}: A's next request answered"), 30, |n| {
                    n.b.dp.path_stats().0.requests_answered > asked
                        && n.direct.as_ref().unwrap().to_a > back
                });
                for _ in 0..5 {
                    n.step(1);
                }
                heard.push((t, alive(&n)));
            }
            "B's IP packet, sent on" => {
                let kind = kind_of(value.text());
                assert_eq!(kind, "relayed", "{ctx}: the record's path for B's IP");
                let out = n.b.dp.stats().relayed_out;
                n.b.dp
                    .tun_mut()
                    .input
                    .push_back(pn_packet(false, t as u16, 0x42));
                for _ in 0..10 {
                    n.step(1);
                }
                assert!(n.b.dp.stats().relayed_out > out, "{ctx}: relayed");
                sent_b = Some((t, value.text().into()));
            }
            "at A" => {
                let (sent_at, path) = sent_b.clone().expect("B's packet first");
                let on = value
                    .text()
                    .strip_prefix("delivered (on ")
                    .and_then(|r| r.strip_suffix(')'))
                    .unwrap_or_else(|| panic!("{ctx}: {value:?}"));
                assert_eq!(on, path, "{ctx}");
                assert_eq!(
                    n.a.dp.tun_mut().take().len(),
                    1,
                    "{ctx}: delivered to A's TUN"
                );
                tun_a.push((sent_at, "B".into(), kind_of(on), on.into()));
            }
            w if w.starts_with("B's REPORT for A's tag of the direct path") => {
                let f = value.list();
                // The reference's tag is its generator's; the tag here is A's.
                let report = k5net_path::wire::Report::parse(
                    &run.get(&format!(
                        "{} ms: the REPORT (bytes)",
                        key.split(" ms").next().unwrap()
                    ))
                    .bytes(),
                )
                .expect("the record's REPORT parses");
                assert_eq!(report.records.len(), 1, "{ctx}");
                let r = &report.records[0];
                assert_eq!(
                    (json::hex(&r.tag), r.rx_packets, r.rx_bytes),
                    (f[0].text().to_string(), f[1].number(), f[2].number()),
                    "{ctx}: the record's REPORT bytes say its tuple"
                );
                // The record's rx_packets are the non-probe packets A sent on the direct
                // path from the start, which its "at A" member counts the same (2: the IP
                // packet and the HEAD); its rx_bytes are their bytes. A here also sends its
                // own REPORTs on that path, which the reference's A does not: so what B
                // counts is what A sent there that is not a probe (less what reached B from
                // another address), and the record's sends are among it.
                let (packets, bytes) = rx(&n);
                let sent: Vec<Vec<u8>> = non_probe(&n)[base.2..]
                    .iter()
                    .filter(|d| !not_on_path.contains(d))
                    .cloned()
                    .collect();
                let sent_bytes: u64 = sent.iter().map(|d| d.len() as u64).sum();
                assert_eq!(
                    (packets - base.1.0, bytes - base.1.1),
                    (sent.len() as u64, sent_bytes),
                    "{ctx}: rx_packets and rx_bytes are what A sent there"
                );
                let named_here = named.iter().filter(|d| !not_on_path.contains(d)).count();
                assert_eq!(
                    named_here as u64,
                    f[1].number(),
                    "{ctx}: the record's sends"
                );
                assert!(
                    named
                        .iter()
                        .all(|d| sent.contains(d) || not_on_path.contains(d)),
                    "{ctx}: the record's sends are among what B counted"
                );
            }
            "the REPORT (bytes)" => {}
            w if w.starts_with("at A: the record, non-probe packets A sent on the direct path") => {
                let f = value.list();
                assert_eq!(f[0].text(), "taken", "{ctx}");
                // The record's count of A's non-probe packets on the direct path is its
                // two sends (A's REPORTs aside, as above).
                assert_eq!(named.len() as u64, f[1].number(), "{ctx}: A's sends there");
                assert!(
                    matches!(f[2], json::Json::Bool(false)),
                    "{ctx}: the record has A rank nothing down"
                );
                let c = n.a.dp.path_stats().0;
                assert_eq!(
                    (c.report_refused, c.report_unknown_tag, c.report_stale),
                    (
                        base.3.report_refused,
                        base.3.report_unknown_tag,
                        base.3.report_stale
                    ),
                    "{ctx}: A took B's REPORTs"
                );
                assert!(
                    !direct_view(&n.a.dp, &hb, n.now).unwrap().demoted,
                    "{ctx}: A did not rank the direct path down"
                );
            }
            _ => panic!("{ctx}: an event this replay does not know"),
        }
    }
    let list = |key: &str| -> Vec<(u64, String, String, String)> {
        run.get(key)
            .list()
            .iter()
            .map(|e| {
                let f = e.list();
                (
                    f[0].number(),
                    f[1].text().into(),
                    f[2].text().into(),
                    f[3].text().into(),
                )
            })
            .collect()
    };
    assert_eq!(
        tun_b,
        list("IP packets at B's TUN (t, peer, kind, path)"),
        "{name}"
    );
    assert_eq!(
        tun_a,
        list("IP packets at A's TUN (t, peer, kind, path)"),
        "{name}"
    );
    let counters = run.get("B's counters");
    assert_eq!(
        n.b.dp.stats().data_no_lease - base.0,
        counters
            .get("IP on a direct path whose lease is out: dropped after it authenticated")
            .number(),
        "{name}: B's counter"
    );
    // Its ids are its own order of making them: compared as a set.
    let mut ours: Vec<(String, String)> =
        n.b.dp
            .paths_of(&ha, n.now)
            .iter()
            .map(|p| {
                (
                    if matches!(p.via, Via::Direct { .. }) {
                        "direct"
                    } else {
                        "relayed"
                    }
                    .to_string(),
                    format!("{:?}", p.state),
                )
            })
            .collect();
    let mut theirs: Vec<(String, String)> =
        paths.iter().map(|p| (p.1.clone(), p.3.clone())).collect();
    ours.sort();
    theirs.sort();
    assert_eq!(ours, theirs, "{name}: B's paths to A");
    let a_there = k5net_daemon::paths::addr_of(n.a.virt);
    assert!(
        matches!(direct_view(&n.b.dp, &ha, n.now).unwrap().via, Via::Direct { remote, .. } if remote == a_there),
        "{name}: the direct path's remote is A's address (the record's {})",
        paths[0].2
    );
    let last = run.get("B's direct path to A last heard (ms)").number();
    let at = heard
        .iter()
        .rev()
        .find(|h| h.0 == last)
        .unwrap_or_else(|| panic!("{name}: no event at {last} ms on the direct path: {heard:?}"))
        .1;
    assert_eq!(
        direct_view(&n.b.dp, &ha, n.now).unwrap().alive_at,
        Some(at),
        "{name}: last heard at the event the record's {last} ms names"
    );
}

/// One hint write a member's loop handed out: (peer, the address, or none for an erase,
/// ms).
type HintWrite = ([u8; 16], Option<k5net_path::addr::Addr>, u64);

/// The hint writes a member's loop has handed out since last asked (the key store's
/// part, `take_changed_hints`), each with the clock.
fn hint_writes(l: &mut Loop, now: u64) -> Vec<HintWrite> {
    l.take_changed_hints()
        .into_iter()
        .map(|(p, h)| (p, h.map(|h| h.addr), now))
        .collect()
}

/// Whether a member holds a pair key with `peer`.
fn pair_key_held(l: &Loop, peer: &[u8; 16]) -> bool {
    let s = l.endpoint().pair_keys(peer);
    s.is_some_and(|s| s.current.is_some())
}

/// The handshake datagrams (every K5P type but transport, 6) a forwarder has seen from
/// its A side.
fn handshakes_from_a(p: &Proxy) -> u64 {
    p.types_from_a
        .iter()
        .enumerate()
        .filter(|(t, _)| *t != 6)
        .map(|(_, c)| c)
        .sum()
}

/// A member's handshake datagrams sent (INITs, their fragments, cookie requests).
fn inits(l: &Loop) -> u64 {
    let s = l.stats();
    s.out_init + s.out_fragments + s.out_cookie_request
}

/// A net whose members hold a hint for each other: a normal session between them, on a
/// direct path Validated at A (with the hint A wrote for B), and A's hint writes so far.
fn hinted_pair(what: &str) -> (Net, Vec<HintWrite>) {
    let mut n = Net::with_direct(None, None, Some(0));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until(
        &format!("{what}: both members' sessions with the hub"),
        30,
        |n| normal(&n.a.dp, &hh) && normal(&n.b.dp, &hh),
    );
    n.a.dp.connect(&hb, n.now).unwrap();
    let mut writes = Vec::new();
    n.busy_until(
        &format!("{what}: a normal session, a direct path, and A's hint for B"),
        60,
        |n| {
            normal(&n.a.dp, &hb)
                && normal(&n.b.dp, &ha)
                && direct_view(&n.a.dp, &hb, n.now).is_some()
                && n.a.dp.hint_of(&hb, n.now).is_some()
        },
    );
    writes.extend(hint_writes(&mut n.a.dp, n.now));
    (n, writes)
}

/// The record's `ip:port` (a list `[ip, port]` or text), as the role it names: B's
/// address as A has it (the reference's 198.51.100.20:51820 is its own).
fn record_addr_is_b(j: &json::Json) -> bool {
    match j {
        json::Json::List(f) => f.len() == 2 && !f[0].text().is_empty() && f[1].number() > 0,
        json::Json::Text(t) => t.contains(':'),
        _ => false,
    }
}

/// PN53 (paths draft 20, §9): the hint is erased with the pair key at a suspension. The
/// reference's record `pn53-hint-suspension`: the member is A, the suspended peer B, the
/// hub H. A notice against B takes effect at A (B's `Admit` says suspended); a reinstate
/// ends it and A has a packet for B. The record's "no hub reachable" run has A with no
/// hub to reach when the suspension ends: here A has forgotten H by then.
#[test]
fn pn53_replays_the_reference_record() {
    let rec = paths_record("pn53-hint-suspension");
    for name in ["a hub reachable", "no hub reachable"] {
        pn53_run(name, rec.get(name));
    }
}

fn pn53_run(name: &str, run: &json::Json) {
    let (mut n, mut writes) = hinted_pair(name);
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    let b_there = k5net_daemon::paths::addr_of(n.b.virt);
    let lines: Vec<String> = run
        .get("lines")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    let line_at = |t: u64, text: &str| lines.iter().any(|l| ms_of(l) == t && l.contains(text));
    // The record's first write is the hint as it stands before the suspension.
    let first = run.get("hint writes (ms)").list()[0].number();
    assert!(line_at(first, "HINT WRITTEN"), "{name}");
    let last_b = writes.iter().rev().find(|w| w.0 == hb).copied();
    assert_eq!(
        last_b.map(|w| w.1),
        Some(Some(b_there)),
        "{name}: A's hint for B, written"
    );
    let usable = n.a.dp.hint_of(&hb, n.now).is_some();
    assert_eq!(
        usable,
        matches!(
            run.get("the hint usable just before the suspension"),
            json::Json::Bool(true)
        ),
        "{name}: the hint just before the suspension"
    );
    // The suspension: in its step, no loop turn between.
    let at = lines
        .iter()
        .find(|l| l.contains("a notice against B takes effect"))
        .map(|l| ms_of(l))
        .expect("the record's suspension");
    // At a member a notice against B is the node's `Forget` (k5-node says a peer whose
    // admit is "no" with it; `Admit` with `suspended` is a hub's door): sessions, pair
    // keys and paths erased in that step.
    let rec_b = record(&n.b, false, B_V4);
    n.a.dp.observer().forget(&hb, n.now);
    let key = pair_key_held(&n.a.dp, &hb);
    assert_eq!(
        key,
        matches!(
            run.get("the pair key at the end of the suspension's step"),
            json::Json::Bool(true)
        ),
        "{name}: the pair key at the end of the suspension's step"
    );
    let hint = n.a.dp.hint_of(&hb, n.now);
    assert_eq!(
        hint.is_some(),
        !matches!(
            run.get("the hint after the suspension's step"),
            json::Json::Null
        ),
        "{name}: the hint after the suspension's step: {hint:?}"
    );
    // The record's erase: the key store's part goes with the peer at its `Forget`
    // (`KeyFileHook::forget`: its pair keys and its hint), so the loop hands it no
    // write for B in that step.
    let erased = hint_writes(&mut n.a.dp, n.now);
    assert!(
        line_at(at, "HINT ERASED"),
        "{name}: the record erases it in that step"
    );
    assert!(
        erased.iter().all(|w| w.0 != hb),
        "{name}: no hint written for B in that step: {erased:?}"
    );
    writes.extend(erased);
    let erase_at = writes.len();
    for _ in 0..200 {
        n.step(1);
    }
    writes.extend(hint_writes(&mut n.a.dp, n.now));
    // The reinstate, and a packet for B.
    let to: Vec<String> = run
        .get("the INIT after the reinstate goes to")
        .list()
        .iter()
        .map(|v| v.text().to_string())
        .collect();
    if to.is_empty() {
        // No hub to reach: A has forgotten the hub.
        n.a.dp.observer().forget(&hh, n.now);
        for _ in 0..20 {
            n.step(1);
        }
    }
    let direct0 = handshakes_from_a(n.direct.as_ref().unwrap());
    let inits0 = inits(&n.a.dp);
    let nowhere0 = n.a.dp.stats().send_failed_handshake;
    let relayed0 = n.h.dp.observer().relay_counts();
    n.a.dp.observer().admit(&hb, &rec_b, false, BOTH, n.now);
    n.a.dp.tun_mut().input.push_back(pn_packet(true, 1, 0x53));
    for _ in 0..50 {
        n.step(1);
    }
    let direct1 = handshakes_from_a(n.direct.as_ref().unwrap());
    assert_eq!(direct1, direct0, "{name}: nothing to B's old address");
    let inits1 = inits(&n.a.dp);
    let relayed1 = n.h.dp.observer().relay_counts();
    if to.is_empty() {
        // "Anywhere" is on the wire: A's endpoint may make an INIT for B, and with no
        // target for it (no hint, no hub) the loop sends it nowhere, counted as a
        // handshake datagram it could not send.
        let nowhere1 = n.a.dp.stats().send_failed_handshake;
        assert_eq!(
            inits1 - inits0,
            nowhere1 - nowhere0,
            "{name}: no INIT anywhere: each one made was sent nowhere"
        );
    } else {
        assert_eq!(to, ["relayed via H"], "{name}");
        assert!(inits1 > inits0, "{name}: A's INIT");
        assert_ne!(
            format!("{relayed1:?}"),
            format!("{relayed0:?}"),
            "{name}: the hub relayed it"
        );
        n.busy_until(
            &format!("{name}: the normal session after it, and a direct path Validated on it"),
            60,
            |n| {
                normal(&n.a.dp, &hb)
                    && normal(&n.b.dp, &ha)
                    && direct_view(&n.a.dp, &hb, n.now).is_some()
            },
        );
    }
    writes.extend(hint_writes(&mut n.a.dp, n.now));
    // The writes: the record's after the first are the ones after the reinstate.
    let rec_writes: Vec<u64> = run
        .get("hint writes (ms)")
        .list()
        .iter()
        .map(json::Json::number)
        .collect();
    let since = writes[erase_at..]
        .iter()
        .filter(|w| w.0 == hb && w.1.is_some())
        .count();
    assert_eq!(
        since,
        rec_writes.len() - 1,
        "{name}: hint writes after the record's first, all after the suspension: {writes:?}"
    );
    for t in &rec_writes[1..] {
        assert!(line_at(*t, "HINT WRITTEN"), "{name}: {t}");
    }
    let end = n.a.dp.hint_of(&hb, n.now).map(|h| h.0.addr);
    let want = run.get("the hint at the run's end");
    if matches!(want, json::Json::Null) {
        assert_eq!(end, None, "{name}: the hint at the run's end");
    } else {
        assert!(record_addr_is_b(want), "{name}");
        assert_eq!(
            end,
            Some(b_there),
            "{name}: the hint at the run's end is B's address"
        );
    }
}

/// PN54 (paths draft 22, §9; K5P draft 75, N79): a machine suspended itself erases the
/// pair keys of its peers that are not hubs, and their hints go with them; a hub's are
/// kept. The reference's record `pn54-hint-own-suspension`: M is A, the member P is B, the
/// hub H is H.
#[test]
fn pn54_replays_the_reference_record() {
    let rec = paths_record("pn54-hint-own-suspension");
    let run = rec.get("the run");
    let (mut n, mut writes) = hinted_pair("PN54");
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    let b_there = k5net_daemon::paths::addr_of(n.b.virt);
    // A's hint for the hub: written when its path to the hub was Validated.
    let h_hint = n.a.dp.hint_of(&hh, n.now).map(|h| h.0.addr);
    assert!(h_hint.is_some(), "A holds a hint for the hub");
    let after = run.get("after the step the suspension is in force at M (300,000 ms)");
    // As the node says it: `Suspended(true)`, and its answer for every member that is no
    // hub becomes "no", a `Forget` (k5-node, control §6.4); hubs stay. In one step.
    let rec_b = record(&n.b, false, B_V4);
    {
        let mut oa = n.a.dp.observer();
        oa.suspended(true, n.now);
        oa.forget(&hb, n.now);
    }
    let keys = after.get("pair keys (P, H)").list();
    let held_b = pair_key_held(&n.a.dp, &hb);
    let held_h = pair_key_held(&n.a.dp, &hh);
    assert_eq!(
        (held_b, held_h),
        (
            matches!(keys[0], json::Json::Bool(true)),
            matches!(keys[1], json::Json::Bool(true))
        ),
        "PN54: the pair keys (P, H) after the step"
    );
    let hint_b = n.a.dp.hint_of(&hb, n.now).map(|h| h.0.addr);
    assert_eq!(
        hint_b.is_some(),
        !matches!(after.get("hint for P"), json::Json::Null),
        "PN54: the hint for P after the step"
    );
    let hint_h = n.a.dp.hint_of(&hh, n.now).map(|h| h.0.addr);
    assert!(
        !matches!(after.get("hint for H"), json::Json::Null),
        "the record keeps H's"
    );
    // M's sessions with H after the step: the record's one normal session, kept (behind
    // the door, K5P §2).
    let with_h = kinds(&n.a.dp, &hh);
    assert_eq!(
        with_h.len(),
        after.get("M's sessions with H").list().len(),
        "PN54: M's sessions with H after the step: {with_h:?}"
    );
    let h_session = with_h[0].1;
    // The record's H address (198.18.0.10:5000) is its own; here, the hub's as A has it.
    assert_eq!(hint_h, h_hint, "PN54: the hint for H kept, as it was");
    // P's hint goes with P at its `Forget` (the key store's `forget`): no write for P.
    let step = hint_writes(&mut n.a.dp, n.now);
    writes.extend(step.iter().copied());
    let suspended_at = writes.len();
    assert!(
        step.iter().all(|w| w.0 != hb),
        "PN54: nothing written for P in that step: {step:?}"
    );
    assert!(
        step.iter().all(|w| w.0 != hh),
        "PN54: nothing told for H in that step: {step:?}"
    );
    for _ in 0..200 {
        n.step(1);
    }
    writes.extend(hint_writes(&mut n.a.dp, n.now));
    // The reinstate at M, and a packet for P.
    let direct0 = handshakes_from_a(n.direct.as_ref().unwrap());
    let inits0 = inits(&n.a.dp);
    let relayed0 = n.h.dp.observer().relay_counts();
    // The node's order at the end (k5-node `refresh`): `Suspended(false)` first, then the
    // members that are no hubs come back (`Admit`).
    {
        let mut oa = n.a.dp.observer();
        oa.suspended(false, n.now);
        oa.admit(&hb, &rec_b, false, BOTH, n.now);
    }
    // At the reinstate, in its step: every session M held with H is erased (K5P §9.3
    // L669), and with the last normal one H's pair table, so H's hint is written again
    // (paths §9 L284): the record's write at 360,000 ms.
    let erased = run
        .get("at the reinstate (360,000 ms): M's sessions with H erased")
        .list()
        .len();
    let still: Vec<u32> = kinds(&n.a.dp, &hh).iter().map(|k| k.1).collect();
    assert!(
        erased == 1 && !still.contains(&h_session),
        "PN54: M's session with H erased at the reinstate: {still:?}"
    );
    let at_reinstate = hint_writes(&mut n.a.dp, n.now);
    assert_eq!(
        at_reinstate
            .iter()
            .filter(|w| w.0 == hh)
            .map(|w| w.1)
            .collect::<Vec<_>>(),
        vec![h_hint],
        "PN54: H's hint written again in the reinstate's step, the same address"
    );
    writes.extend(at_reinstate);
    let reinstate_end = writes.len();
    n.a.dp.tun_mut().input.push_back(pn_packet(true, 1, 0x54));
    for _ in 0..50 {
        n.step(1);
    }
    let to: Vec<String> = run
        .get("M's INIT to P after the reinstate goes to")
        .list()
        .iter()
        .map(|v| v.text().to_string())
        .collect();
    assert_eq!(to, ["relayed via H"], "PN54");
    let direct1 = handshakes_from_a(n.direct.as_ref().unwrap());
    assert_eq!(direct1, direct0, "PN54: nothing to P's old address");
    let inits1 = inits(&n.a.dp);
    assert!(inits1 > inits0, "PN54: M's INIT to P");
    let relayed1 = n.h.dp.observer().relay_counts();
    assert_ne!(
        format!("{relayed1:?}"),
        format!("{relayed0:?}"),
        "PN54: the hub relayed it"
    );
    n.busy_until(
        "PN54: the normal session after it, and a direct path Validated on it",
        60,
        |n| {
            normal(&n.a.dp, &hb)
                && normal(&n.b.dp, &ha)
                && direct_view(&n.a.dp, &hb, n.now).is_some()
        },
    );
    writes.extend(hint_writes(&mut n.a.dp, n.now));
    let count = |key: &str| run.get(key).list().len();
    let b_written = writes.iter().filter(|w| w.0 == hb && w.1.is_some()).count();
    let h_written = writes.iter().filter(|w| w.0 == hh && w.1.is_some()).count();
    // The record's first write for each is the one before the suspension.
    assert!(b_written >= 1 && h_written >= 1, "PN54: {writes:?}");
    let b_before = writes[..suspended_at]
        .iter()
        .filter(|w| w.0 == hb && w.1.is_some())
        .count();
    assert_eq!(
        b_written - b_before,
        count("hint writes for P (ms)") - 1,
        "PN54: P's hint written again after the reinstate: {writes:?}"
    );
    let h_before = writes[..suspended_at]
        .iter()
        .filter(|w| w.0 == hh && w.1.is_some())
        .count();
    // H's: the record's first write, then the one at the reinstate ([0, 360000]), up to
    // the end of the reinstate's step. The record does not follow M's new handshake with
    // H (its readings), and the loop writes H's hint again when the direct path to H is
    // Validated on that new session: the same address, beyond the record. P's: the first,
    // then the one on the new direct path ([0, 362000]), none at 300,000.
    let h_upto = writes[..reinstate_end]
        .iter()
        .filter(|w| w.0 == hh && w.1.is_some())
        .count();
    assert_eq!(
        h_upto - h_before,
        count("hint writes for H (ms)") - 1,
        "PN54: H's hint written again at the reinstate: {writes:?}"
    );
    assert!(
        writes[reinstate_end..]
            .iter()
            .filter(|w| w.0 == hh)
            .all(|w| w.1 == h_hint),
        "PN54: any later write for H is its same address: {writes:?}"
    );
    let h_end = n.a.dp.hint_of(&hh, n.now).map(|h| h.0.addr);
    assert_eq!(
        h_end, h_hint,
        "PN54: H's hint unchanged across the reinstate"
    );
    assert!(
        !matches!(run.get("the hint for H at the end"), json::Json::Null),
        "the record's hint for H at the end"
    );
    // "M's sessions with H at the end": none of those it held before the reinstate (the
    // record does not follow M's new handshake with H; the loop does).
    let left: Vec<u32> = kinds(&n.a.dp, &hh).iter().map(|k| k.1).collect();
    assert_eq!(
        left.iter().filter(|i| **i == h_session).count(),
        run.get("M's sessions with H at the end").list().len(),
        "PN54: none of M's old sessions with H at the end: {left:?}"
    );
    let end = n.a.dp.hint_of(&hb, n.now).map(|h| h.0.addr);
    assert_eq!(
        end,
        Some(b_there),
        "PN54: P's hint at the end is P's address"
    );
    let erased_at_suspension = run.get("lines for P").list().iter().any(|l| {
        let l = l.text();
        l.contains("HINT ERASED") && ms_of(l) == 300_000
    });
    assert!(
        erased_at_suspension,
        "the record erases P's hint in the suspension's step"
    );
}

/// PN52 (paths drafts 19, 21 and 23, §1): a control-only session becomes normal. The
/// reference's record `pn52-promotion`, run (a) through the loops: B (the record's B) has
/// had a normal session with A and keeps a pair key and a hint for A; it restarts with
/// both of its leases for A out (its key file's pair key and hint given with the
/// `Admit`), so it holds no session with A, and starts a handshake (its INIT to the
/// hint, there being no relayed path while both leases are out): a control-only
/// session, whose limited table holds the direct path P to the address A's RESP came
/// from (§1 cause 3; k5-p's `Event::Established { resp_from }`), Validated by a
/// token round trip when a control frame waits for it (§3). Then
/// B's leases return: the same session is normal (K5P draft 80), and its limited table is
/// taken into the pair table. The runs (b) to (d) are the path manager's own
/// (`k5-net-path`'s `tests/promotion.rs`, on the same record): a pair table in Probing
/// from an older session, or a restricted session's or a door's table, are states of
/// one path manager these loops don't make on demand.
#[test]
fn pn52a_replays_the_reference_record() {
    let rec = paths_record("pn52-promotion");
    let run = rec.get("(a) as stated");
    let mut n = Net::with_refresher(Refresher::B, Some(0));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    let rec_a = record(&n.a, false, A_V4);
    n.until("PN52: both members' sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh) && normal(&n.b.dp, &hh)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy_until(
        "PN52: a normal session between the members, and B's hint for A",
        60,
        |n| normal(&n.a.dp, &hb) && normal(&n.b.dp, &ha) && n.b.dp.hint_of(&ha, n.now).is_some(),
    );
    let a_there = k5net_daemon::paths::addr_of(n.a.virt);
    // "B holds a session with A and no normal one; both of B's leases for A are out":
    // B as after a restart with both leases out, its pair key and its hint for A kept
    // (the key file's, given with the `Admit`), so it holds no session with A at all.
    for (peer, k) in n.b.dp.take_changed_keys() {
        n.b.key.set_pair(peer, k);
    }
    let hint = n.b.dp.hint_of(&ha, n.now);
    let kept = stored_of(&RustCrypto, &n.b.key, &ha);
    let out = Lease {
        direct: false,
        relayed: false,
    };
    {
        let mut ob = n.b.dp.observer();
        ob.forget(&ha, n.now);
        assert!(ob.node_admit_hinted(&ha, &rec_a, false, out, kept, hint, n.now));
    }
    for _ in 0..20 {
        n.step(1);
    }
    let _ = hint_writes(&mut n.b.dp, n.now);
    let t0 = n.now;
    let limited_p = |n: &Net| {
        n.b.dp.paths_of(&ha, n.now).into_iter().find(|p| {
            matches!(p.table, Table::Limited(_))
                && matches!(p.via, Via::Direct { remote, .. } if remote == a_there)
                && p.state == State::Validated
        })
    };
    loop {
        let has = limited_p(&n).is_some();
        let normal_b = normal(&n.b.dp, &ha);
        if has && !normal_b {
            break;
        }
        assert!(
            n.now < t0 + 30_000,
            "PN52: no control-only session at B with P Validated in its table: B's sessions \
             {:?}, B's paths {:?}",
            kinds(&n.b.dp, &ha),
            n.b.dp.paths_of(&ha, n.now)
        );
        // B's handshake (the node's `Handshake`, K5P's ordinary start), and a control
        // frame for A waiting on the session, which the limited table probes for (§3).
        if kinds(&n.b.dp, &ha).is_empty() {
            let _ = n.b.dp.connect_by_hand(&ha, n.now);
        } else {
            let _ = n.b.dp.observer().send(&ha, 0x10, &[0x52; 64], n.now);
        }
        for _ in 0..20 {
            n.step(1);
        }
    }
    let before = limited_p(&n).unwrap();
    // "P's tag in the limited table".
    assert_eq!(
        before.tag.is_some(),
        !matches!(run.get("P's tag in the limited table"), json::Json::Null),
        "PN52 (a): P's tag in the limited table"
    );
    let all_before = n.b.dp.paths_of(&ha, n.now);
    assert!(
        all_before.iter().all(|p| !matches!(p.via, Via::Relayed(_))),
        "PN52 (a): B holds no relayed path to A while both leases are out: {all_before:?}"
    );
    let advertised0 = n.b.dp.path_manager().advertised(&ha, Table::Pair);
    let probes0 = n.b.dp.stats().probes_out;
    // The session's change: B's leases return.
    n.b.dp.observer().admit(&ha, &rec_a, false, BOTH, n.now);
    let instant = run.get("at the instant");
    let paths_now = n.b.dp.paths_of(&ha, n.now);
    let want: Vec<&json::Json> = instant.get("paths").list().iter().collect();
    assert_eq!(
        paths_now.len(),
        want.len(),
        "PN52 (a): the paths at the instant: {paths_now:?}"
    );
    for (ours, theirs) in paths_now.iter().zip(&want) {
        let f = theirs.list();
        // (id, table, kind, remote, state, srtt, tag): the id is the record's own; its
        // remote is A's address as B has it; its 20 ms is the round trip the limited
        // table measured, carried with the path.
        assert_eq!(f[1].text(), "pair", "PN52 (a)");
        assert_eq!(ours.table, Table::Pair, "PN52 (a): in the pair table");
        assert_eq!(f[2].text(), "direct", "PN52 (a)");
        assert!(
            matches!(ours.via, Via::Direct { remote, .. } if remote == a_there),
            "PN52 (a): the direct path to A's address (the record's {})",
            f[3].text()
        );
        assert_eq!(
            format!("{:?}", ours.state),
            f[4].text(),
            "PN52 (a): its state"
        );
        assert_eq!(
            ours.srtt_ms, before.srtt_ms,
            "PN52 (a): the round trip carried"
        );
        assert_eq!(
            ours.tag.is_some(),
            !matches!(f[6], json::Json::Null),
            "PN52 (a): no tag (draft 21)"
        );
    }
    let probes1 = n.b.dp.stats().probes_out;
    assert_eq!(
        (probes1 - probes0) as usize,
        instant.get("probes sent by the move").list().len(),
        "PN52 (a): probes sent by the move"
    );
    let hints_now = hint_writes(&mut n.b.dp, n.now);
    assert_eq!(
        hints_now.iter().filter(|w| w.0 == ha).count(),
        instant.get("hint writes so far").list().len(),
        "PN52 (a): hint writes so far: {hints_now:?}"
    );
    let lists = instant.get("lists sent").list();
    let advertised1 = n.b.dp.path_manager().advertised(&ha, Table::Pair);
    assert_eq!(lists.len(), 1, "the record's one list");
    assert_eq!(lists[0].list()[1].text(), "A", "PN52 (a)");
    assert!(
        advertised0.is_none() && advertised1.is_some(),
        "PN52 (a): B sent A its list at the promotion: before {advertised0:?}, after \
         {advertised1:?}"
    );
    // "an IP packet for A at that instant goes on" P, the one path.
    let on = instant
        .get("an IP packet for A at that instant goes on")
        .text();
    assert_eq!(on, want[0].list()[0].text(), "PN52 (a)");
    let relayed0 = n.b.dp.stats().relayed_out;
    n.b.dp.tun_mut().input.push_back(pn_packet(false, 1, 0x52));
    for _ in 0..10 {
        n.step(1);
    }
    let got = n.a.dp.tun_mut().take();
    assert_eq!(got.len(), 1, "PN52 (a): the IP packet reaches A");
    let relayed1 = n.b.dp.stats().relayed_out;
    assert_eq!(relayed1, relayed0, "PN52 (a): on P, not relayed");
    // P's next request carries no tag; the response gives P its tag, a request with it
    // follows at once, and the hint is written then. (What a request carries is sealed;
    // the record's zeros are P's having no tag until that response, and its tag value
    // is its generator's.)
    let requests = run
        .get("requests on P after the move (t, tag carried)")
        .list();
    assert_eq!(requests.len(), 2, "the record's two requests");
    assert_eq!(
        requests[0].list()[1].text(),
        "00000000",
        "the first carries no tag"
    );
    let tag_after = run.get("P's tag after its next accepted response").text();
    assert_eq!(
        requests[1].list()[1].text(),
        tag_after,
        "the second carries it"
    );
    let p_id = paths_now[0].id;
    let p_view = |n: &Net| {
        n.b.dp
            .paths_of(&ha, n.now)
            .into_iter()
            .find(|p| p.id == p_id)
    };
    let t1 = n.now;
    let mut writes = Vec::new();
    while p_view(&n).and_then(|p| p.tag).is_none() {
        assert!(
            n.now < t1 + 20_000,
            "PN52 (a): P never got its tag: {:?}",
            p_view(&n)
        );
        n.step(1);
        writes.extend(hint_writes(&mut n.b.dp, n.now));
    }
    let tagged_at = n.now;
    // "A request with that tag follows at once": its receiver, A, learns P's tag from it
    // (§7.2: a request names the sender's tag), within 20 ms of the tag (the record's
    // answer and second request are both at 15,020).
    let tag = p_view(&n).unwrap().tag.unwrap();
    let mut named_at = None;
    for _ in 0..20 {
        if n.a.dp.path_manager().tag_counts(&hb, tag).is_some() {
            named_at = Some(n.now);
            break;
        }
        n.step(1);
        writes.extend(hint_writes(&mut n.b.dp, n.now));
    }
    assert!(
        named_at.is_some(),
        "PN52 (a): a request with the tag at once (within 20 ms of {tagged_at})"
    );
    for _ in 0..20 {
        n.step(1);
    }
    writes.extend(hint_writes(&mut n.b.dp, n.now));
    let want_hints = run
        .get("hint writes after P's next answered request")
        .list();
    let ours: Vec<_> = writes.iter().filter(|w| w.0 == ha).collect();
    assert_eq!(
        ours.len(),
        want_hints.len(),
        "PN52 (a): the hint, written then: {writes:?}"
    );
    for (w, h) in ours.iter().zip(want_hints) {
        assert_eq!(h.list()[1].text(), "A", "PN52 (a)");
        assert_eq!(
            w.1,
            Some(a_there),
            "PN52 (a): P's address (the record's {})",
            h.list()[2].text()
        );
        assert!(w.2 >= tagged_at, "PN52 (a): at P's next answered request");
    }
    let moved = run
        .get("log")
        .list()
        .iter()
        .any(|l| l.text().contains("MOVE p1 into the pair table Validated"));
    assert!(moved, "the record's move");
}

/// Relay §6 and EB3: a hub's link, served by sending peer in turn. The hub's link is
/// 8 Mbit/s (a million bytes a second), its sets' buckets far above it. A sends B twelve
/// packets a millisecond, about twice the link; B sends A one every 2 ms, a small part of
/// it. Over 600 ms the link carries what it can: B's packets all reach A (B's turn comes
/// whatever A queues, and the queue's bound drops from A, which has the most queued), and
/// A gets the rest of the link and no more. Then the counters: queued, sent from the
/// queue, dropped by the bound.
#[test]
fn eb3_a_sender_over_the_hubs_link_takes_no_more_than_its_turn() {
    let relay = k5net_relay::hub::Config {
        link_rate: 8_000_000,
        rate: 1_000_000_000,
        depth: 1 << 26,
        ..k5net_relay::hub::Config::default()
    };
    let mut n = Net::of(
        machine_relay(true, 10, None, relay),
        machine(false, 1, None),
        machine(false, 2, None),
        None,
        None,
    );
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.until("a relayed session between the members", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
    });
    n.a.dp.tun_mut().take();
    n.b.dp.tun_mut().take();
    let (fa, fb) = (
        Flow::new(false, false, true),
        Flow::new(false, false, false),
    );
    let (mut sent_a, mut sent_b, mut got_b, mut got_a) = (0u32, 0u32, 0usize, 0usize);
    for ms in 0..600u32 {
        for i in 0..12u32 {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&fa.packet((ms * 12 + i) as u16, 0, 0, &[0xA5; 100], false));
            n.a.dp.tun_mut().input.push_back(r);
            sent_a += 1;
        }
        if ms % 2 == 0 {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&fb.packet(ms as u16, 0, 0, &[0xB5; 100], false));
            n.b.dp.tun_mut().input.push_back(r);
            sent_b += 1;
        }
        n.step(1);
        got_b += n.b.dp.tun_mut().take().len();
        got_a += n.a.dp.tun_mut().take().len();
    }
    for _ in 0..50 {
        n.step(1);
        got_b += n.b.dp.tun_mut().take().len();
        got_a += n.a.dp.tun_mut().take().len();
    }
    let c =
        n.h.dp
            .observer()
            .relay_hub_view()
            .expect("a hub")
            .loop_counts;
    eprintln!(
        "EB3 A sent {sent_a}, B got {got_b}; B sent {sent_b}, A got {got_a}; link queued {}, sent {}, dropped {}",
        c.link_queued, c.link_sent, c.link_dropped
    );
    assert_eq!(got_a, sent_b as usize, "every one of B's packets reached A");
    assert!(
        got_b * 10 < sent_a as usize * 7,
        "A, at twice the link, got no more than the link: {got_b} of {sent_a}"
    );
    assert!(
        got_b * 10 > sent_a as usize * 3,
        "A got the rest of the link: {got_b} of {sent_a}"
    );
    assert!(
        c.link_queued > 0 && c.link_sent > 0 && c.link_dropped > 0,
        "{c:?}"
    );
}

/// Relay §6, draft 23: a hub's link is never shorter than one datagram of the largest size
/// it forwards. Every path may be confirmed up to 8,944 bytes, so the hub's figure for the
/// pair is 4,000 (§5: the largest listed size at most 8,944 − 10) and its envelopes are
/// 4,010 bytes. The hub's link is 8 Mbit/s: 1 ms of it is 1,000 bytes, and the floor's
/// queue 1,536. The members' own probes of 4,010 bytes cross the link, so the relayed path
/// reaches 4,000; a full-size packet crosses whole; and three at once with the link busy
/// after the first: one goes at once and one waits its turn in the queue and then goes.
#[test]
fn a_jumbo_relayed_datagram_crosses_a_slow_link() {
    let relay = k5net_relay::hub::Config {
        link_rate: 8_000_000,
        rate: 1_000_000_000,
        depth: 1 << 26,
        ..k5net_relay::hub::Config::default()
    };
    let mut n = Net::of(
        machine_relay(true, 10, Some(8944), relay),
        machine(false, 1, Some(8944)),
        machine(false, 2, Some(8944)),
        None,
        None,
    );
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.until("the hub's sizes: 8944 toward each member", 30, |n| {
        size_of(&n.h.dp, &ha, false, n.now) == Some(8944)
            && size_of(&n.h.dp, &hb, false, n.now) == Some(8944)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy_until("a relayed path of size 4000, both ways", 60, |n| {
        relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
            && figures(n) == (Some(4000), Some(4000))
            && size_of(&n.a.dp, &hb, true, n.now) == Some(4000)
            && size_of(&n.b.dp, &ha, true, n.now) == Some(4000)
    });
    eprintln!("JUMBO relayed path at 4000 at {} ms", n.now);

    // A full-size packet: 4,000 − 32 bytes inside, a 4,010-byte envelope on each leg.
    assert_eq!(n.a.dp.inner_max(&hb), Some(3968));
    let (sent, got) = n.send_one(3968, 0xC1);
    assert_eq!(got, vec![sent], "the full-size packet, whole");

    // Three at once: the link has room for one, the queue holds one more.
    let before =
        n.h.dp
            .observer()
            .relay_hub_view()
            .expect("a hub")
            .loop_counts;
    let f = Flow::new(false, false, true);
    let mut sent = Vec::new();
    for i in 0..3u16 {
        let pkt = f.packet(100 + i, 0, 0, &vec![0xD0 ^ i as u8; 3968 - 28], false);
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&pkt);
        n.a.dp.tun_mut().input.push_back(r);
        sent.push(pkt);
    }
    for _ in 0..30 {
        n.step(1);
    }
    let got = n.b.dp.tun_mut().take();
    let after =
        n.h.dp
            .observer()
            .relay_hub_view()
            .expect("a hub")
            .loop_counts;
    eprintln!(
        "JUMBO three at once: B got {}; link queued {}, sent {}, dropped {}",
        got.len(),
        after.link_queued - before.link_queued,
        after.link_sent - before.link_sent,
        after.link_dropped - before.link_dropped
    );
    assert!(
        after.link_queued > before.link_queued && after.link_sent > before.link_sent,
        "a 4,010-byte datagram waited in the queue and was sent from it: {after:?}"
    );
    assert!(
        got.len() >= 2,
        "one at once and one from the queue: {}",
        got.len()
    );
    assert!(got.iter().all(|g| sent.contains(g)), "whole");
}

/// Paths §9 ("an initiator sends its INIT on a relayed path"), the roaming case: two
/// members with a normal session on a direct path, each holding a fresh hint for the
/// other. Then one moves to another network behind another NAT: the direct path is gone
/// for good, and only the hub can carry the pair. Meanwhile nothing relayed reaches
/// either member until their sessions have lapsed (as on the live network, where the pair
/// had no relayed set when the direct path died). Then the hub carries again: the next
/// session must be made through it within 30 s, though both hints are less than 10
/// minutes old. (Before, a fresh hint went first even with no path to it: every attempt
/// for 10 minutes went to the address the member had left, and none through the hub.)
#[test]
fn a_pair_whose_direct_path_is_lost_makes_its_next_session_through_the_hub() {
    let mut n = Net::with_direct(None, Some((0, 0)), Some(0));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh) && normal(&n.b.dp, &hh)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy_until(
        "a normal session on a direct path, and A's hint for B",
        60,
        |n| {
            normal(&n.a.dp, &hb)
                && normal(&n.b.dp, &ha)
                && direct_view(&n.a.dp, &hb, n.now).is_some()
                && n.a.dp.hint_of(&hb, n.now).is_some()
        },
    );
    // B moves: the direct path is gone, and nothing relayed reaches either member.
    n.direct.as_mut().unwrap().cut = true;
    let relaying = |n: &mut Net, on: bool| {
        let (la, lb) = n.legs.as_mut().unwrap();
        la.drop_relayed_to_b = !on;
        lb.drop_relayed_to_b = !on;
    };
    relaying(&mut n, false);
    let none = |l: &Loop, p: &[u8; 16]| l.endpoint().session(p, Slot::Current).is_none();
    n.busy = true;
    let until = n.now + 400_000;
    while !(none(&n.a.dp, &hb) && none(&n.b.dp, &ha)) {
        assert!(n.now < until, "the members' sessions never lapsed");
        n.step(10);
    }
    n.busy = false;
    let age = n.a.dp.hint_of(&hb, n.now).map(|h| h.1);
    assert!(
        age.is_some_and(|a| a < 600_000),
        "A's hint for B is still fresh: {age:?}"
    );
    eprintln!("ROAM sessions lapsed at {} ms", n.now);
    // Only the hub can carry the pair now.
    relaying(&mut n, true);
    n.busy_until(
        "a session between the members again, through the hub, within 30 s",
        30,
        |n| normal(&n.a.dp, &hb) && normal(&n.b.dp, &ha),
    );
    n.busy_until("A's relayed path to B, Validated", 10, |n| {
        relayed_view(&n.a.dp, &hb, n.now).is_some()
    });
    assert!(direct_view(&n.a.dp, &hb, n.now).is_none());
}

/// Relay §5 and K5P §4.8, the roaming case's second half: every relayed handshake
/// target is marked small, whatever the size confirmed for it. The hub's legs are
/// confirmed large before the pair's set is granted, so the relayed path starts at 1408
/// and the pair's first handshake goes whole. Then B's leg shrinks to 1232 (B moved to a
/// hotspot) and the path's probes bring it there. A new handshake must go as a cookie
/// request and fragments, a full-size (ML-KEM) INIT never whole: a normal session through
/// the hub at once, well before K5P's first resend at 1 s. (Before, a relayed path noted
/// at 1408 or more kept its whole INITs, 1410 bytes in an envelope: the live hub dropped
/// 56 as too long and no session came.)
#[test]
fn a_relayed_handshake_is_always_fragmented_so_a_shrunk_leg_still_gets_a_session() {
    let mut n = Net::build(Some(8944), Some((1460, 0)));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.until("the hub's sizes: 1440 toward A, 8944 toward B", 30, |n| {
        size_of(&n.h.dp, &ha, false, n.now) == Some(1440)
            && size_of(&n.h.dp, &hb, false, n.now) == Some(8944)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy_until("a relayed session on a path of 1408, both ways", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && size_of(&n.a.dp, &hb, true, n.now) == Some(1408)
            && size_of(&n.b.dp, &ha, true, n.now) == Some(1408)
    });
    // B moves to a leg of 1232 (1252-byte datagrams); the path's probes find it.
    n.legs.as_mut().unwrap().1.max_len = 1252;
    n.busy_until("A's relayed path at 1232", 60, |n| {
        size_of(&n.a.dp, &hb, true, n.now) == Some(1232)
    });
    let old = n.a.dp.endpoint().session(&hb, Slot::Current).map(|s| s.0);
    let (a0, leg0) = (n.a.dp.stats(), n.legs.as_ref().unwrap().1.too_long);
    n.a.dp.connect_by_hand(&hb, n.now).unwrap();
    let started = n.now;
    n.busy_until("a new session at A, or 800 ms", 1, |n| {
        n.a.dp
            .endpoint()
            .session(&hb, Slot::Current)
            .is_some_and(|s| Some(s.0) != old && s.1 == Kind::Normal)
            || n.now >= started + 800
    });
    let a1 = n.a.dp.stats();
    eprintln!(
        "SMALL A sent: whole INIT {} cookie request {} fragments {}; B's leg too long {}",
        a1.out_init - a0.out_init,
        a1.out_cookie_request - a0.out_cookie_request,
        a1.out_fragments - a0.out_fragments,
        n.legs.as_ref().unwrap().1.too_long - leg0
    );
    let new = n.a.dp.endpoint().session(&hb, Slot::Current).map(|s| s.0);
    assert!(
        new != old && n.now < started + 800,
        "no new session through the hub within 800 ms of the handshake's start"
    );
    assert_eq!(a1.out_init, a0.out_init, "no whole INIT on a relayed path");
}

/// Paths §1 cause 4 and relay §4 (a peer's step 1), the hotspot case: a hub that listens
/// on an address its roster record does not name (IPv6, its record IPv4 only) validates
/// a member's path from there, prefers it, and forwards the member's envelopes from
/// there. Here A reaches the hub at its roster address, and what the hub sends A on its
/// preferred path comes through a forwarder A sees as another of the hub's addresses,
/// `alt` (the hub's IP at another port: the address check of Paths §2 reads the IP,
/// relay §4's source check the whole address). The hub's
/// request from `alt` gives A a path there, A's own probe validates it, and from then A
/// takes the hub's envelopes from `alt`: the members make a session through the hub.
/// (Before, A answered the hub's requests from `alt` and dropped every envelope from
/// there as not from a hub: no relayed session ever came.)
#[test]
fn a_hub_that_forwards_from_an_address_its_roster_record_does_not_name_is_heard() {
    let mut n = Net::build(None, Some((0, 0)));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    let (rh, vh, ra, va, vb) = (n.h.real, n.h.virt, n.a.real, n.a.virt, n.b.virt);
    let alt = SocketAddr::new(vh.ip(), 40010);
    let nat: SocketAddr = "198.18.7.20:40020".parse().unwrap();
    let (la, lb) = {
        let (x, y) = n.legs.as_ref().unwrap();
        (x.addr(), y.addr())
    };
    let sa = n._sinks.0.local_addr().unwrap();
    // A sends to the hub's roster address straight, and the hub sees it at `nat` (its
    // reflexive address, rank 2) and answers there; the hub's path to A's own address
    // (its host candidate, rank 1, which the hub prefers) goes through the forwarder,
    // whose datagrams A sees from `alt`.
    n.h.dp
        .set_address_map(vec![(rh, vh), (la, va), (ra, nat), (lb, vb)], 0);
    n.a.dp
        .set_address_map(vec![(ra, va), (rh, vh), (la, alt), (sa, vb)], 0);
    n.until("both members' normal sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh)
            && normal(&n.b.dp, &hh)
            && n.h.dp.path_ready(&ha, n.now)
            && n.h.dp.path_ready(&hb, n.now)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy_until("a relayed session between the members", 60, |n| {
        normal(&n.a.dp, &hb)
            && normal(&n.b.dp, &ha)
            && relayed_only(&n.a.dp, &hb, n.now)
            && relayed_only(&n.b.dp, &ha, n.now)
    });
    let at_alt =
        n.a.dp
            .paths_of(&hh, n.now)
            .iter()
            .find(|v| {
                matches!(v.via, Via::Direct { remote, .. }
                if k5net_daemon::paths::socket_of(remote) == alt)
            })
            .map(|v| (v.table, v.state));
    assert_eq!(
        at_alt,
        Some((Table::Pair, State::Validated)),
        "A's path to the hub at alt"
    );
    assert_eq!(n.send(true, 5, 0x93), 5, "A to B through the hub");
    assert_eq!(n.send(false, 5, 0x94), 5, "B to A through the hub");
}

fn relaying(n: &mut Net, on: bool) {
    let (la, lb) = n.legs.as_mut().unwrap();
    la.drop_relayed_to_b = !on;
    lb.drop_relayed_to_b = !on;
}

/// Restarts B's loop on the same port with the same keys (its pair keys kept), as
/// [`restart_hub`] does the hub's, with `map` for its address map: B holds no session.
fn restart_b(n: &mut Net, map: Vec<(SocketAddr, SocketAddr)>) {
    for (peer, k) in n.b.dp.take_changed_keys() {
        n.b.key.set_pair(peer, k);
    }
    let real = n.b.real;
    let stand_in = machine(false, 98, None).dp;
    drop(std::mem::replace(&mut n.b.dp, stand_in));
    let s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    n.b.dp = Dataplane::new(
        &n.b.key,
        s,
        FakeTun::default(),
        &[real],
        Vec::new(),
        OsEntropy,
        n.now,
    )
    .unwrap();
    assert_eq!(n.b.dp.local_addrs()[0], real, "the same port");
    n.b.dp.set_address_map(map, n.now);
    let (rules, members) = (rules(), members(n));
    let (rec_h, rec_a) = (record(&n.h, true, [0; 4]), record(&n.a, false, A_V4));
    let (hh, ha, now) = (n.h.id, n.a.id, n.now);
    let p = RustCrypto;
    let mut ob = n.b.dp.observer();
    assert!(ob.node_admit(&hh, &rec_h, false, BOTH, stored_of(&p, &n.b.key, &hh), now));
    assert!(ob.node_admit(&ha, &rec_a, false, BOTH, stored_of(&p, &n.b.key, &ha), now));
    ob.policy(&rules, &members, now);
    ob.ready(&NETWORK, &[hh, ha], now);
}

/// A's handshake datagrams so far: INITs, cookie requests and fragments.
fn a_handshakes(n: &Net) -> u64 {
    let s = n.a.dp.stats();
    s.out_init + s.out_cookie_request + s.out_fragments
}

/// One inner packet from A to B into A's TUN.
fn a_packet(n: &mut Net, id: u16) {
    let mut r = vec![0u8; 10];
    r.extend_from_slice(&Flow::new(false, false, true).packet(id, 0, 0, &[0x95; 100], false));
    n.a.dp.tun_mut().input.push_back(r);
}

/// The live roaming case's state: A and B hold a normal session, made through the hub and
/// carried on a direct path; then the hub stops carrying envelopes to the members (A's
/// relayed path to B leaves Validated), the direct path is cut, B restarts if `restart`
/// (its end of the session is gone), and A moves to another address, which erases its
/// direct paths as a change of network does (Paths §9). A's session is current and normal
/// and every path of it is in Probing. Returns the net and when A's session became
/// Established (to the millisecond).
fn a_pair_with_no_path_left(restart: bool) -> (Net, u64) {
    let mut n = Net::with_direct(None, Some((0, 0)), Some(0));
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' sessions with the hub", 30, |n| {
        normal(&n.a.dp, &hh) && normal(&n.b.dp, &hh)
    });
    n.a.dp.connect(&hb, n.now).unwrap();
    n.busy = true;
    n.until("A's session with B", 30, |n| normal(&n.a.dp, &hb));
    let born = n.now;
    n.busy_until(
        "a normal session at B, and A's direct path Validated",
        60,
        |n| normal(&n.b.dp, &ha) && direct_view(&n.a.dp, &hb, n.now).is_some(),
    );
    relaying(&mut n, false);
    let relayed_usable = |n: &Net| {
        n.a.dp
            .paths_of(&hb, n.now)
            .iter()
            .any(|v| matches!(v.via, Via::Relayed(_)) && v.state != State::Probing)
    };
    n.busy_until("A's relayed path to B out of use", 60, |n| {
        !relayed_usable(n) && direct_view(&n.a.dp, &hb, n.now).is_some()
    });
    assert!(normal(&n.a.dp, &hb), "A's session with B, still");
    let old = normal_index(&n.a.dp, &hb);
    n.direct.as_mut().unwrap().cut = true;
    let (rh, vh, ra, va, rb, vb) = (n.h.real, n.h.virt, n.a.real, n.a.virt, n.b.real, n.b.virt);
    let va2 = SocketAddr::from(([198, 19, 0, 21], ra.port()));
    let (la, lb) = {
        let (x, y) = n.legs.as_ref().unwrap();
        (x.addr(), y.addr())
    };
    let d = n.direct.as_ref().unwrap().addr();
    let map_b = vec![(rb, vb), (lb, vh), (d, va), (d, va2)];
    if restart {
        restart_b(&mut n, map_b);
    } else {
        n.b.dp.set_address_map(map_b, n.now);
    }
    // A moves: its address is va2 from now; the hub's datagrams still reach it.
    n.h.dp
        .set_address_map(vec![(rh, vh), (la, va), (la, va2), (lb, vb)], n.now);
    n.a.dp
        .set_address_map(vec![(ra, va2), (la, vh), (d, vb)], n.now);
    for _ in 0..10 {
        n.step(1);
    }
    let left: Vec<_> =
        n.a.dp
            .paths_of(&hb, n.now)
            .iter()
            .map(|v| (v.via, v.state))
            .collect();
    assert!(
        left.iter().all(|(_, s)| *s == State::Probing),
        "every path of A's to B in Probing: {left:?}"
    );
    assert_eq!(
        normal_index(&n.a.dp, &hb),
        old,
        "A's session, current still"
    );
    (n, born)
}

/// **Regression test** (it passes without any change of this branch; it guards the live
/// roaming case's no-re-handshake claim, which was refuted).
/// K5P §5's `DEAD_AFTER` where no IP packet can be sent: A's session with B is current
/// and every path of it is in Probing (the live roaming case: the direct path erased by
/// a change of network, the relayed path not carrying), and B, restarted, no longer holds
/// it, so no probe under it is ever answered. A has packets for B, every one held. A new
/// session must replace the old one within 12 s of the hub carrying again. (A regression
/// test: the held packets arm nothing, but the path rules' `REPORT` frames, which a
/// session with traffic sends twice a second, Paths §7.3, are sealed though no path takes
/// them, and they are what `DEAD_AFTER` counts from: so A's attempts start 15 s after
/// the first, and do not wait for `REJECT_AFTER`.)
#[test]
fn a_session_whose_paths_have_all_stopped_is_replaced_once_the_hub_carries_again() {
    let (mut n, _) = a_pair_with_no_path_left(true);
    let (ha, hb) = (n.a.id, n.b.id);
    let old = normal_index(&n.a.dp, &hb);
    n.b.dp.tun_mut().take();
    let t0 = n.now;
    let mut k = 0u16;
    // 20 s of packets with the hub still not carrying.
    while n.now < t0 + 20_000 {
        if (n.now - t0).is_multiple_of(100) {
            a_packet(&mut n, k);
            k = k.wrapping_add(1);
        }
        n.step(10);
    }
    assert_eq!(
        normal_index(&n.a.dp, &hb),
        old,
        "no session could be made yet"
    );
    relaying(&mut n, true);
    let t1 = n.now;
    let mut got = 0;
    let replaced = |n: &Net| {
        normal_index(&n.a.dp, &hb).is_some_and(|i| Some(i) != old) && normal(&n.b.dp, &ha)
    };
    while !(replaced(&n) && got > 0) {
        assert!(
            n.now < t1 + 12_000,
            "no new session within 12 s of the hub carrying again (A's packets B got: \
             {got}); A's sessions with B {:?}; A's paths to B {:?}; A {:?}; A relay {:?}",
            Slot::ALL
                .iter()
                .map(|s| n.a.dp.endpoint().session(&hb, *s))
                .collect::<Vec<_>>(),
            n.a.dp
                .paths_of(&hb, n.now)
                .iter()
                .map(|v| (v.via, v.state))
                .collect::<Vec<_>>(),
            n.a.dp.stats(),
            n.a.dp.observer().relay_counts(),
        );
        if (n.now - t0).is_multiple_of(100) {
            a_packet(&mut n, k);
            k = k.wrapping_add(1);
        }
        n.step(10);
        got += n.b.dp.tun_mut().take().len();
    }
    eprintln!(
        "STUCK a new session {} ms after the hub carried again",
        n.now - t1
    );
}

/// K5P §9.1 (something to send is a standing want): A's session with B, current with
/// every path in Probing, reaches `REJECT_AFTER` and is erased while packets for B are
/// held, and nothing more comes for B. The erasure must give K5P its standing want, so
/// that the next handshake starts when the back-off allows. (Before, only the next
/// packet asked: the held ones were flushed by routing, which asks for nothing, so no
/// handshake came.)
#[test]
fn a_session_erased_while_packets_wait_starts_the_next_handshake() {
    let (mut n, born) = a_pair_with_no_path_left(false);
    let (ha, hb) = (n.a.id, n.b.id);
    let reject = born + k5p::session::REJECT_AFTER_MS;
    while n.now < reject - 1_200 {
        n.step(10);
    }
    assert!(normal(&n.a.dp, &hb), "A's session, current still");
    a_packet(&mut n, 1);
    for _ in 0..40 {
        n.step(10);
    }
    a_packet(&mut n, 2);
    let hs0 = a_handshakes(&n);
    while n.a.dp.endpoint().session(&hb, Slot::Current).is_some() {
        assert!(
            n.now < reject + 2_000,
            "A's session never reached REJECT_AFTER"
        );
        n.step(1);
    }
    let erased = n.now;
    assert!(
        erased < reject + 500,
        "erased while its packets wait ({} ms after REJECT_AFTER)",
        erased - reject
    );
    // K5P §9.1: the attempt starts when the back-off allows, which with no session left
    // is at most 8 s and its random quarter away.
    while a_handshakes(&n) == hs0 {
        if n.now >= erased + 11_000 {
            // Each read takes A's lock and lets it go before the next.
            let want = n.a.dp.endpoint().wants(&hb);
            let resend = n.a.dp.endpoint().handshake_resend_due(&hb);
            panic!(
                "no handshake within 11 s of the erasure, packets held; A's want {want:?}, \
                 its resend due {resend:?}; A {:?}",
                n.a.dp.stats()
            );
        }
        n.step(10);
    }
    eprintln!("ERASED a handshake {} ms after the erasure", n.now - erased);
    relaying(&mut n, true);
    n.until(
        "a session between the members again, through the hub",
        30,
        |n| normal(&n.a.dp, &hb) && normal(&n.b.dp, &ha),
    );
}
