//! A pair's lane count comes from its two machines, not from the path:
//! each machine offers and agrees to its own `Settings::lanes` in every
//! handshake, so every normal session of a pair agrees the smaller count, whatever path the
//! handshake was made over. Before, the count followed the path in use at the handshake
//! (one lane while it was relayed): the first session after a restart, made while the
//! pair's data was relayed, agreed 1 lane and its first renewal 2, which moved lane 1's
//! flows to another K5P lane, socket and receiving thread, and the whole-stack soak saw a
//! block of one flow arrive late.
//!
//! **The net:** a hub and two members, each of two lanes, three data loops of two lane
//! loops each in one process over stand-in TUNs and real UDP on loopback, each given its
//! peers by the control plane's effects (`Admit`, `Policy`, `Ready`), as a daemon is.
//! Each lane of one member reaches the same lane of the other through a forwarder of its
//! own (a direct path that can be cut); both reach the hub straight. Stepped on one
//! thread, the clock the test's.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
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

type L = Dataplane<FakeTun, OsEntropy>;

/// Every machine's lanes (`Settings::lanes`): a pair's sessions agree this many.
const LANES: usize = 2;
const BOTH: Lease = Lease {
    direct: true,
    relayed: true,
};
const A_V4: [u8; 4] = [198, 18, 0, 1];
const B_V4: [u8; 4] = [198, 18, 0, 2];
/// While busy, each lane of each member reads one packet of a flow of its own this often.
const EVERY_MS: u64 = 20;

/// One machine: its key, its lane loops (lane 0 first) and where they are.
struct M {
    id: [u8; 16],
    key: NodeKey,
    hub: bool,
    lanes: Vec<L>,
    /// Lane 0's real socket; lane `l` at its port plus `l`.
    real: SocketAddr,
    /// The IP address the others see it at (each lane at its real port).
    ip: [u8; 4],
}

impl M {
    fn new(hub: bool, ip: [u8; 4]) -> M {
        let key = NodeKey::generate().unwrap();
        let real = free_ports(LANES);
        let lanes = loops(&key, hub, real, 0);
        M {
            id: key.peer_id,
            key,
            hub,
            lanes,
            real,
            ip,
        }
    }

    fn real(&self, l: usize) -> SocketAddr {
        SocketAddr::new(self.real.ip(), self.real.port() + l as u16)
    }

    fn virt(&self, l: usize) -> SocketAddr {
        SocketAddr::from((self.ip, self.real.port() + l as u16))
    }

    fn record(&self, v4: [u8; 4]) -> PeerRecord {
        let p = RustCrypto;
        PeerRecord {
            hub: self.hub,
            role: if self.hub { 0 } else { 2 },
            static_key: self.key.static_public(&p),
            kem_key: self.key.kem(&p).ek.to_vec().into_boxed_slice(),
            suites: 1,
            v4,
            v6: [0; 16],
            hub_addr: self.hub.then_some(HubAddr {
                addr4: self.ip,
                port4: self.virt(0).port(),
                addr6: [0; 16],
                port6: 0,
            }),
        }
    }
}

/// A machine's lane loops from `key`, lane 0 at `real` and lane `l` at its port plus `l`.
fn loops(key: &NodeKey, hub: bool, real: SocketAddr, now: u64) -> Vec<L> {
    let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    s.hub = hub;
    s.lanes = LANES as u8;
    let mut l0 = Dataplane::new(
        key,
        s,
        FakeTun::default(),
        &[real],
        Vec::new(),
        OsEntropy,
        now,
    )
    .unwrap();
    let mut v = Vec::new();
    for l in 1..LANES {
        let at = SocketAddr::new(real.ip(), real.port() + l as u16);
        v.push(l0.add_lane(FakeTun::default(), &[at], now).unwrap());
    }
    v.insert(0, l0);
    v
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

struct Net {
    h: M,
    a: M,
    b: M,
    /// Lane `l`'s direct path between the members: A's lane `l` (the forwarder's A side)
    /// and B's.
    direct: Vec<Proxy>,
    now: u64,
    /// While set, each member's lanes each read a packet every [`EVERY_MS`].
    busy: bool,
    /// Each flow's next packet number, by source port (A's lane `l`: 7000 + `l`; B's:
    /// 7100 + `l`).
    next: HashMap<u16, u16>,
    /// Each flow's highest number delivered.
    highest: HashMap<u16, u16>,
    /// While set, a delivery at or below its flow's highest is a reorder (or a duplicate).
    judge: bool,
    reorders: Vec<String>,
    /// Packets delivered of each flow while judged.
    judged: HashMap<u16, u64>,
    /// The lanes each member's current normal session with the other agreed, as seen
    /// after every step (A's, then B's).
    seen: BTreeSet<(char, u8)>,
    /// Each member's current normal session with the other, as last seen (each change
    /// printed, with the lanes it agreed).
    idx: [Option<u32>; 2],
}

impl Net {
    fn new() -> Net {
        let h = M::new(true, [198, 19, 0, 10]);
        let a = M::new(false, [198, 19, 0, 1]);
        let b = M::new(false, [198, 19, 0, 2]);
        let direct = (0..LANES)
            .map(|l| {
                let mut p = Proxy::new();
                p.a = a.real(l);
                p.b = b.real(l);
                p
            })
            .collect();
        let mut n = Net {
            h,
            a,
            b,
            direct,
            now: 0,
            busy: false,
            next: HashMap::new(),
            highest: HashMap::new(),
            judge: false,
            reorders: Vec::new(),
            judged: HashMap::new(),
            seen: BTreeSet::new(),
            idx: [None; 2],
        };
        let mut map = Vec::new();
        for m in [&n.h, &n.a, &n.b] {
            for l in 0..LANES {
                map.push((m.real(l), m.virt(l)));
            }
        }
        n.h.lanes[0].set_address_map(map, 0);
        n.map(true);
        n.map(false);
        let (ha, hb) = (n.a.id, n.b.id);
        let (rec_a, rec_b) = (n.a.record(A_V4), n.b.record(B_V4));
        let members = n.members();
        let mut oh = n.h.lanes[0].observer();
        oh.admit(&ha, &rec_a, false, BOTH, 0);
        oh.admit(&hb, &rec_b, false, BOTH, 0);
        oh.policy(&rules(), &members, 0);
        oh.ready(&NETWORK, &[ha, hb], 0);
        n.control(true, KeysFrom::None);
        n.control(false, KeysFrom::None);
        n
    }

    /// Member A's (`at_a`) or B's address map: its own lanes, the hub's, and the other
    /// member's lane `l` at lane `l`'s forwarder.
    fn map(&mut self, at_a: bool) {
        let (me, other) = if at_a {
            (&self.a, &self.b)
        } else {
            (&self.b, &self.a)
        };
        let mut map = Vec::new();
        for l in 0..LANES {
            map.push((me.real(l), me.virt(l)));
            map.push((self.h.real(l), self.h.virt(l)));
            map.push((self.direct[l].addr(), other.virt(l)));
        }
        let now = self.now;
        let me = if at_a { &mut self.a } else { &mut self.b };
        me.lanes[0].set_address_map(map, now);
    }

    fn members(&self) -> Vec<PolicyMember> {
        vec![
            PolicyMember {
                peer: self.a.id,
                name: [0; 32],
                role: 2,
                v4: A_V4,
                v6: [0; 16],
                suspended: false,
            },
            PolicyMember {
                peer: self.b.id,
                name: [0; 32],
                role: 2,
                v4: B_V4,
                v6: [0; 16],
                suspended: false,
            },
        ]
    }

    /// What member A's (`at_a`) or B's control plane gives its data loop at start-up:
    /// the hub and the other member admitted (with the pair keys its key file holds for
    /// each, `keys`), the policy, ready.
    fn control(&mut self, at_a: bool, keys: KeysFrom) {
        let (rec_h, members, now, hh) =
            (self.h.record([0; 4]), self.members(), self.now, self.h.id);
        let (me, other, v4) = if at_a {
            (&self.a, &self.b, B_V4)
        } else {
            (&self.b, &self.a, A_V4)
        };
        let rec = other.record(v4);
        let stored = |peer: &[u8; 16]| match keys {
            KeysFrom::None => Default::default(),
            KeysFrom::File => stored_of(&RustCrypto, &me.key, peer),
        };
        let o = me.lanes[0].observer();
        assert!(o.node_admit(&hh, &rec_h, false, BOTH, stored(&hh), now));
        assert!(o.node_admit(&other.id, &rec, false, BOTH, stored(&other.id), now));
        let mut o = o;
        o.policy(&rules(), &members, now);
        o.ready(&NETWORK, &[hh, other.id], now);
    }

    /// B restarts: every lane loop dropped (a process gone, its sockets closed) and made
    /// again from its key file, as a daemon is: the static key and the pair keys it kept
    /// (each `KeysChanged` written to the file, `take_changed_keys`), at the same ports.
    fn restart_b(&mut self) {
        let changed = self.b.lanes[0].take_changed_keys();
        for (who, id) in [("A", self.a.id), ("the hub", self.h.id)] {
            assert!(
                changed.iter().any(|(p, _)| *p == id),
                "B stored a pair key for {who}"
            );
        }
        for (peer, k) in changed {
            self.b.key.set_pair(peer, k);
        }
        self.b.lanes.clear();
        self.b.lanes = loops(&self.b.key, false, self.b.real, self.now);
        self.map(false);
        self.control(false, KeysFrom::File);
    }

    fn a0(&self) -> &L {
        &self.a.lanes[0]
    }

    fn b0(&self) -> &L {
        &self.b.lanes[0]
    }

    /// The clock moves `ms`; while busy, each member's lanes read one packet each every
    /// [`EVERY_MS`]; every loop is polled a few rounds, each member's deliveries taken
    /// after each of its polls (so in the order they were written), the forwarders after
    /// each round.
    fn step(&mut self, ms: u64) {
        let before = self.now;
        self.now += ms;
        if self.busy && before / EVERY_MS != self.now / EVERY_MS {
            for (a_to_b, base) in [(true, 7000u16), (false, 7100u16)] {
                let lanes = if a_to_b {
                    &mut self.a.lanes
                } else {
                    &mut self.b.lanes
                };
                for (l, lane) in lanes.iter_mut().enumerate() {
                    let port = base + l as u16;
                    let id = self.next.entry(port).or_insert(0);
                    let mut f = Flow::new(false, false, a_to_b);
                    f.sport = port;
                    lane.tun_mut()
                        .input
                        .push_back(f.read(*id, 0, 0, &[*id as u8; 200]));
                    *id += 1;
                }
            }
        }
        for _ in 0..3 {
            for l in &mut self.h.lanes {
                l.poll(self.now).unwrap();
            }
            for at_a in [true, false] {
                let lanes = if at_a {
                    &mut self.a.lanes
                } else {
                    &mut self.b.lanes
                };
                for l in lanes.iter_mut() {
                    l.poll(self.now).unwrap();
                    for p in l.tun_mut().take() {
                        let port = u16::from_be_bytes([p[20], p[21]]);
                        let id = u16::from_be_bytes([p[4], p[5]]);
                        let hi = self.highest.get(&port).copied();
                        if self.judge {
                            *self.judged.entry(port).or_insert(0) += 1;
                            if hi.is_some_and(|h| id <= h) {
                                self.reorders.push(format!(
                                    "flow {port}: number {id} after {} at {} ms",
                                    hi.unwrap(),
                                    self.now
                                ));
                            }
                        }
                        self.highest.insert(port, hi.map_or(id, |h| h.max(id)));
                    }
                }
            }
            std::thread::sleep(Duration::from_micros(50));
            for p in &mut self.direct {
                p.pump();
            }
        }
        for (k, (who, me, other)) in [('A', &self.a, &self.b), ('B', &self.b, &self.a)]
            .into_iter()
            .enumerate()
        {
            let idx = normal_index(&me.lanes[0], &other.id);
            if let Some(i) = idx {
                let n = me.lanes[0].peer_lanes(&other.id).unwrap();
                self.seen.insert((who, n));
                if self.idx[k] != idx {
                    let via = me.lanes[0].current_path(&other.id, self.now).map(|v| v.via);
                    eprintln!(
                        "LANE-COUNT {who}'s normal session {i:#x} at {} ms: {n} lanes; its \
                         data last went on {via:?}",
                        self.now
                    );
                }
            }
            self.idx[k] = idx;
        }
    }

    /// Steps of `ms` until `f` holds: at most `secs` of the clock and 240 s of the wall,
    /// else a failure that says what was waited for.
    fn until(&mut self, what: &str, secs: u64, ms: u64, mut f: impl FnMut(&Net) -> bool) {
        let (until, t0) = (self.now + secs * 1_000, Instant::now());
        while !f(self) {
            if self.now >= until || t0.elapsed() >= Duration::from_secs(240) {
                // Each read takes its loop's lock and lets it go before the next (a guard
                // kept alive in a format argument would deadlock the next read).
                let (a, b, h) = (self.a0(), self.b0(), &self.h.lanes[0]);
                let (ab, ba) = (sessions(a, &self.b.id), sessions(b, &self.a.id));
                let (bh, hb) = (sessions(b, &self.h.id), sessions(h, &self.b.id));
                let (rb, rh) = (b.observer().relay_counts(), h.observer().relay_counts());
                let ea = a.endpoint().counters();
                let eb = b.endpoint().counters();
                let (pa, pb) = (
                    a.paths_of(&self.b.id, self.now),
                    b.paths_of(&self.a.id, self.now),
                );
                let (sa, sb) = (a.stats(), b.stats());
                panic!(
                    "timed out at {} ms: {what}\nA's sessions with B {ab:?}; B's with A {ba:?}\n\
                     B's with H {bh:?}; H's with B {hb:?}\nB relay {rb:?}\nH relay {rh:?}\n\
                     A's endpoint {ea:?}\nB's endpoint {eb:?}\n\
                     A's paths to B {pa:?}\nB's paths to A {pb:?}\nA {sa:?}\nB {sb:?}",
                    self.now
                );
            }
            self.step(ms);
        }
    }

    /// [`until`](Self::until) with traffic.
    fn busy_until(&mut self, what: &str, secs: u64, ms: u64, f: impl FnMut(&Net) -> bool) {
        self.busy = true;
        self.until(what, secs, ms, f);
    }
}

/// Where a restarted member's pair keys come from.
enum KeysFrom {
    None,
    File,
}

fn sessions(l: &L, peer: &[u8; 16]) -> Vec<(Slot, (u32, Kind))> {
    Slot::ALL
        .iter()
        .filter_map(|s| l.endpoint().session(peer, *s).map(|x| (*s, x)))
        .collect()
}

fn normal_index(l: &L, peer: &[u8; 16]) -> Option<u32> {
    match l.endpoint().session(peer, Slot::Current) {
        Some((i, Kind::Normal)) => Some(i),
        _ => None,
    }
}

fn normal(l: &L, peer: &[u8; 16]) -> bool {
    normal_index(l, peer).is_some()
}

/// The path data to `peer` last went on is Validated and direct (`direct`) or relayed.
fn in_use(l: &L, peer: &[u8; 16], direct: bool, now: u64) -> bool {
    l.current_path(peer, now).is_some_and(|v| {
        v.state == State::Validated && matches!(v.via, Via::Direct { .. }) == direct
    })
}

/// Lane `lane` has a Validated direct path of its own to `peer`.
fn lane_direct(l: &L, peer: &[u8; 16], lane: u8, now: u64) -> bool {
    l.paths_of(peer, now).iter().any(|v| {
        v.lane == lane
            && v.table == Table::Pair
            && matches!(v.via, Via::Direct { .. })
            && v.state == State::Validated
    })
}

/// 's sequence, made certain: the pair talks direct on both lanes; its direct
/// paths are cut until its data goes through the hub; B restarts (with the pair keys its
/// key file kept, so one normal handshake), and the session it makes with A is made while
/// the path in use at both ends is the relayed one; the direct paths come back and carry
/// the data again; the session's first renewal (`REKEY_AFTER`) is made on them. Every
/// normal session of the pair agrees 2 lanes, the machines' own count, at both ends,
/// from the first to the renewal, and no flow is reordered from the direct paths' return
/// to after the renewal. (Before this change the restart's session agreed 1.)
#[test]
fn a_restart_and_its_first_renewal_keep_the_pairs_lane_count() {
    let mut n = Net::new();
    let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
    n.until("both members' normal sessions with the hub", 30, 1, |n| {
        normal(n.a0(), &hh)
            && normal(n.b0(), &hh)
            && n.h.lanes[0].path_ready(&ha, n.now)
            && n.h.lanes[0].path_ready(&hb, n.now)
    });
    n.a.lanes[0].connect(&hb, n.now).unwrap();
    n.busy_until(
        "a normal session between the members, its data direct on every lane",
        60,
        1,
        |n| {
            normal(n.a0(), &hb)
                && normal(n.b0(), &ha)
                && in_use(n.a0(), &hb, true, n.now)
                && in_use(n.b0(), &ha, true, n.now)
                && (0..LANES as u8).all(|l| {
                    lane_direct(n.a0(), &hb, l, n.now) && lane_direct(n.b0(), &ha, l, n.now)
                })
        },
    );
    eprintln!("LANE-COUNT direct on every lane at {} ms", n.now);
    assert_eq!(n.a0().peer_lanes(&hb), Some(LANES as u8));
    assert_eq!(n.b0().peer_lanes(&ha), Some(LANES as u8));

    // The direct paths cut: the data moves to the hub.
    for p in &mut n.direct {
        p.cut = true;
    }
    n.busy_until("the pair's data through the hub, both ways", 60, 1, |n| {
        in_use(n.a0(), &hb, false, n.now) && in_use(n.b0(), &ha, false, n.now)
    });
    eprintln!("LANE-COUNT relayed at {} ms", n.now);

    // B restarts; its first session with A is made while A's data to B is relayed.
    let old = normal_index(n.a0(), &hb);
    n.restart_b();
    let restarted = n.now;
    n.busy_until("A and the restarted B's normal session", 60, 5, |n| {
        normal(n.b0(), &ha) && normal(n.a0(), &hb) && normal_index(n.a0(), &hb) != old
    });
    let first = (normal_index(n.a0(), &hb), normal_index(n.b0(), &ha));
    let via = n.a0().current_path(&hb, n.now).map(|v| v.via);
    eprintln!(
        "LANE-COUNT restart's session {} ms after the restart; A's path in use to B {via:?}",
        n.now - restarted
    );
    assert!(
        matches!(via, Some(Via::Relayed(_))),
        "the restart's session was made while A's data to B was relayed: {via:?}"
    );
    assert_eq!(
        (n.a0().peer_lanes(&hb), n.b0().peer_lanes(&ha)),
        (Some(LANES as u8), Some(LANES as u8)),
        "the restart's session, made over the relayed path, agrees both machines' own count"
    );

    // The direct paths back: the data goes direct again on every lane.
    for p in &mut n.direct {
        p.cut = false;
    }
    n.busy_until("the pair's data direct again, every lane", 60, 5, |n| {
        in_use(n.a0(), &hb, true, n.now)
            && in_use(n.b0(), &ha, true, n.now)
            && (0..LANES as u8)
                .all(|l| lane_direct(n.a0(), &hb, l, n.now) && lane_direct(n.b0(), &ha, l, n.now))
    });
    eprintln!("LANE-COUNT direct again at {} ms", n.now);

    // From here every flow is judged: the renewal moves nothing. (The restart's session
    // may have been followed already by the handshake K5P §8.4's refresh of a key read
    // from disk makes: the renewal waited for is that of the session now current.)
    let now_on = (normal_index(n.a0(), &hb), normal_index(n.b0(), &ha));
    assert!(now_on.0.is_some() && now_on.1.is_some());
    eprintln!(
        "LANE-COUNT judged from {} ms; the restart's sessions {first:?}, now {now_on:?}",
        n.now
    );
    let judged_from = n.now;
    n.judge = true;
    n.busy_until("the renewal of the pair's session", 150, EVERY_MS, |n| {
        let (a, b) = (normal_index(n.a0(), &hb), normal_index(n.b0(), &ha));
        a.is_some() && b.is_some() && a != now_on.0 && b != now_on.1
    });
    let renewed = n.now;
    n.busy_until("2 s after the renewal", 3, EVERY_MS, |n| {
        n.now >= renewed + 2_000
    });
    eprintln!(
        "LANE-COUNT renewal at {renewed} ms ({} ms after the judging began, {} ms after the \
         restart); lanes seen {:?}; judged deliveries {:?}",
        renewed - judged_from,
        renewed - restarted,
        n.seen,
        n.judged
    );
    assert_eq!(
        (n.a0().peer_lanes(&hb), n.b0().peer_lanes(&ha)),
        (Some(LANES as u8), Some(LANES as u8)),
        "the renewal agrees the same count"
    );
    assert_eq!(
        n.seen,
        BTreeSet::from([('A', LANES as u8), ('B', LANES as u8)]),
        "every normal session of the pair, at both ends, agreed {LANES} lanes"
    );
    assert!(n.reorders.is_empty(), "reordered: {:?}", n.reorders);
    for port in [7000u16, 7001, 7100, 7101] {
        let got = n.judged.get(&port).copied().unwrap_or(0);
        assert!(
            got >= 1_000,
            "flow {port}: {got} delivered across the renewal"
        );
    }
}

/// CN187 (control draft 129 §8 L560; paths draft 28): a machine holds a standing want for
/// every hub of the list (a hub for every other hub too), and drops it when that peer
/// leaves the hub list. Here a hub's want for another hub that does not answer stands
/// after `Ready`, and the other admitted again as no hub, the want goes.
#[test]
fn a_hubs_want_for_another_hub_stands_and_goes_when_that_one_leaves_the_list() {
    let (h1, h2) = (M::new(true, [192, 0, 2, 1]), M::new(true, [192, 0, 2, 2]));
    let o = h1.lanes[0].observer();
    let rec = h2.record([0; 4]);
    assert!(o.node_admit(&h2.id, &rec, false, BOTH, Default::default(), 0));
    let mut o = o;
    o.ready(&NETWORK, &[h2.id], 0);
    let want = |l: &L| {
        l.observer()
            .peers()
            .into_iter()
            .find(|v| v.id == h2.id)
            .is_some_and(|v| v.wants)
    };
    assert!(want(&h1.lanes[0]), "a hub wants no other hub");
    let mut gone = rec.clone();
    gone.hub = false;
    gone.role = 2;
    gone.hub_addr = None;
    assert!(o.node_admit(&h2.id, &gone, false, BOTH, Default::default(), 0));
    assert!(
        !want(&h1.lanes[0]),
        "the want stands for a peer that left the hub list"
    );
}
