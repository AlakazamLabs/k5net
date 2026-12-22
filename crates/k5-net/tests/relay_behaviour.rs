//! Relay rows through real data loops (`spec/k5p-relay-v1.md` §9): EN13 and EN24, which
//! no other test shows, and the behaviour tests EB1, EB4, EB5 and EB6. Each machine is a
//! real `Dataplane` on loopback. Every member reaches every hub through a forwarder (a
//! leg) that a test can cut, filter or inject on; the members' packets for each other go
//! to sinks, so the only paths between them are relayed.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use common::*;
use k5net_daemon::dataplane::{Dataplane, Settings};
use k5net_daemon::keyfile::NodeKey;
use k5net_daemon::node::run::Plane;
use k5net_daemon::node::{HubAddr, Lease, Party, PeerRecord, PolicyMember, Rule};
use k5net_daemon::random::OsEntropy;
use k5net_path::{PathView, State, Via};
use k5p::session::{Kind, Slot};
use k5p_crypto::RustCrypto;

type Loop = Dataplane<FakeTun, OsEntropy>;

const BOTH: Lease = Lease {
    direct: true,
    relayed: true,
};

struct Node {
    id: [u8; 16],
    dp: Loop,
    key: NodeKey,
    real: SocketAddr,
    virt: SocketAddr,
    /// A member's inner IPv4 address (A is 198.18.0.1, B .2, C .3: `common::inner_of`'s
    /// for A and B); a hub's is none.
    v4: [u8; 4],
}

fn node(hub: bool, last: u8, ceiling: Option<usize>, relay: k5net_relay::hub::Config) -> Node {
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
    Node {
        id: key.peer_id,
        dp,
        key,
        real,
        virt: SocketAddr::from(([198, 19, 0, last], real.port())),
        v4: if hub { [0; 4] } else { [198, 18, 0, last] },
    }
}

fn record(m: &Node, hub: bool) -> PeerRecord {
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
        v4: m.v4,
        v6: [0; 16],
        hub_addr: hub.then_some(HubAddr {
            addr4: ip,
            port4: m.virt.port(),
            addr6: [0; 16],
            port6: 0,
        }),
    }
}

/// Hubs and members. `legs[h][m]` is the forwarder between hub `h` (its A side) and
/// member `m` (its B side).
struct Mesh {
    hubs: Vec<Node>,
    m: Vec<Node>,
    legs: Vec<Vec<Proxy>>,
    /// Where each member's packets for another member go: read by nobody.
    _sinks: Vec<UdpSocket>,
    /// While set, a small packet goes from A to B and back every 100 ms of the clock.
    busy: bool,
    now: u64,
}

impl Mesh {
    fn new(hubs: usize, members: usize, ceiling: Option<usize>) -> Mesh {
        Mesh::with_relay(hubs, members, ceiling, k5net_relay::hub::Config::default())
    }

    fn with_relay(
        hubs: usize,
        members: usize,
        ceiling: Option<usize>,
        relay: k5net_relay::hub::Config,
    ) -> Mesh {
        let hubs: Vec<Node> = (0..hubs)
            .map(|h| node(true, 10 + h as u8, ceiling, relay))
            .collect();
        let m: Vec<Node> = (0..members)
            .map(|i| node(false, 1 + i as u8, ceiling, relay))
            .collect();
        let legs: Vec<Vec<Proxy>> = hubs
            .iter()
            .map(|h| {
                m.iter()
                    .map(|x| {
                        let mut p = Proxy::new();
                        p.a = h.real;
                        p.b = x.real;
                        p
                    })
                    .collect()
            })
            .collect();
        let mut sinks = Vec::new();
        let mut n = Mesh {
            hubs,
            m,
            legs,
            _sinks: Vec::new(),
            busy: false,
            now: 0,
        };
        let hub_maps: Vec<Vec<(SocketAddr, SocketAddr)>> = n
            .hubs
            .iter()
            .enumerate()
            .map(|(h, hub)| {
                let mut map = vec![(hub.real, hub.virt)];
                for (i, x) in n.m.iter().enumerate() {
                    map.push((n.legs[h][i].addr(), x.virt));
                }
                map
            })
            .collect();
        let mut member_maps = Vec::new();
        for (i, x) in n.m.iter().enumerate() {
            let mut map = vec![(x.real, x.virt)];
            for (h, hub) in n.hubs.iter().enumerate() {
                map.push((n.legs[h][i].addr(), hub.virt));
            }
            for (j, y) in n.m.iter().enumerate() {
                if j != i {
                    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
                    map.push((s.local_addr().unwrap(), y.virt));
                    sinks.push(s);
                }
            }
            member_maps.push(map);
        }
        for (hub, map) in n.hubs.iter_mut().zip(hub_maps) {
            hub.dp.set_address_map(map, 0);
        }
        for (x, map) in n.m.iter_mut().zip(member_maps) {
            x.dp.set_address_map(map, 0);
        }
        n._sinks = sinks;
        let (rules, members) = (n.rules(), n.policy_members());
        let hub_recs: Vec<_> = n.hubs.iter().map(|h| (h.id, record(h, true))).collect();
        let member_recs: Vec<_> = n.m.iter().map(|x| (x.id, record(x, false))).collect();
        for hub in &n.hubs {
            let mut o = hub.dp.observer();
            for (id, r) in &member_recs {
                o.admit(id, r, false, BOTH, 0);
            }
            o.policy(&rules, &members, 0);
            let ids: Vec<_> = member_recs.iter().map(|x| x.0).collect();
            o.ready(&NETWORK, &ids, 0);
        }
        for x in &n.m {
            let mut o = x.dp.observer();
            let mut ids = Vec::new();
            for (id, r) in hub_recs.iter().chain(member_recs.iter()) {
                if *id != x.id {
                    o.admit(id, r, false, BOTH, 0);
                    ids.push(*id);
                }
            }
            o.policy(&rules, &members, 0);
            o.ready(&NETWORK, &ids, 0);
        }
        n
    }

    /// Every pair may talk.
    fn rules(&self) -> Vec<Rule> {
        vec![Rule {
            from: Party::Any,
            to: Party::Any,
            proto: 0,
            port_lo: 0,
            port_hi: 65535,
        }]
    }

    fn policy_members(&self) -> Vec<PolicyMember> {
        self.m
            .iter()
            .map(|x| PolicyMember {
                peer: x.id,
                name: [0; 32],
                role: 2,
                v4: x.v4,
                v6: [0; 16],
                suspended: false,
            })
            .collect()
    }

    /// Hub `h` stops: its data loop dropped (a process gone, its sockets closed); a loop
    /// on another port that knows no one stands in for it. The pair keys it made are kept,
    /// as a daemon writes each to its key file.
    fn stop_hub(&mut self, h: usize) {
        for (peer, k) in self.hubs[h].dp.take_changed_keys() {
            self.hubs[h].key.set_pair(peer, k);
        }
        let stand_in = node(true, 99, None, k5net_relay::hub::Config::default()).dp;
        drop(std::mem::replace(&mut self.hubs[h].dp, stand_in));
    }

    /// Hub `h` starts again on its port from its key file, and its control plane gives it
    /// its members (Relay §7: its table is gone).
    fn start_hub(&mut self, h: usize) {
        let p = RustCrypto;
        let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
        s.hub = true;
        let real = self.hubs[h].real;
        let dp = Dataplane::new(
            &self.hubs[h].key,
            s,
            FakeTun::default(),
            &[real],
            Vec::new(),
            OsEntropy,
            self.now,
        )
        .unwrap();
        self.hubs[h].dp = dp;
        assert_eq!(self.hubs[h].dp.local_addrs()[0], real, "the same port");
        let mut map = vec![(real, self.hubs[h].virt)];
        for (i, x) in self.m.iter().enumerate() {
            map.push((self.legs[h][i].addr(), x.virt));
        }
        let now = self.now;
        self.hubs[h].dp.set_address_map(map, now);
        let (rules, members) = (self.rules(), self.policy_members());
        let recs: Vec<_> = self.m.iter().map(|x| (x.id, record(x, false))).collect();
        let hub = &self.hubs[h];
        let mut o = hub.dp.observer();
        for (id, r) in &recs {
            let stored = k5net_daemon::dataplane::stored_of(&p, &hub.key, id);
            assert!(o.node_admit(id, r, false, BOTH, stored, now));
        }
        o.policy(&rules, &members, now);
        let ids: Vec<_> = recs.iter().map(|x| x.0).collect();
        o.ready(&NETWORK, &ids, now);
    }

    /// The clock moves `ms`; every loop is polled and every leg pumped, a few rounds.
    fn step(&mut self, ms: u64) {
        self.now += ms;
        if self.busy && self.now.is_multiple_of(100) {
            let id = (self.now / 100) as u16;
            for (i, a_to_b) in [(0, true), (1, false)] {
                let mut r = vec![0u8; 10];
                r.extend_from_slice(&Flow::new(false, false, a_to_b).packet(
                    id,
                    0,
                    0,
                    &[0x5A; 100],
                    false,
                ));
                self.m[i].dp.tun_mut().input.push_back(r);
            }
            self.m[0].dp.tun_mut().take();
            self.m[1].dp.tun_mut().take();
        }
        for _ in 0..3 {
            for h in &mut self.hubs {
                h.dp.poll(self.now).unwrap();
            }
            for x in &mut self.m {
                x.dp.poll(self.now).unwrap();
            }
            std::thread::sleep(Duration::from_micros(50));
            for row in &mut self.legs {
                for p in row {
                    p.pump_at(self.now);
                }
            }
        }
    }

    /// Steps 1 ms at a time until `f` holds: at most `secs` of the clock and 120 s of the
    /// wall, else a failure that says what was waited for.
    fn until(&mut self, what: &str, secs: u64, mut f: impl FnMut(&Mesh) -> bool) {
        let (until, t0) = (self.now + secs * 1_000, Instant::now());
        while !f(self) {
            if self.now >= until || t0.elapsed() >= Duration::from_secs(120) {
                let hubs: Vec<_> = self
                    .hubs
                    .iter()
                    .map(|h| h.dp.observer().relay_counts())
                    .collect();
                let (a, b) = (&self.m[0], &self.m[1]);
                panic!(
                    "timed out at {} ms: {what}\nhubs' relay {hubs:?}\nA's paths to B {:?}\n\
                     B's paths to A {:?}\nA's sessions with B {:?}\nA {:?}\nB {:?}",
                    self.now,
                    a.dp.paths_of(&b.id, self.now),
                    b.dp.paths_of(&a.id, self.now),
                    Slot::ALL
                        .iter()
                        .map(|s| (*s, a.dp.endpoint().session(&b.id, *s)))
                        .collect::<Vec<_>>(),
                    a.dp.stats(),
                    b.dp.stats(),
                );
            }
            self.step(1);
        }
    }

    /// [`until`](Self::until) with A and B's packets every 100 ms meanwhile.
    fn busy_until(&mut self, what: &str, secs: u64, f: impl FnMut(&Mesh) -> bool) {
        self.busy = true;
        self.until(what, secs, f);
        self.busy = false;
    }

    /// Every member's normal session with every hub, and each hub's path to each member.
    fn hub_sessions(&mut self) {
        self.until("every member's normal session with every hub", 30, |n| {
            n.hubs.iter().all(|h| {
                n.m.iter()
                    .all(|x| normal(&x.dp, &h.id) && h.dp.path_ready(&x.id, n.now))
            })
        });
    }

    /// A asks for B: a normal session between them on a Validated relayed path, each way.
    fn a_and_b(&mut self) {
        let (ha, hb) = (self.m[0].id, self.m[1].id);
        self.m[0].dp.connect(&hb, self.now).unwrap();
        self.busy_until("a relayed session between A and B", 60, |n| {
            normal(&n.m[0].dp, &hb)
                && normal(&n.m[1].dp, &ha)
                && !validated_relayed(&n.m[0].dp, &hb, n.now).is_empty()
                && !validated_relayed(&n.m[1].dp, &ha, n.now).is_empty()
        });
    }
}

fn normal(l: &Loop, peer: &[u8; 16]) -> bool {
    matches!(
        l.endpoint().session(peer, Slot::Current),
        Some((_, Kind::Normal))
    )
}

fn relayed(l: &Loop, peer: &[u8; 16], now: u64) -> Vec<PathView> {
    l.paths_of(peer, now)
        .into_iter()
        .filter(|v| matches!(v.via, Via::Relayed(_)))
        .collect()
}

fn validated_relayed(l: &Loop, peer: &[u8; 16], now: u64) -> Vec<PathView> {
    relayed(l, peer, now)
        .into_iter()
        .filter(|v| v.state == State::Validated)
        .collect()
}

/// What member `m` put on its leg to hub `h` inside an envelope that is an initiator's
/// handshake message (K5P §4: INIT, INIT fragment, cookie request), cut or not.
fn relayed_handshakes(n: &Mesh, h: usize, m: usize) -> u64 {
    n.legs[h][m].relayed_init_from_b
}

/// Relay §1 and EN24: handshake packets may go on a relayed path still in Probing;
/// nothing else does. A and B talk on a Validated relayed path; B's leg to the hub is cut,
/// and A's relayed path goes to Probing while A still has its session with B. An IP packet
/// A is given then is held by A's own check (no Validated path may carry it, Paths §3):
/// no data or control frame from A goes on the path. When A's handshake starts (K5P §5,
/// `DEAD_AFTER`), its INIT, or its cookie request and fragments, goes on that Probing
/// path, and the hub forwards it.
#[test]
fn en24_an_init_goes_on_a_relayed_path_in_probing_and_an_ip_packet_does_not() {
    let mut n = Mesh::new(1, 2, None);
    let hb = n.m[1].id;
    n.hub_sessions();
    n.a_and_b();
    n.legs[0][1].cut = true;
    n.busy_until(
        "A's relayed path to B in Probing, its session with B kept",
        60,
        |n| {
            relayed(&n.m[0].dp, &hb, n.now)
                .iter()
                .any(|v| v.state == State::Probing)
                && validated_relayed(&n.m[0].dp, &hb, n.now).is_empty()
                && normal(&n.m[0].dp, &hb)
        },
    );
    eprintln!("EN24 A's relayed path in Probing at {} ms", n.now);
    // An IP packet now: held by A, and nothing but probes leaves A on the path.
    let (data0, held0) = (
        n.legs[0][0].relayed_data_from_b,
        n.m[0].dp.stats().held_for_path,
    );
    let hs0 = relayed_handshakes(&n, 0, 0);
    let mut r = vec![0u8; 10];
    r.extend_from_slice(&Flow::new(false, false, true).packet(1, 0, 0, &[0xE2; 100], false));
    n.m[0].dp.tun_mut().input.push_back(r);
    for _ in 0..20 {
        n.step(1);
    }
    assert!(normal(&n.m[0].dp, &hb), "A's session with B is still there");
    assert!(validated_relayed(&n.m[0].dp, &hb, n.now).is_empty());
    assert_eq!(
        n.m[0].dp.stats().held_for_path,
        held0 + 1,
        "the IP packet was held for a Validated path"
    );
    assert_eq!(
        n.legs[0][0].relayed_data_from_b, data0,
        "no data or control frame went on the Probing relayed path"
    );
    // A's handshake: on that path.
    let toward_b = |n: &Mesh| {
        let t = n.legs[0][1].relayed_from_a;
        t[1] + t[5] + t[7]
    };
    let toward_b0 = toward_b(&n);
    n.busy_until(
        "A's handshake toward B on its Probing relayed path",
        40,
        |n| relayed_handshakes(n, 0, 0) > hs0,
    );
    eprintln!(
        "EN24 A's handshake on the Probing path at {} ms: {:?} (INIT, fragments, cookie requests)",
        n.now, n.legs[0][0].relayed_from_b
    );
    assert!(
        relayed(&n.m[0].dp, &hb, n.now)
            .iter()
            .all(|v| v.state != State::Validated),
        "the relayed path is not Validated"
    );
    for _ in 0..10 {
        n.step(1);
    }
    assert!(
        toward_b(&n) > toward_b0,
        "the hub forwarded it toward B (whose leg is cut)"
    );
    assert_eq!(
        n.legs[0][0].relayed_data_from_b, data0,
        "still no data or control frame on the path"
    );
}

/// The cookie B gave member `m` for its relayed name (K5P §4.6, §4.7): read from B's
/// cookie reply on `m`'s leg, opened as `m` opens it (its seal's key is made from B's
/// public key, and its `aad` is the `mac1` of the cookie request it answers).
fn cookie_from_leg(n: &Mesh, m: usize, b_pub: &[u8; 32]) -> [u8; 16] {
    use k5p_crypto::Provider;
    let p = RustCrypto;
    let leg = &n.legs[0][m];
    let reply = leg
        .kept_relayed_from_a
        .iter()
        .rev()
        .find(|e| e.len() == 10 + 64 && e[10] & 7 == 3)
        .expect("a cookie reply on the leg");
    let index = &reply[14..18];
    let request = leg
        .kept_from_b
        .iter()
        .find(|e| e.len() == 10 + 64 && e[10] & 7 == 7 && &e[14..18] == index)
        .expect("the cookie request it answers");
    let key = k5p::keys::cookie_seal_key(&p, b_pub);
    let nonce: [u8; 24] = reply[18..42].try_into().unwrap();
    let mut cookie: [u8; 16] = reply[42..58].try_into().unwrap();
    let tag: [u8; 16] = reply[58..74].try_into().unwrap();
    p.xaead_open(&key, &nonce, &request[58..74], &mut cookie, &tag)
        .expect("the cookie reply opens");
    cookie
}

/// Relay §5 and EN13: everything K5P keys by a source address is keyed, for a relayed
/// packet, by its name, whose first 8 bytes are the pair (hub, the peer named). So a member
/// that floods spends only its own names' budgets.
///
/// Every path carries 1,232 bytes, so a handshake on a relayed path goes as a cookie
/// request and then INIT fragments (K5P §4.8). C talks to B through the hub, and so holds
/// B's cookie for its own name. Then C floods: each millisecond, one INIT with a valid
/// `mac2` in two fragments with valid `fmac`s (all with one ephemeral key and a new
/// `sender_index` each: never a repeat, each pays the source budget, K5P §4.6), and one
/// fragment alone that opens a reassembly entry. A second into the flood A, through the
/// same hub, asks for B: its cookie request, its fragmented INIT, and its handshake
/// completes while the flood goes on. One lane: a set's other lanes would add names in
/// the same "/64", (hub, C).
#[test]
fn en13_a_members_flood_through_the_hub_spends_its_own_names_and_a_handshake_completes() {
    use k5p::handshake::{InitRandom, InitiatorHandshake};
    use k5p::wire::{FragmentOf, Payload1, Suite, build_fragment};
    use k5p_crypto::Provider;
    let p = RustCrypto;
    let mut n = Mesh::new(1, 3, Some(1232));
    let (ha, hb, hc, hh) = (n.m[0].id, n.m[1].id, n.m[2].id, n.hubs[0].id);
    n.legs[0][2].keep_from_b = true;
    n.legs[0][2].keep_relayed_from_a = true;
    n.hub_sessions();
    n.m[2].dp.connect(&hb, n.now).unwrap();
    n.until("C's session with B, on a relayed path of 1232", 60, |n| {
        normal(&n.m[2].dp, &hb) && normal(&n.m[1].dp, &hc)
    });
    assert!(
        n.legs[0][2].relayed_from_b[7] > 0 && n.legs[0][2].relayed_from_b[5] > 0,
        "C's handshake went as a cookie request and fragments: {:?}",
        n.legs[0][2].relayed_from_b
    );
    let b_pub = n.m[1].key.static_public(&p);
    let cookie = cookie_from_leg(&n, 2, &b_pub);
    n.legs[0][2].keep_from_b = false;
    n.legs[0][2].keep_relayed_from_a = false;
    let send_id = n.m[2]
        .dp
        .observer()
        .relay_held(&hh, &hb)
        .expect("C's set for B")
        .ids[0]
        .send_id;
    // The flood's INIT: one ephemeral key; each copy gets its `sender_index`, then `mac1`
    // and `mac2` again.
    let eph = NodeKey::generate().unwrap();
    let base = InitiatorHandshake::start(
        &p,
        Suite::AesGcm,
        &NETWORK,
        n.m[2].key.static_secret.clone(),
        &b_pub,
        Payload1 {
            roster_epoch: 0,
            roster_head: [0; 8],
            pair_key_id: [0; 8],
            lanes_offered: 1,
            join: false,
            invite_id: [0; 8],
        },
        InitRandom {
            sender_index: 0x5000_0000,
            e_i: eph.static_secret.clone(),
            kem_seed: eph.kem_seed.clone(),
        },
    )
    .unwrap()
    .init()
    .to_vec();
    let mac1_key = k5p::keys::mac1_key(&p, &b_pub);
    let init_k = |k: u32| -> Vec<u8> {
        let mut i = base.clone();
        i[4..8].copy_from_slice(&k.to_le_bytes());
        let mac1 = p.mac(&mac1_key, &[&i[..1368]]).unwrap();
        i[1368..1384].copy_from_slice(&mac1);
        let mac2 = p.mac(&cookie, &[&i[..1384]]).unwrap();
        i[1384..1400].copy_from_slice(&mac2);
        i
    };
    let fragment = |init: &[u8], index: u8, frag_id: u32| -> Vec<u8> {
        let mut f = build_fragment(FragmentOf::Init, 2, index, frag_id, 0, init).unwrap();
        let covered = f.len() - 16;
        let fmac = p.mac(&cookie, &[&f[..covered]]).unwrap();
        f[covered..].copy_from_slice(&fmac);
        k5net_relay::envelope::wrap(send_id, &f)
    };
    let (mut sent, mut k) = (0u64, 0u32);
    let dropped0 = n.m[1].dp.observer().endpoint_counters().dropped;
    let flood = |n: &mut Mesh, k: &mut u32, sent: &mut u64| {
        let init = init_k(0x5000_0001 + *k);
        let fid = 0x5000_0001 + *k;
        for i in 0..2 {
            n.legs[0][2].inject_to_a(&fragment(&init, i, fid));
        }
        n.legs[0][2].inject_to_a(&fragment(&init, 0, 0x6000_0000 + *k));
        *k += 1;
        *sent += 1;
        n.step(1);
    };
    let wall = Instant::now();
    for _ in 0..1_000 {
        flood(&mut n, &mut k, &mut sent);
    }
    let flood_dropped = n.m[1].dp.observer().endpoint_counters().dropped - dropped0;
    eprintln!(
        "EN13 C's first second: {sent} INITs and {sent} lone fragments; B dropped {flood_dropped}"
    );
    assert!(
        flood_dropped >= sent * 9 / 10,
        "the flood reached B and B dropped it: {flood_dropped} of {sent}"
    );
    n.m[0].dp.connect(&hb, n.now).unwrap();
    let t0 = n.now;
    let hs0 = relayed_handshakes(&n, 0, 0);
    while !(normal(&n.m[0].dp, &hb) && normal(&n.m[1].dp, &ha)) {
        assert!(
            n.now < t0 + 10_000 && wall.elapsed() < Duration::from_secs(300),
            "A's handshake with B under C's flood, {} ms after A asked: A put {:?} on its \
             leg; B dropped {} meanwhile",
            n.now - t0,
            n.legs[0][0].relayed_from_b,
            n.m[1].dp.observer().endpoint_counters().dropped - dropped0
        );
        flood(&mut n, &mut k, &mut sent);
    }
    eprintln!(
        "EN13 A's handshake with B completed {} ms after A asked, C's flood going on ({sent} \
         INITs in all); A sent {:?} (INIT, fragments, cookie requests, by type)",
        n.now - t0,
        n.legs[0][0].relayed_from_b
    );
    assert!(
        n.legs[0][0].relayed_from_b[7] > 0
            && n.legs[0][0].relayed_from_b[5] > 0
            && relayed_handshakes(&n, 0, 0) > hs0,
        "A's handshake went as a cookie request and fragments through the hub"
    );
}

/// Relay §4 step 4 and EB4: a flood on a known `path_id` from an address that is not the
/// sender's reaches B with nothing, and the real sender's traffic on that id is unaffected
/// (there is no lockout, §6). A and B talk through the hub. One of A's own data envelopes
/// is copied off A's leg; then for a second 10,000 copies of it reach the hub from B's
/// address (B's leg), 10 a millisecond, while A sends B a packet every millisecond. The
/// hub forwards none of the copies: each fails the source check and is counted on the
/// set. B's K5P sees nothing of them, and every one of A's packets reaches B.
#[test]
fn eb4_a_flood_on_a_known_id_from_a_wrong_address_reaches_b_with_nothing() {
    let mut n = Mesh::new(1, 2, None);
    n.hub_sessions();
    n.a_and_b();
    n.legs[0][0].keep_from_b = true;
    let f = Flow::new(false, false, true);
    let mut r = vec![0u8; 10];
    r.extend_from_slice(&f.packet(1, 0, 0, &[0xE4; 100], false));
    n.m[0].dp.tun_mut().input.push_back(r);
    for _ in 0..20 {
        n.step(1);
    }
    n.legs[0][0].keep_from_b = false;
    let copy = n.legs[0][0]
        .kept_from_b
        .iter()
        .rev()
        .find(|e| e.len() > 12 && e[10] & 7 == 6 && e[11] & 4 == 0)
        .expect("one of A's data envelopes")
        .clone();
    n.m[1].dp.tun_mut().take();
    let set = |n: &Mesh| {
        n.hubs[0]
            .dp
            .observer()
            .relay_hub_view()
            .expect("a hub")
            .sets[0]
            .counters
    };
    let (set0, dropped0) = (set(&n), n.m[1].dp.observer().endpoint_counters().dropped);
    let mut got = 0;
    for ms in 0..1_000u32 {
        for _ in 0..10 {
            n.legs[0][1].inject_to_a(&copy);
        }
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&f.packet(100 + ms as u16, 0, 0, &[0xE5; 100], false));
        n.m[0].dp.tun_mut().input.push_back(r);
        n.step(1);
        got += n.m[1].dp.tun_mut().take().len();
    }
    for _ in 0..20 {
        n.step(1);
        got += n.m[1].dp.tun_mut().take().len();
    }
    let (set1, dropped1) = (set(&n), n.m[1].dp.observer().endpoint_counters().dropped);
    eprintln!(
        "EB4 the set: {} failed the source check, {} forwarded; B's K5P dropped {}; B got {got} of A's 1000",
        set1.source - set0.source,
        set1.forwarded - set0.forwarded,
        dropped1 - dropped0
    );
    assert_eq!(
        set1.source - set0.source,
        10_000,
        "every copy failed the source check"
    );
    assert!(
        set1.forwarded - set0.forwarded < 1_100,
        "the hub forwarded A's own and nothing more: {}",
        set1.forwarded - set0.forwarded
    );
    assert_eq!(dropped1, dropped0, "nothing of the flood reached B's K5P");
    assert_eq!(got, 1_000, "every one of A's packets reached B");
}

/// The hub, of hub `h`'s index, that a relayed path of A's goes through.
fn hub_index(n: &Mesh, v: &PathView) -> Option<usize> {
    let Via::Relayed(r) = v.via else {
        return None;
    };
    let id = n.m[0].dp.observer().relay_hub(r)?;
    n.hubs.iter().position(|h| h.id == id)
}

/// The hub A's data to B goes through now.
fn a_in_use(n: &Mesh) -> Option<usize> {
    let hb = n.m[1].id;
    n.m[0]
        .dp
        .current_path(&hb, n.now)
        .and_then(|v| hub_index(n, &v))
}

/// A and B with a Validated relayed path through each of two hubs.
fn two_hub_pair() -> Mesh {
    let mut n = Mesh::new(2, 2, None);
    let (ha, hb) = (n.m[0].id, n.m[1].id);
    n.hub_sessions();
    n.a_and_b();
    n.busy_until(
        "a Validated relayed path through each hub, each way",
        30,
        |n| {
            validated_relayed(&n.m[0].dp, &hb, n.now).len() == 2
                && validated_relayed(&n.m[1].dp, &ha, n.now).len() == 2
        },
    );
    n
}

/// Paths §5, relay §11 and EB6: a hub, or a box on its leg, that forwards probes and drops
/// data keeps a path looking alive; the sender finds out from the receiver's reports and
/// leaves the path within 3 seconds. A and B have a relayed path through each of two hubs.
/// The leg from the hub A's data goes through to B starts passing probes and dropping the
/// rest; A sends B a packet every 10 ms. A moves to the other hub's path within 3 seconds,
/// and B gets A's packets again.
#[test]
fn eb6_a_hub_that_forwards_probes_and_drops_data_is_left_within_3_seconds() {
    let mut n = two_hub_pair();
    let ha = n.m[0].id;
    let f = Flow::new(false, false, true);
    let mut id = 0u16;
    let mut send = |n: &mut Mesh| {
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&f.packet(id, 0, 0, &[0xE6; 100], false));
        id = id.wrapping_add(1);
        n.m[0].dp.tun_mut().input.push_back(r);
    };
    // Traffic first, so that reports flow and the path in use is settled.
    for _ in 0..300 {
        send(&mut n);
        n.step(10);
    }
    let bad = a_in_use(&n).expect("A's data goes through a hub");
    n.m[1].dp.tun_mut().take();
    n.legs[bad][1].drop_relayed_data_to_b = true;
    let t0 = n.now;
    while a_in_use(&n) == Some(bad) {
        assert!(
            n.now < t0 + 10_000,
            "A still sends through the hub whose leg drops data, {} ms on: {:?}",
            n.now - t0,
            n.m[0].dp.paths_of(&n.m[1].id, n.now)
        );
        send(&mut n);
        n.step(10);
    }
    let left = n.now - t0;
    let probes_passed = validated_relayed(&n.m[0].dp, &n.m[1].id, n.now)
        .iter()
        .any(|v| hub_index(&n, v) == Some(bad));
    eprintln!(
        "EB6 A left the path through hub {bad} {left} ms after its leg began dropping data; \
         that path still Validated by its probes: {probes_passed}"
    );
    assert!(left <= 3_000, "left within 3 seconds: {left} ms");
    assert!(
        a_in_use(&n).is_some(),
        "A's data goes through the other hub"
    );
    n.m[1].dp.tun_mut().take();
    for _ in 0..50 {
        send(&mut n);
        n.step(10);
    }
    for _ in 0..20 {
        n.step(1);
    }
    let got = n.m[1].dp.tun_mut().take().len();
    assert!(got >= 49, "B gets A's packets again: {got} of 50");
    assert!(normal(&n.m[1].dp, &ha));
}

/// EB5: two hubs carry a pair; one is stopped; traffic goes on through the other with no
/// handshake; the stopped hub is started again, and within 30 seconds the pair has a
/// Validated relayed path through it again. A sends B a packet every 10 ms throughout.
/// While hub 0 is stopped (20 s), A's session with B stays the one it had, A sends B no
/// handshake, and after the first 3 seconds (the failover, Paths §5) every packet reaches
/// B.
#[test]
fn eb5_a_hub_stopped_and_started_again_the_pair_goes_on_and_comes_back() {
    let mut n = two_hub_pair();
    let hb = n.m[1].id;
    let f = Flow::new(false, false, true);
    let mut id = 0u16;
    let mut send = |n: &mut Mesh| {
        let mut r = vec![0u8; 10];
        r.extend_from_slice(&f.packet(id, 0, 0, &[0xE7; 100], false));
        id = id.wrapping_add(1);
        n.m[0].dp.tun_mut().input.push_back(r);
    };
    for _ in 0..100 {
        send(&mut n);
        n.step(10);
    }
    let session = n.m[0].dp.endpoint().session(&hb, Slot::Current);
    let hs = relayed_handshakes(&n, 1, 0);
    n.m[1].dp.tun_mut().take();
    n.stop_hub(0);
    let t0 = n.now;
    let (mut sent_late, mut got_late) = (0usize, 0usize);
    while n.now < t0 + 20_000 {
        send(&mut n);
        n.step(10);
        let got = n.m[1].dp.tun_mut().take().len();
        if n.now > t0 + 3_000 {
            sent_late += 1;
            got_late += got;
        }
    }
    eprintln!(
        "EB5 hub 0 stopped 20 s: after the first 3 s B got {got_late} of A's {sent_late}; A's \
         data through hub {:?}",
        a_in_use(&n)
    );
    assert_eq!(
        n.m[0].dp.endpoint().session(&hb, Slot::Current),
        session,
        "A's session with B is the one it had"
    );
    assert_eq!(
        relayed_handshakes(&n, 1, 0),
        hs,
        "A sent B no handshake through the other hub"
    );
    assert!(
        got_late + 2 >= sent_late,
        "every packet reached B: {got_late} of {sent_late}"
    );
    assert_eq!(a_in_use(&n), Some(1));
    n.start_hub(0);
    let t1 = n.now;
    let through_0 = |n: &Mesh| {
        validated_relayed(&n.m[0].dp, &hb, n.now)
            .iter()
            .any(|v| hub_index(n, v) == Some(0))
    };
    while !through_0(&n) {
        assert!(
            n.now < t1 + 30_000,
            "a Validated relayed path through the started hub within 30 s: A's paths {:?}",
            n.m[0].dp.paths_of(&hb, n.now)
        );
        send(&mut n);
        n.step(10);
    }
    eprintln!(
        "EB5 a Validated relayed path through hub 0 again {} ms after it started",
        n.now - t1
    );
}

/// Relay §4 step 7 and EB1: when `remove` is applied at the hub, the hub sends at most one
/// batch per lane of that machine's relayed packets after that step (measured at the
/// hub), and B receives none later than one path delay after that batch. A sends B ten
/// packets a millisecond through the hub; between two of the hub's polls its working state
/// stops admitting A (the entry's `forget`). In this harness the step lands between
/// batches, so the bound is met with none: the hub's leg to B carries no data envelope of
/// A's after it, and B's TUN gets nothing of A's from the next millisecond on. (A remove
/// that lands while a batch is being sent needs the daemon's threads; EN4's replay checks
/// that batch's verdicts.)
#[test]
fn eb1_after_a_remove_at_the_hub_nothing_of_the_machine_is_sent_on() {
    let mut n = Mesh::new(1, 2, None);
    let ha = n.m[0].id;
    n.hub_sessions();
    n.a_and_b();
    let f = Flow::new(false, false, true);
    let mut id = 0u16;
    let mut ten = |n: &mut Mesh| {
        for _ in 0..10 {
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&f.packet(id, 0, 0, &[0xE1; 100], false));
            id = id.wrapping_add(1);
            n.m[0].dp.tun_mut().input.push_back(r);
        }
    };
    let mut got_before = 0;
    for _ in 0..200 {
        ten(&mut n);
        n.step(1);
        got_before += n.m[1].dp.tun_mut().take().len();
    }
    assert!(
        got_before >= 1_900,
        "A's packets reach B: {got_before} of 2000"
    );
    // A's packets of this millisecond are on their way to the hub, and more after.
    ten(&mut n);
    n.m[0].dp.poll(n.now).unwrap();
    let sent0 = n.legs[0][1].relayed_from_a[6];
    let mut oh = n.hubs[0].dp.observer();
    oh.forget(&ha, n.now);
    let mut got_after = Vec::new();
    for _ in 0..100 {
        ten(&mut n);
        n.step(1);
        got_after.push(n.m[1].dp.tun_mut().take().len());
    }
    let sent_after = n.legs[0][1].relayed_from_a[6] - sent0;
    eprintln!(
        "EB1 after the remove at the hub: {sent_after} transport envelopes toward B; B got {:?} in the first 5 ms and {} after",
        &got_after[..5],
        got_after[1..].iter().sum::<usize>()
    );
    assert_eq!(sent_after, 0, "the hub sent nothing of A's after the step");
    assert_eq!(
        got_after[1..].iter().sum::<usize>(),
        0,
        "B got nothing of A's after one path delay (a millisecond here)"
    );
}

/// The largest size of a Validated path of `l` to `peer`, relayed or not.
fn largest_validated(l: &Loop, peer: &[u8; 16], now: u64, relayed: bool) -> Option<usize> {
    l.paths_of(peer, now)
        .iter()
        .filter(|v| v.state == State::Validated && matches!(v.via, Via::Relayed(_)) == relayed)
        .map(|v| v.size)
        .max()
}

/// Relay §5 ("the hub's figure is never more than its own forwarding admits"), §6 and
/// EN43. The hub's link is 8 Mbit/s (1 ms of it is 1,000 bytes) and its per-set bucket is
/// set 1,000 bytes deep; every path may be confirmed up to 8,944, so the hub's figure for
/// the pair is 4,000. On an idle hub one envelope of 4,010 bytes from A is forwarded to B:
/// the queue and the set's bucket each hold one datagram of the largest size the hub
/// forwards, whatever they were set to. The hub's status shows the bucket's depth as set
/// (1,000) and as used (4,010).
#[test]
fn en43_the_figure_is_forwardable_whatever_the_hubs_limits_are_set_to() {
    let relay = k5net_relay::hub::Config {
        link_rate: 8_000_000,
        depth: 1_000,
        ..k5net_relay::hub::Config::default()
    };
    let mut n = Mesh::with_relay(1, 2, Some(8944), relay);
    let (ha, hb, hh) = (n.m[0].id, n.m[1].id, n.hubs[0].id);
    n.hub_sessions();
    n.until("the hub's sizes: 8944 toward each member", 30, |n| {
        largest_validated(&n.hubs[0].dp, &ha, n.now, false) == Some(8944)
            && largest_validated(&n.hubs[0].dp, &hb, n.now, false) == Some(8944)
    });
    n.m[0].dp.connect(&hb, n.now).unwrap();
    n.busy_until(
        "a relayed path of 4000 each way, the figure 4000",
        60,
        |n| {
            n.m[0].dp.observer().relay_held(&hh, &hb).map(|h| h.size) == Some(4000)
                && largest_validated(&n.m[0].dp, &hb, n.now, true) == Some(4000)
                && largest_validated(&n.m[1].dp, &ha, n.now, true) == Some(4000)
        },
    );
    for _ in 0..50 {
        n.step(1);
    }
    n.m[1].dp.tun_mut().take();
    let v = n.hubs[0].dp.observer().relay_hub_view().expect("a hub");
    assert_eq!((v.config.depth, v.sets[0].depth), (1_000, 4_010));
    let limit0 = v.sets[0].counters.limit;
    // One full-size packet: 4,000 − 32 bytes inside, a 4,010-byte envelope.
    assert_eq!(n.m[0].dp.inner_max(&hb), Some(3968));
    let pkt = Flow::new(false, false, true).packet(9, 0, 0, &[0xE3; 3968 - 28], false);
    let mut r = vec![0u8; 10];
    r.extend_from_slice(&pkt);
    n.m[0].dp.tun_mut().input.push_back(r);
    for _ in 0..20 {
        n.step(1);
    }
    let v = n.hubs[0].dp.observer().relay_hub_view().expect("a hub");
    assert_eq!(
        n.m[1].dp.tun_mut().take(),
        vec![pkt],
        "the 4,010-byte envelope was forwarded"
    );
    assert_eq!(
        v.sets[0].counters.limit, limit0,
        "nothing over the set's bucket"
    );
    let words = k5net_daemon::control::relay_hub_words(&v);
    eprintln!("EN43 {words:?}");
    assert!(
        words.iter().any(|w| w
            == "relay hub relay-depth: set 1000, in use 4010: raised to one datagram of the \
                largest size the hub forwards (relay §5)"),
        "{words:?}"
    );
}

/// Member `m`'s current session with the other member: its index, if it is normal.
fn session_of(n: &Mesh, m: usize) -> Option<u32> {
    let other = n.m[1 - m].id;
    match n.m[m].dp.endpoint().session(&other, Slot::Current) {
        Some((i, Kind::Normal)) => Some(i),
        _ => None,
    }
}

/// The hub of member `m`'s relayed path `v`.
fn hub_of(n: &Mesh, m: usize, v: &PathView) -> Option<usize> {
    let Via::Relayed(r) = v.via else {
        return None;
    };
    let id = n.m[m].dp.observer().relay_hub(r)?;
    n.hubs.iter().position(|h| h.id == id)
}

/// The state of member `m`'s relayed path to the other through hub `h`.
fn path_through(n: &Mesh, m: usize, h: usize) -> Option<State> {
    let other = n.m[1 - m].id;
    n.m[m]
        .dp
        .paths_of(&other, n.now)
        .iter()
        .find(|v| hub_of(n, m, v) == Some(h))
        .map(|v| v.state)
}

/// PN56's world: two members with a relayed path through each of two hubs and no direct
/// one; their normal session Established at the instant returned. Also the member that
/// initiated it (the rows' A: it starts the rekey at `REKEY_AFTER`, K5P §5), and the hub
/// whose path is first in that member's own order (paths §9: "Among paths of one rank the
/// order is the machine's own"), the rows' H1.
fn pn56_pair() -> (Mesh, u64, usize, usize) {
    pn56_pair_with(None)
}

/// [`pn56_pair`], every path confirmed up to `ceiling` at most.
fn pn56_pair_with(ceiling: Option<usize>) -> (Mesh, u64, usize, usize) {
    let mut n = Mesh::new(2, 2, ceiling);
    let (ha, hb) = (n.m[0].id, n.m[1].id);
    n.hub_sessions();
    let hs = |n: &Mesh, m: usize| relayed_handshakes(n, 0, m) + relayed_handshakes(n, 1, m);
    // A alone asks (B is given no packet for A until the session is up), so A initiates.
    n.m[0].dp.connect(&hb, n.now).unwrap();
    n.until("a normal session between the members", 60, |n| {
        session_of(n, 0).is_some() && session_of(n, 1).is_some()
    });
    let t0 = n.now;
    let ini = match (hs(&n, 0) > 0, hs(&n, 1) > 0) {
        (true, false) => 0,
        (false, true) => 1,
        x => panic!("one initiator: handshakes sent by A and B {x:?}"),
    };
    n.busy_until(
        "a Validated relayed path through each hub, each way",
        30,
        |n| {
            validated_relayed(&n.m[0].dp, &hb, n.now).len() == 2
                && validated_relayed(&n.m[1].dp, &ha, n.now).len() == 2
        },
    );
    let other = n.m[1 - ini].id;
    let first = relayed(&n.m[ini].dp, &other, n.now)
        .first()
        .and_then(|v| hub_of(&n, ini, v))
        .expect("the initiator's first relayed path");
    (n, t0, ini, first)
}

/// Member `m` sends the other one IP packet; the clock moves 100 ms. What the other's TUN
/// got meanwhile.
fn tick_100(n: &mut Mesh, m: usize, id: &mut u16) -> usize {
    let mut r = vec![0u8; 10];
    r.extend_from_slice(&Flow::new(false, false, m == 0).packet(*id, 0, 0, &[0xE8; 100], false));
    *id = id.wrapping_add(1);
    n.m[m].dp.tun_mut().input.push_back(r);
    let mut got = 0;
    for _ in 0..10 {
        n.step(10);
        got += n.m[1 - m].dp.tun_mut().take().len();
    }
    got
}

/// Paths §9 (draft 26) and PN56 (a): H1, first in A's order (A: the member that initiated
/// the pair's session), stops 10 s after the session is Established and stays down until
/// 200 s. A's next request on H1's path goes unanswered and the path goes to Probing long
/// before 120 s; the INIT of `REKEY_AFTER` goes on H2's path, the only one Validated or
/// Suspect, and is answered there. The pair holds a session when the old one's age
/// reaches `REJECT_AFTER` (180 s), and A's packets go on reaching B.
#[test]
fn pn56_a_with_one_hub_down_the_rekey_goes_on_the_other_hubs_path() {
    let (mut n, t0, a, h1) = pn56_pair();
    let h2 = 1 - h1;
    let mut id = 0u16;
    while n.now < t0 + 10_000 {
        tick_100(&mut n, a, &mut id);
    }
    n.stop_hub(h1);
    let (hs1, hs2) = (relayed_handshakes(&n, h1, a), relayed_handshakes(&n, h2, a));
    let failed0 = n.m[a].dp.stats().send_failed_handshake;
    let old = session_of(&n, a);
    let mut at_init = None;
    let (mut sent, mut got) = (0usize, 0usize);
    while n.now < t0 + 200_000 {
        let g = tick_100(&mut n, a, &mut id);
        if n.now > t0 + 13_000 {
            sent += 1;
            got += g;
        }
        if at_init.is_none()
            && relayed_handshakes(&n, h1, a) + relayed_handshakes(&n, h2, a) > hs1 + hs2
        {
            let other = n.m[1 - a].id;
            let order: Vec<_> = relayed(&n.m[a].dp, &other, n.now)
                .iter()
                .map(|v| (hub_of(&n, a, v), v.state))
                .collect();
            eprintln!("PN56 (a) A's relayed paths at the rekey, in its order: {order:?}");
            at_init = Some((n.now - t0, path_through(&n, a, h1), path_through(&n, a, h2)));
        }
        if (n.now - t0) % 10_000 < 100 {
            assert!(
                session_of(&n, a).is_some(),
                "A holds a normal session with B at {} ms",
                n.now - t0
            );
        }
    }
    let (t_init, s1, s2) = at_init.expect("A's rekey handshake");
    eprintln!(
        "PN56 (a) the rekey's first handshake at {t_init} ms: H1's path {s1:?}, H2's {s2:?}; \
         A sent {} through H1 and {} through H2 since H1 stopped; B got {got} of {sent}",
        relayed_handshakes(&n, h1, a) - hs1,
        relayed_handshakes(&n, h2, a) - hs2
    );
    assert_eq!(
        s1,
        Some(State::Probing),
        "H1's path was Probing at the rekey"
    );
    // The INIT of `REKEY_AFTER` itself went on H2's path: one sent toward H1 would not
    // reach its leg (A has no path to a hub that stopped), but would be lost at A.
    assert!(
        (120_000..120_500).contains(&t_init),
        "the rekey's first INIT on H2's path at 120 s, not a resend: {t_init} ms"
    );
    assert_eq!(
        n.m[a].dp.stats().send_failed_handshake,
        failed0,
        "no handshake message was lost at A"
    );
    assert_eq!(
        relayed_handshakes(&n, h1, a),
        hs1,
        "no INIT went on H1's path"
    );
    assert!(
        relayed_handshakes(&n, h2, a) > hs2,
        "the rekey went on H2's path"
    );
    assert!(
        session_of(&n, a).is_some_and(|s| Some(s) != old),
        "a new session, held at 200 s"
    );
    assert!(session_of(&n, 1 - a).is_some());
    assert!(
        got + 3 >= sent,
        "A's packets reached B throughout: {got} of {sent}"
    );
}

/// Paths §9 (draft 26) and PN56 (b): H1, first in A's order, stops just before the rekey,
/// so at the rekey (120 s) both paths are still Validated and H1's is first. (The row stops
/// it at 118 s, A's data going through H2. Here A's data may go through H1, whose path in
/// use is probed every second, and goes to Probing within 2 s of the stop; so H1 stops at
/// 119.8 s, before any probe of it can have gone unanswered.) The INIT of 120 s goes on H1's path and is lost; the
/// resend at 121 s goes on H2's path, the RESP comes through it, and the new session is
/// Established at A within 2 s of the first INIT.
#[test]
fn pn56_b_a_stale_validated_path_takes_one_init_and_the_resend_moves_on() {
    pn56_b(None);
}

/// PN56 (b) on relayed paths of 1,232 bytes (paths draft 27): every transmission is a
/// cookie request or INIT fragments (K5P §4.8). The resend at 121 s is built for H2's
/// path, by H2's name's own cookie and `small_path` mark: K5P is told the new target
/// before the tick that sends it (`Endpoint::handshake_resends_due`). Stated limits (K5P,
/// draft 27): a handshake that went to fragments stays in fragments on an address with a
/// held cookie even if that address is not marked small; and a cookie reply that arrives
/// after the target moved is stored under the new target, so the next INIT there draws a
/// fresh cookie reply.
#[test]
fn pn56_b_fragmented_the_resend_is_built_for_the_next_path() {
    pn56_b(Some(1232));
}

/// PN56 (b), paths confirmed up to `ceiling`.
fn pn56_b(ceiling: Option<usize>) {
    let (mut n, t0, a, h1) = pn56_pair_with(ceiling);
    let h2 = 1 - h1;
    let mut id = 0u16;
    while n.now < t0 + 119_800 {
        tick_100(&mut n, a, &mut id);
    }
    n.stop_hub(h1);
    let (hs1, hs2) = (relayed_handshakes(&n, h1, a), relayed_handshakes(&n, h2, a));
    let old = session_of(&n, a);
    let mut first = None;
    while session_of(&n, a) == old {
        assert!(
            n.now < t0 + 130_000,
            "A's rekey with B: A sent {} through H1 and {} through H2",
            relayed_handshakes(&n, h1, a) - hs1,
            relayed_handshakes(&n, h2, a) - hs2
        );
        n.step(10);
        let (x, y) = (relayed_handshakes(&n, h1, a), relayed_handshakes(&n, h2, a));
        if first.is_none() && x + y > hs1 + hs2 {
            first = Some((
                n.now,
                (path_through(&n, a, h1), path_through(&n, a, h2)),
                (x - hs1, y - hs2),
            ));
        }
    }
    let (t_init, states, on) = first.expect("the rekey's first INIT");
    let done = n.now;
    eprintln!(
        "PN56 (b) the rekey's first INIT at {} ms (H1's and H2's paths {states:?}; on each \
         {on:?}); the new session {} ms after it; A sent {} through H1 and {} through H2",
        t_init - t0,
        done - t_init,
        relayed_handshakes(&n, h1, a) - hs1,
        relayed_handshakes(&n, h2, a) - hs2
    );
    assert_eq!(
        states,
        (Some(State::Validated), Some(State::Validated)),
        "both paths Validated at the rekey"
    );
    assert_eq!(on, (1, 0), "the first INIT went on H1's path");
    assert!(
        relayed_handshakes(&n, h2, a) > hs2,
        "the resend went on H2's path"
    );
    assert!(
        done - t_init < 2_000,
        "Established within 2 s of the first INIT: {} ms",
        done - t_init
    );
}

/// EB5 with a long stop, and paths §9 (draft 26): hub 0 stays down 300 s, past the pair's
/// `REKEY_AFTER` and `REJECT_AFTER`. The pair keeps a session the whole time, its rekeys
/// going through hub 1, and A's packets keep reaching B.
#[test]
fn eb5_a_hub_down_300_seconds_the_pair_keeps_a_session_through_the_other() {
    let (mut n, t0, a, _) = pn56_pair();
    let mut id = 0u16;
    while n.now < t0 + 5_000 {
        tick_100(&mut n, a, &mut id);
    }
    n.stop_hub(0);
    let t1 = n.now;
    let first = session_of(&n, a);
    let (mut sent, mut got) = (0usize, 0usize);
    while n.now < t1 + 300_000 {
        let g = tick_100(&mut n, a, &mut id);
        if n.now > t1 + 3_000 {
            sent += 1;
            got += g;
        }
        if (n.now - t1) % 10_000 < 100 {
            assert!(
                session_of(&n, a).is_some(),
                "A holds a normal session with B {} ms into the stop",
                n.now - t1
            );
        }
    }
    eprintln!(
        "EB5 300 s: B got {got} of A's {sent} after the first 3 s; A's session {:?} (first {first:?})",
        session_of(&n, a)
    );
    assert!(
        session_of(&n, a).is_some() && session_of(&n, a) != first,
        "rekeyed, and held"
    );
    assert!(session_of(&n, 1 - a).is_some());
    assert!(
        got + 5 >= sent,
        "A's packets kept reaching B: {got} of {sent}"
    );
}

/// Relay §6 (draft 26) and EN42: a slow link keeps its rate. H's `link-rate` is 8 Mbit/s
/// (1,000 bytes a millisecond); every leg carries 1,472 bytes, so the pair's figure is 1440
/// and the queue's bound 1,450 (`max(figure + 10, 1322)`, over 1 ms of the rate). A sends
/// B envelopes of 1,400 bytes at 16 Mbit/s for 10 seconds. In every second H forwards at
/// most the rate plus one queue's bound plus 1 ms of the rate (1,002,450 bytes) and, the
/// queue never empty, at least nine tenths of the rate (900,000 bytes); it drops and
/// counts the rest, and sends A nothing about the drops. (The reference lists which
/// envelopes go; this clock cannot place the link's 0.7 ms spacing, so the counts and both
/// bounds are checked instead.)
#[test]
fn en42_a_slow_link_forwards_at_its_rate_and_never_nothing() {
    let relay = k5net_relay::hub::Config {
        link_rate: 8_000_000,
        rate: 1_000_000_000,
        depth: 1 << 26,
        ..k5net_relay::hub::Config::default()
    };
    let mut n = Mesh::with_relay(1, 2, Some(1472), relay);
    let (ha, hb, hh) = (n.m[0].id, n.m[1].id, n.hubs[0].id);
    n.hub_sessions();
    n.m[0].dp.connect(&hb, n.now).unwrap();
    n.busy_until(
        "a relayed path of 1440 each way, the figure 1440",
        60,
        |n| {
            n.m[0].dp.observer().relay_held(&hh, &hb).map(|h| h.size) == Some(1440)
                && largest_validated(&n.m[0].dp, &hb, n.now, true) == Some(1440)
                && largest_validated(&n.m[1].dp, &ha, n.now, true) == Some(1440)
        },
    );
    for _ in 0..50 {
        n.step(1);
    }
    n.m[1].dp.tun_mut().take();
    let link0 = n.hubs[0]
        .dp
        .observer()
        .relay_hub_view()
        .expect("a hub")
        .loop_counts;
    let frames0 = n.m[0].dp.observer().relay_counts().0.frames_in;
    // 1,400-byte envelopes: 1,358 bytes inside (32 of K5P, 10 of the envelope).
    let f = Flow::new(false, false, true);
    let (mut owed, mut id, mut sent) = (0u64, 0u16, 0u64);
    let mut per_second = vec![0u64; 10];
    for ms in 0..10_000u64 {
        owed += 2_000;
        while owed >= 1_400 {
            owed -= 1_400;
            let mut r = vec![0u8; 10];
            r.extend_from_slice(&f.packet(id, 0, 0, &[0xE4; 1_330], false));
            id = id.wrapping_add(1);
            n.m[0].dp.tun_mut().input.push_back(r);
            sent += 1;
        }
        n.step(1);
        per_second[(ms / 1_000) as usize] += n.m[1]
            .dp
            .tun_mut()
            .take()
            .iter()
            .filter(|p| p.len() == 1_358)
            .count() as u64;
    }
    let link = n.hubs[0]
        .dp
        .observer()
        .relay_hub_view()
        .expect("a hub")
        .loop_counts;
    let bytes: Vec<u64> = per_second.iter().map(|c| c * 1_400).collect();
    eprintln!(
        "EN42 A sent {sent}; B got by second {per_second:?} ({bytes:?} bytes); link queued {}, \
         sent {}, dropped {}",
        link.link_queued - link0.link_queued,
        link.link_sent - link0.link_sent,
        link.link_dropped - link0.link_dropped
    );
    for (s, b) in bytes.iter().enumerate() {
        assert!(
            *b <= 1_002_450,
            "second {s}: {b} bytes, over the upper rule"
        );
        assert!(
            *b >= 900_000,
            "second {s}: {b} bytes, under nine tenths of the rate"
        );
    }
    assert!(
        link.link_dropped > link0.link_dropped,
        "the rest dropped and counted"
    );
    assert_eq!(
        n.m[0].dp.observer().relay_counts().0.frames_in,
        frames0,
        "H sent A nothing about the drops"
    );
}

/// Paths §9 (draft 27): a resend is told by its cause, K5P's §9.1 timer, and not by the
/// clock. Relayed paths of 1,232 bytes through two hubs, every leg 130 ms each way, so a
/// relayed round trip is 520 ms. A's first handshake with B: its cookie request goes on
/// one relayed path; the cookie reply comes back after more than 500 ms; the INIT
/// fragments that answer it go on the same path, the one the cookie request went on,
/// before any resend (1 s). A rule that took a handshake datagram some 500 ms after the
/// transmission's first for a resend would put them on the other path, under the wrong
/// cookie. (The resend at 1 s goes on the other path as the ranking says; then the RESP
/// to the first transmission may still come, and the CONF goes back on its path.)
#[test]
fn a_cookie_reply_slower_than_500_ms_is_answered_on_its_own_path() {
    let mut n = Mesh::new(2, 2, Some(1232));
    for row in &mut n.legs {
        for p in row {
            p.delay_ms = 130;
        }
    }
    let (ha, hb) = (n.m[0].id, n.m[1].id);
    n.hub_sessions();
    let cr = |n: &Mesh, h: usize| n.legs[h][0].relayed_from_b[7];
    let frags = |n: &Mesh, h: usize| n.legs[h][0].relayed_from_b[5];
    let (c0, f0) = ([cr(&n, 0), cr(&n, 1)], [frags(&n, 0), frags(&n, 1)]);
    n.m[0].dp.connect(&hb, n.now).unwrap();
    let mut first_cr = None;
    let mut first_frag = None;
    let t0 = n.now;
    while first_frag.is_none() {
        assert!(
            n.now < t0 + 20_000,
            "A's INIT fragments: cookie requests {:?}, fragments {:?}",
            [cr(&n, 0) - c0[0], cr(&n, 1) - c0[1]],
            [frags(&n, 0) - f0[0], frags(&n, 1) - f0[1]]
        );
        n.step(1);
        if first_cr.is_none() {
            first_cr = (0..2).find(|&h| cr(&n, h) > c0[h]).map(|h| (h, n.now));
        }
        first_frag = (0..2).find(|&h| frags(&n, h) > f0[h]).map(|h| (h, n.now));
    }
    let ((h_cr, t_cr), (h_frag, t_frag)) =
        (first_cr.expect("a cookie request"), first_frag.unwrap());
    eprintln!(
        "SLOW the cookie request through hub {h_cr} at {} ms, the answering fragments through \
         hub {h_frag} {} ms after it",
        t_cr - t0,
        t_frag - t_cr
    );
    assert!(
        (500..1_000).contains(&(t_frag - t_cr)),
        "the cookie reply took over 500 ms, and the fragments came before the resend: {} ms",
        t_frag - t_cr
    );
    assert_eq!(
        h_frag, h_cr,
        "the answering INIT went on the cookie request's path"
    );
    n.until("A and B's session", 20, |n| {
        normal(&n.m[0].dp, &hb) && normal(&n.m[1].dp, &ha)
    });
}
