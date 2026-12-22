//! Policy §2 through real handshakes (`spec/k5net-policy-v1.md`, AN13 and AN28; AC4): a
//! machine admits the peers its node admits, and the node asks `k5control::policy::row`
//! (§2's table) over the working state's rules. Here each responder is given exactly the
//! peers that row allows, over §8's rules R1 to R5 and roles, and the initiator is a
//! machine that knows the responder's address and keys (a static peer: a compromised
//! daemon that tries anyway). The handshakes are real, through loops on loopback and a
//! forwarder that counts what each end puts on the wire.
//!
//! - AN13: E (role 3, no rule names it) sends B an INIT; D (the signer's machine) sends
//!   B one; B sends D one. None is answered: no RESP comes back and no session exists at
//!   either end. A (role 1, R1 lets it reach anyone) to B, the control run, makes a
//!   session.
//! - AN28: at hub H, B's handshake and D's make normal sessions (at a hub `admit` is the
//!   control plane's answer alone, §2), and a suspended member's makes K5P §2's door, a
//!   control-only session.
//!
//! What these do not show: D's heartbeat reaching B through a hub (AN13's last clause),
//! which is the control plane's relaying (k5-node's hub tests), not a handshake.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;
#[path = "policy_fleet/file.rs"]
mod fleet_file;
#[path = "policy_fleet/oracle.rs"]
mod oracle;

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use common::*;
use k5control::state::Rule;
use k5net_daemon::Peer;
use k5net_daemon::dataplane::{Dataplane, Settings};
use k5net_daemon::keyfile::NodeKey;
use k5net_daemon::node::run::Plane;
use k5net_daemon::node::{HubAddr, Lease, PeerRecord};
use k5net_daemon::random::OsEntropy;
use k5p::session::{Kind, Slot};
use k5p_crypto::RustCrypto;

type Loop = Dataplane<FakeTun, OsEntropy>;

const BOTH: Lease = Lease {
    direct: true,
    relayed: true,
};

/// §8's roles: A 1, B 2, C 4, D 5 (the signer's machine), E 3.
const A: u8 = 1;
const B: u8 = 2;
const D: u8 = 5;
const E: u8 = 3;

/// §8's rules R1 to R5: {role 1 → any, TCP 22}, {role 4 → role 2, TCP 443}, {role 1 →
/// any, ICMP}, {member A → member B, UDP 5000-5010} (by role here: A is the one member
/// of role 1), {role 4 → role 2, `proto` 0, 8443}.
fn rules() -> Vec<Rule> {
    let role = |r: u8| {
        let mut w = [0u8; 16];
        w[0] = r;
        w
    };
    let rule = |from_kind, from, to_kind, to, proto, lo, hi| Rule {
        from_kind,
        from,
        to_kind,
        to,
        proto,
        port_lo: lo,
        port_hi: hi,
    };
    vec![
        rule(1, role(1), 0, [0; 16], 6, 22, 22),
        rule(1, role(4), 1, role(2), 6, 443, 443),
        rule(1, role(1), 0, [0; 16], 1, 0, 0),
        rule(1, role(1), 1, role(2), 17, 5000, 5010),
        rule(1, role(4), 1, role(2), 0, 8443, 8443),
    ]
}

struct Machine {
    dp: Loop,
    key: NodeKey,
    id: [u8; 16],
    real: SocketAddr,
    virt: SocketAddr,
    role: u8,
    hub: bool,
}

/// A machine; `peers` are its static peers (an initiator that knows its target).
fn machine(last: u8, role: u8, hub: bool, key: NodeKey, peers: Vec<Peer>) -> Machine {
    let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
    s.hub = hub;
    let dp = Dataplane::new(
        &key,
        s,
        FakeTun::default(),
        &["127.0.0.1:0".parse().unwrap()],
        peers,
        OsEntropy,
        0,
    )
    .unwrap();
    let real = dp.local_addrs()[0];
    Machine {
        id: key.peer_id,
        dp,
        key,
        real,
        virt: SocketAddr::from(([198, 19, 0, last], real.port())),
        role,
        hub,
    }
}

fn inner(m: &Machine) -> [u8; 4] {
    match m.virt.ip() {
        IpAddr::V4(a) => {
            let o = a.octets();
            [198, 18, 0, o[3]]
        }
        IpAddr::V6(_) => unreachable!("the machines' addresses are IPv4"),
    }
}

fn record(m: &Machine) -> PeerRecord {
    let p = RustCrypto;
    let hub_addr = m.hub.then(|| match m.virt.ip() {
        IpAddr::V4(a) => HubAddr {
            addr4: a.octets(),
            port4: m.virt.port(),
            addr6: [0; 16],
            port6: 0,
        },
        IpAddr::V6(_) => unreachable!("the machines' addresses are IPv4"),
    });
    PeerRecord {
        hub: m.hub,
        role: if m.hub { 0 } else { m.role },
        static_key: m.key.static_public(&p),
        kem_key: m.key.kem(&p).ek.to_vec().into_boxed_slice(),
        suites: 3,
        v4: if m.hub { [0; 4] } else { inner(m) },
        v6: [0; 16],
        hub_addr,
    }
}

/// Whether the node at `me` admits `peer`: §2's row over R1 to R5, as the node asks it.
fn row_allows(me: &Machine, peer: &Machine) -> bool {
    row_allows_under(&rules(), me, peer)
}

/// The same over `rules`.
fn row_allows_under(rules: &[Rule], me: &Machine, peer: &Machine) -> bool {
    let roles = [(me.id, me.role, me.hub), (peer.id, peer.role, peer.hub)];
    k5control::policy::row(
        rules,
        |p| {
            roles
                .iter()
                .find(|(id, _, hub)| id == p && !hub)
                .map(|(_, r, _)| *r)
        },
        |p| roles.iter().any(|(id, _, hub)| id == p && *hub),
        &me.id,
        &peer.id,
    )
    .allows()
}

fn normal(l: &Loop, peer: &[u8; 16]) -> bool {
    matches!(
        l.endpoint().session(peer, Slot::Current),
        Some((_, Kind::Normal))
    )
}

/// Each session `l` holds with `p`, by kind.
fn kinds(l: &Loop, p: &[u8; 16]) -> Vec<Kind> {
    Slot::ALL
        .iter()
        .filter_map(|s| l.endpoint().session(p, *s).map(|(_, k)| k))
        .collect()
}

/// An initiator `from` (knowing `to` as a static peer, through a forwarder) and a
/// responder `to` that admits `from` only if its node's row does.
struct Try {
    from: Machine,
    to: Machine,
    wire: Proxy,
    now: u64,
}

fn attempt(from_role: u8, to_role: u8) -> Try {
    attempt_under(&rules(), from_role, to_role)
}

/// The same, the responder's node asking its row over `rules`.
fn attempt_under(rules: &[Rule], from_role: u8, to_role: u8) -> Try {
    let (kf, kt) = (NodeKey::generate().unwrap(), NodeKey::generate().unwrap());
    let to_id = kt.peer_id;
    let mut wire = Proxy::new();
    let p = RustCrypto;
    let mut to = machine(2, to_role, false, kt, Vec::new());
    let target = Peer {
        id: to_id,
        static_key: to.key.static_public(&p),
        kem_key: Box::new(to.key.kem(&p).ek),
        endpoint: wire.addr(),
        also: Vec::new(),
        inner: vec![IpAddr::from(inner(&to))],
        path_size: 1400,
    };
    let from = machine(1, from_role, false, kf, vec![target]);
    wire.a = from.real;
    wire.b = to.real;
    let at = wire.addr();
    to.dp
        .set_address_map(vec![(to.real, to.virt), (at, from.virt)], 0);
    let mut ot = to.dp.observer();
    let admitted: Vec<[u8; 16]> = if row_allows_under(rules, &to, &from) {
        ot.admit(&from.id, &record(&from), false, BOTH, 0);
        vec![from.id]
    } else {
        Vec::new()
    };
    ot.ready(&NETWORK, &admitted, 0);
    Try {
        from,
        to,
        wire,
        now: 0,
    }
}

impl Try {
    fn step(&mut self, ms: u64) {
        for _ in 0..ms {
            self.now += 1;
            for _ in 0..2 {
                self.from.dp.poll(self.now).unwrap();
                self.to.dp.poll(self.now).unwrap();
                std::thread::sleep(Duration::from_micros(50));
                self.wire.pump();
            }
        }
    }

    /// The initiator starts by hand; then `secs` of the clock: whether the initiator
    /// holds a session of any kind with the responder (the INIT was answered: two members
    /// with no hub have no path to finish a pair-key exchange, so a first contact stays
    /// restricted, §8.5), and what each put on the wire (INITs from the initiator, RESPs
    /// from the responder).
    fn run(&mut self, secs: u64) -> (bool, u64, u64) {
        let to = self.to.id;
        self.from
            .dp
            .observer()
            .connect_by_hand(&to, self.now)
            .unwrap();
        let (until, t0) = (self.now + secs * 1000, Instant::now());
        while self.now < until && t0.elapsed() < Duration::from_secs(60) {
            if !kinds(&self.from.dp, &to).is_empty() {
                break;
            }
            self.step(10);
        }
        let answered = !kinds(&self.from.dp, &to).is_empty();
        (
            answered,
            self.wire.types_from_a[1],
            self.wire.types_from_b[2],
        )
    }
}

/// AN13: E to B, D to B and B to D are never answered; A to B, the control, is.
#[test]
fn an13_a_pair_the_row_refuses_has_no_handshake_answered() {
    let mut control = attempt(A, B);
    assert!(row_allows(&control.to, &control.from), "B admits A (R1)");
    let (session, inits, resps) = control.run(5);
    assert!(session, "B answers A: A holds a session with B");
    assert!(inits >= 1 && resps >= 1, "INIT {inits}, RESP {resps}");
    for (from, to, who) in [(E, B, "E to B"), (D, B, "D to B"), (B, D, "B to D")] {
        let mut t = attempt(from, to);
        assert!(!row_allows(&t.to, &t.from), "{who}: the row says no");
        let dropped = t.to.dp.observer().endpoint_counters().dropped;
        let (session, inits, resps) = t.run(5);
        assert!(!session, "{who}: no session");
        assert!(inits >= 1, "{who}: the INIT went");
        assert_eq!(resps, 0, "{who}: never answered");
        assert!(
            kinds(&t.to.dp, &t.from.id).is_empty(),
            "{who}: none at the responder"
        );
        assert!(
            t.to.dp.observer().endpoint_counters().dropped > dropped,
            "{who}: dropped and counted"
        );
    }
}

/// the fleet policy (the tests' copy of dist/v0.1/fleet-policy.conf): for every
/// ordered pair of roles, the responder's row admits the initiator exactly when the
/// oracle says some row connects the two (policy §2), and through real handshakes the
/// INIT is answered exactly then. Two laptops, and the signer's machine with any member
/// either way, get no answer, no session at either end, and a counted drop.
#[test]
fn the_fleet_policy_gives_a_session_to_exactly_the_pairs_it_connects() {
    use oracle::Role;
    let rules = fleet_file::rules(oracle::SERVICE);
    let mut refused = 0;
    for from in Role::ALL {
        for to in Role::ALL {
            let who = format!("{from:?} to {to:?}");
            let want = oracle::may_talk(from, to);
            let mut t = attempt_under(&rules, from.number(), to.number());
            assert_eq!(
                row_allows_under(&rules, &t.to, &t.from),
                want,
                "{who}: the row"
            );
            let dropped = t.to.dp.observer().endpoint_counters().dropped;
            let (session, inits, resps) = t.run(5);
            assert!(inits >= 1, "{who}: the INIT went");
            if want {
                assert!(session && resps >= 1, "{who}: answered (RESP {resps})");
            } else {
                refused += 1;
                assert!(!session, "{who}: no session");
                assert_eq!(resps, 0, "{who}: never answered");
                assert!(
                    kinds(&t.to.dp, &t.from.id).is_empty(),
                    "{who}: none at the responder"
                );
                assert!(
                    t.to.dp.observer().endpoint_counters().dropped > dropped,
                    "{who}: dropped and counted"
                );
            }
        }
    }
    // Laptop to laptop, and the signer with each of the five, both ways (less the one
    // signer to signer counted twice): 1 + 2 * 5 - 1.
    assert_eq!(refused, 10);
}

/// AN28: at hub H, B's and D's handshakes make normal sessions (at a hub `admit` is the
/// control plane's answer alone, §2). A third member holds a pair key with H (a normal
/// session first); H is then told it is suspended, which erases its session there (K5P
/// §2), and the member's next handshake, which names the pair key, makes the door's
/// control-only session at H and no normal one.
#[test]
fn an28_at_a_hub_members_and_the_signer_get_sessions_and_a_suspended_member_the_door() {
    let mut h = machine(10, 0, true, NodeKey::generate().unwrap(), Vec::new());
    let mut ms = vec![
        machine(1, B, false, NodeKey::generate().unwrap(), Vec::new()),
        machine(2, D, false, NodeKey::generate().unwrap(), Vec::new()),
        machine(3, A, false, NodeKey::generate().unwrap(), Vec::new()),
    ];
    let mut map = vec![(h.real, h.virt)];
    map.extend(ms.iter().map(|m| (m.real, m.virt)));
    h.dp.set_address_map(map, 0);
    let mut oh = h.dp.observer();
    let rec_h = record(&h);
    for m in ms.iter_mut() {
        assert!(
            row_allows(&h, m),
            "at a hub, the control plane's answer alone"
        );
        oh.admit(&m.id, &record(m), false, BOTH, 0);
        m.dp.set_address_map(vec![(m.real, m.virt), (h.real, h.virt)], 0);
        let mut om = m.dp.observer();
        om.admit(&h.id, &rec_h, false, BOTH, 0);
        om.ready(&NETWORK, &[h.id], 0);
    }
    let ids: Vec<[u8; 16]> = ms.iter().map(|m| m.id).collect();
    oh.ready(&NETWORK, &ids, 0);
    let (sid, rec_s, hid) = (ms[2].id, record(&ms[2]), h.id);
    let mut w = Hub { h, ms, now: 0 };
    w.until("a normal session for each at H", |w| {
        w.ms.iter().all(|m| normal(&w.h.dp, &m.id))
    });
    // The third is suspended: H erases its session and keeps the pair key.
    oh.admit(&sid, &rec_s, true, BOTH, w.now);
    w.until("its session erased at H", |w| {
        kinds(&w.h.dp, &sid).is_empty()
    });
    // Its next handshake is the row's: the member's own first one is over (its normal
    // session with H, its ACK taken), else a start by hand is refused as busy.
    w.until("the member's own handshake with H over", |w| {
        normal(&w.ms[2].dp, &hid) && w.ms[2].dp.endpoint().handshake_resend_due(&hid).is_none()
    });
    assert_eq!(
        w.ms[2].dp.observer().connect_by_hand(&hid, w.now),
        Ok(()),
        "the start by hand"
    );
    w.until("the door at H", |w| {
        kinds(&w.h.dp, &sid).contains(&Kind::ControlOnly)
    });
    assert!(
        !kinds(&w.h.dp, &sid).contains(&Kind::Normal),
        "the door only"
    );
    for m in &w.ms[..2] {
        assert!(normal(&w.h.dp, &m.id), "B's and D's sessions go on");
    }
}

/// A hub and its members, polled together.
struct Hub {
    h: Machine,
    ms: Vec<Machine>,
    now: u64,
}

impl Hub {
    /// Steps 1 ms at a time until `f` holds: at most 15 s of the clock and 60 s of the
    /// wall, else a failure that says what was waited for and what H holds.
    fn until(&mut self, what: &str, f: impl Fn(&Hub) -> bool) {
        let (end, t0) = (self.now + 15_000, Instant::now());
        while !f(self) {
            assert!(
                self.now < end && t0.elapsed() < Duration::from_secs(60),
                "{what}: not by {} ms: {:?}",
                self.now,
                self.ms
                    .iter()
                    .map(|m| kinds(&self.h.dp, &m.id))
                    .collect::<Vec<_>>()
            );
            self.now += 1;
            for _ in 0..2 {
                self.h.dp.poll(self.now).unwrap();
                for m in self.ms.iter_mut() {
                    m.dp.poll(self.now).unwrap();
                }
                std::thread::sleep(Duration::from_micros(50));
            }
        }
    }
}
