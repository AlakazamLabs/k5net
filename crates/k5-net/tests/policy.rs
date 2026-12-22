//! The access rules on every packet, through the data loop (`spec/k5net-policy-v1.md` §3):
//! a hub and two members, three data loops in one process over stand-in TUNs and real
//! UDP on loopback, each given its peers and its rules by the control plane's effects
//! (`Admit`, `Policy`, `Ready`), as a daemon is. The direct path between the members is
//! blocked, so their packets go through the hub (the checks are on the opened packet,
//! after the path: direct or relayed is the same to them, §9).
//!
//! Each test gives the members a rule set, sends packets the rules allow and packets they
//! refuse, and reads what reached each TUN, the ICMP answers, the counters and the refusal
//! log (§6). Every rule set also holds the harness's own rule, UDP port 7 between any two
//! members, whose packets keep the pair's paths measured (Paths §6).
//!
//! The form check's refusals at the receiver (a bad source, a bad destination, a protocol
//! not carried, a malformed header) need a sender that skips its own check: they are the
//! engine's unit tests (`src/policy/engine.rs`, §8's AN cases) and fuzz target 41, given
//! the same bytes. Here each refusal a machine's own state can make is made through the
//! loops: "no rule" at the sender and, with the two machines' states apart, at the
//! receiver (§3.2: "the receiver's decides"); a full table; a rule removed while a flow
//! runs (§4.2).

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;
#[path = "policy_fleet/file.rs"]
mod fleet_file;
#[path = "policy_fleet/oracle.rs"]
mod oracle;

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use common::*;
use k5net_daemon::dataplane::{Dataplane, Settings};
use k5net_daemon::keyfile::NodeKey;
use k5net_daemon::node::run::Plane;
use k5net_daemon::node::{HubAddr, Lease, Party, PeerRecord, PolicyMember, Rule};
use k5net_daemon::policy::form::Dir;
use k5net_daemon::policy::refusal::Reason;
use k5net_daemon::random::OsEntropy;
use k5net_path::{State, Via};
use k5p::session::{Kind, Slot};
use k5p_crypto::RustCrypto;

type Loop = Dataplane<FakeTun, OsEntropy>;

const BOTH: Lease = Lease {
    direct: true,
    relayed: true,
};
const A_V4: [u8; 4] = [198, 18, 0, 1];
const B_V4: [u8; 4] = [198, 18, 0, 2];
/// The harness's own port: UDP between any two members, the paths' traffic.
const KEEP_PORT: u16 = 7;

struct Machine {
    dp: Loop,
    key: NodeKey,
    id: [u8; 16],
    real: SocketAddr,
    virt: SocketAddr,
}

fn machine(hub: bool, last: u8) -> Machine {
    let key = NodeKey::generate().unwrap();
    let mut s = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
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

/// The harness's rule: UDP port 7, any member to any member.
fn keep_rule() -> Rule {
    Rule {
        from: Party::Any,
        to: Party::Any,
        proto: 17,
        port_lo: KEEP_PORT,
        port_hi: KEEP_PORT,
    }
}

fn rule(from: Party, to: Party, proto: u8, lo: u16, hi: u16) -> Rule {
    Rule {
        from,
        to,
        proto,
        port_lo: lo,
        port_hi: hi,
    }
}

struct Net {
    h: Machine,
    a: Machine,
    b: Machine,
    _sinks: (UdpSocket, UdpSocket),
    /// A's role (1, an admin, unless a test says otherwise) and B's (2, a server).
    roles: (u8, u8),
    busy: bool,
    now: u64,
    /// The members reach each other directly (AB1, AB3 on the direct path); else the
    /// direct path is blocked and their packets go through the hub.
    direct: bool,
    /// The harness's own rule (UDP 7, any member to any) is in every rule set. Without
    /// it, `may_talk` is the rules' alone (the fleet's pairs that no row connects).
    keep: bool,
}

impl Net {
    /// The net, each member given `rules` (and the harness's rule) as its working state.
    fn new(rules: &[Rule]) -> Net {
        Net::build(rules, false)
    }

    /// The same with the members' direct path open: their packets go on it once it is
    /// Validated ([`Net::connect`] waits for that).
    fn direct(rules: &[Rule]) -> Net {
        Net::build(rules, true)
    }

    fn build(rules: &[Rule], direct: bool) -> Net {
        Net::build_with(rules, direct, (1, 2), true)
    }

    /// A net whose members have the roles `roles`, with the harness's own rule or not.
    fn build_with(rules: &[Rule], direct: bool, roles: (u8, u8), keep: bool) -> Net {
        let (h, a, b) = (machine(true, 10), machine(false, 1), machine(false, 2));
        let mut n = Net {
            h,
            a,
            b,
            _sinks: (
                UdpSocket::bind("127.0.0.1:0").unwrap(),
                UdpSocket::bind("127.0.0.1:0").unwrap(),
            ),
            roles,
            busy: false,
            now: 0,
            direct,
            keep,
        };
        let (ra, rb, rh) = (n.a.real, n.b.real, n.h.real);
        let (va, vb, vh) = (n.a.virt, n.b.virt, n.h.virt);
        let (sa, sb) = (
            n._sinks.0.local_addr().unwrap(),
            n._sinks.1.local_addr().unwrap(),
        );
        n.h.dp
            .set_address_map(vec![(rh, vh), (ra, va), (rb, vb)], 0);
        // Unless `direct`, the direct path is blocked: each member's packets for the
        // other go to a sink.
        let (to_b, to_a) = if direct { (rb, ra) } else { (sa, sb) };
        n.a.dp
            .set_address_map(vec![(ra, va), (rh, vh), (to_b, vb)], 0);
        n.b.dp
            .set_address_map(vec![(rb, vb), (rh, vh), (to_a, va)], 0);
        let (rec_h, rec_a, rec_b) = (
            record(&n.h, true, [0; 4]),
            record(&n.a, false, A_V4),
            record(&n.b, false, B_V4),
        );
        let (ha, hb, hh) = (n.a.id, n.b.id, n.h.id);
        let mut oh = n.h.dp.observer();
        oh.admit(&ha, &rec_a, false, BOTH, 0);
        oh.admit(&hb, &rec_b, false, BOTH, 0);
        oh.policy(&n.with_keep(rules), &n.members(), 0);
        oh.ready(&NETWORK, &[ha, hb], 0);
        let mut oa = n.a.dp.observer();
        oa.admit(&hh, &rec_h, false, BOTH, 0);
        oa.admit(&hb, &rec_b, false, BOTH, 0);
        oa.ready(&NETWORK, &[hh, hb], 0);
        let mut ob = n.b.dp.observer();
        ob.admit(&hh, &rec_h, false, BOTH, 0);
        ob.admit(&ha, &rec_a, false, BOTH, 0);
        ob.ready(&NETWORK, &[hh, ha], 0);
        n.rules(true, rules);
        n.rules(false, rules);
        n
    }

    fn with_keep(&self, rules: &[Rule]) -> Vec<Rule> {
        let mut v = rules.to_vec();
        if self.keep {
            v.push(keep_rule());
        }
        v
    }

    /// The two members, as the policy sees them: their roles, their inner addresses.
    fn members(&self) -> Vec<PolicyMember> {
        vec![
            PolicyMember {
                peer: self.a.id,
                name: [0; 32],
                role: self.roles.0,
                v4: A_V4,
                v6: [0; 16],
                suspended: false,
            },
            PolicyMember {
                peer: self.b.id,
                name: [0; 32],
                role: self.roles.1,
                v4: B_V4,
                v6: [0; 16],
                suspended: false,
            },
        ]
    }

    /// Member A's (`at_a`) or B's working state now holds `rules` (and the harness's).
    fn rules(&mut self, at_a: bool, rules: &[Rule]) {
        let (all, members, now) = (self.with_keep(rules), self.members(), self.now);
        let m = if at_a { &self.a } else { &self.b };
        m.dp.observer().policy(&all, &members, now);
    }

    fn step(&mut self, ms: u64) {
        self.now += ms;
        if self.busy && self.now.is_multiple_of(100) {
            for a_to_b in [true, false] {
                self.inject(
                    a_to_b,
                    &udp(a_to_b, 40000, KEEP_PORT, (self.now / 100) as u16),
                );
            }
        }
        for _ in 0..3 {
            self.h.dp.poll(self.now).unwrap();
            self.a.dp.poll(self.now).unwrap();
            self.b.dp.poll(self.now).unwrap();
            std::thread::sleep(Duration::from_micros(50));
        }
    }

    /// Steps 1 ms at a time until `f` holds: at most `secs` of the clock and 120 s of the
    /// wall, else a failure that says what was waited for.
    fn until(&mut self, what: &str, secs: u64, mut f: impl FnMut(&mut Net) -> bool) {
        let (until, t0) = (self.now + secs * 1_000, Instant::now());
        while !f(self) {
            assert!(
                self.now < until && t0.elapsed() < Duration::from_secs(120),
                "timed out at {} ms: {what}\nA {:?}\nB {:?}\nA's policy {:?}\nB's policy {:?}",
                self.now,
                self.a.dp.stats(),
                self.b.dp.stats(),
                self.a.dp.observer().policy_view(),
                self.b.dp.observer().policy_view(),
            );
            self.step(1);
        }
    }

    /// The pair's session, its path Validated both ways (the direct one if the net is
    /// [`Net::direct`], else the relayed one); the TUNs emptied.
    fn connect(&mut self) {
        let (ha, hb, hh) = (self.a.id, self.b.id, self.h.id);
        self.until("both members' normal sessions with the hub", 30, |n| {
            normal(&n.a.dp, &hh)
                && normal(&n.b.dp, &hh)
                && n.h.dp.path_ready(&ha, n.now)
                && n.h.dp.path_ready(&hb, n.now)
        });
        self.a.dp.connect(&hb, self.now).unwrap();
        self.busy = true;
        let direct = self.direct;
        self.until("the members' session and its path", 60, |n| {
            // Direct: the path data goes on is the direct one (a better rank takes over
            // after a second, paths §5), not only a Validated one beside the relay.
            let path = |l: &Loop, p: &[u8; 16]| {
                if direct {
                    l.current_path(p, n.now)
                        .is_some_and(|v| matches!(v.via, Via::Direct { .. }))
                } else {
                    relayed(l, p, n.now)
                }
            };
            normal(&n.a.dp, &hb) && normal(&n.b.dp, &ha) && path(&n.a.dp, &hb) && path(&n.b.dp, &ha)
        });
        self.flush();
    }

    /// 20 steps, then each TUN's writes forgotten.
    fn flush(&mut self) {
        for _ in 0..20 {
            self.step(1);
        }
        self.a.dp.tun_mut().written.clear();
        self.b.dp.tun_mut().written.clear();
    }

    fn inject(&mut self, at_a: bool, pkt: &[u8]) {
        let mut r = vec![0u8; 10];
        r.extend_from_slice(pkt);
        let m = if at_a { &mut self.a } else { &mut self.b };
        m.dp.tun_mut().input.push_back(r);
    }

    /// `pkt` read from A's TUN (`at_a`) or B's; 30 steps; what each TUN was written,
    /// the harness's own packets left out: (the sender's, the other's).
    fn send(&mut self, at_a: bool, pkt: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        self.inject(at_a, pkt);
        for _ in 0..30 {
            self.step(1);
        }
        let keep = |p: &Vec<u8>| !(p[9] == 17 && dport(p) == KEEP_PORT);
        let a: Vec<_> = self
            .a
            .dp
            .tun_mut()
            .take()
            .into_iter()
            .filter(keep)
            .collect();
        let b: Vec<_> = self
            .b
            .dp
            .tun_mut()
            .take()
            .into_iter()
            .filter(keep)
            .collect();
        if at_a { (a, b) } else { (b, a) }
    }

    /// The refusal log of A (`at_a`) or B, newest last.
    fn refusals(&self, at_a: bool) -> Vec<(u8, (u16, u16), Dir, Reason)> {
        let m = if at_a { &self.a } else { &self.b };
        m.dp.observer()
            .policy_view()
            .refusals
            .iter()
            .map(|r| (r.proto, r.ports, r.dir, r.reason))
            .collect()
    }
}

fn normal(l: &Loop, peer: &[u8; 16]) -> bool {
    matches!(
        l.endpoint().session(peer, Slot::Current),
        Some((_, Kind::Normal))
    )
}

fn relayed(l: &Loop, peer: &[u8; 16], now: u64) -> bool {
    l.paths_of(peer, now)
        .iter()
        .any(|v| v.state == State::Validated && matches!(v.via, Via::Relayed(_)))
}

fn src_dst(a_to_b: bool) -> ([u8; 4], [u8; 4]) {
    if a_to_b { (A_V4, B_V4) } else { (B_V4, A_V4) }
}

fn ipv4(a_to_b: bool, proto: u8, id: u16, l4: &[u8]) -> Vec<u8> {
    let (s, d) = src_dst(a_to_b);
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[6] = 0x40;
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&s);
    p[16..20].copy_from_slice(&d);
    p.extend_from_slice(l4);
    if proto == 1 {
        // ICMP carries its own checksum (`echo`); only the header's is made here.
        let c = !ones_sum(&[&p[..20]]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
    } else {
        fix(&mut p);
    }
    p
}

fn udp(a_to_b: bool, sport: u16, dport: u16, id: u16) -> Vec<u8> {
    let mut l4 = Vec::new();
    l4.extend_from_slice(&sport.to_be_bytes());
    l4.extend_from_slice(&dport.to_be_bytes());
    l4.extend_from_slice(&(8 + 64u16).to_be_bytes());
    l4.extend_from_slice(&[0, 0]);
    l4.extend_from_slice(&[0x5A; 64]);
    ipv4(a_to_b, 17, id, &l4)
}

fn tcp(a_to_b: bool, sport: u16, dport: u16, flags: u8) -> Vec<u8> {
    let mut t = [0u8; 20];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[4..8].copy_from_slice(&1000u32.to_be_bytes());
    t[12] = 5 << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&512u16.to_be_bytes());
    ipv4(a_to_b, 6, 1, &t)
}

/// An ICMP echo request (`request`) or reply, of this identifier.
fn echo(a_to_b: bool, request: bool, ident: u16) -> Vec<u8> {
    let mut m = vec![if request { 8 } else { 0 }, 0, 0, 0];
    m.extend_from_slice(&ident.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes());
    m.extend_from_slice(&[0x33; 16]);
    let c = !ones_sum(&[&m]);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    ipv4(a_to_b, 1, 2, &m)
}

fn dport(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[22], p[23]])
}

/// An ICMP "administratively prohibited" (3/13) about a packet from `about_src` to
/// `about_dst` and port `port`, from `about_dst`: §3.2's answer.
fn prohibited(p: &[u8], about_src: [u8; 4], about_dst: [u8; 4], port: u16) -> bool {
    p.len() >= 28 + 24
        && p[9] == 1
        && (p[20], p[21]) == (3, 13)
        && p[12..16] == about_dst
        && p[16..20] == about_src
        && p[28 + 12..28 + 16] == about_src
        && p[28 + 16..28 + 20] == about_dst
        && u16::from_be_bytes([p[28 + 22], p[28 + 23]]) == port
}

/// Two members, one rule: A (an admin) may open TCP to port 22 on B. A's segment to 22
/// reaches B and B's answer comes back as a reply on the flow (§3.2, AV1); A's segment
/// to 23 is refused by A's own check before it is sealed: B's TUN gets nothing, A's
/// sender is told at once with "administratively prohibited" from B's address, and A's
/// refusal log says "no rule", out. B may not open TCP 22 on A (AN2): refused at B.
#[test]
fn one_port_allowed_and_another_refused() {
    one_port_allowed_and_another_refused_on(false);
}

/// AB1 and AB3 on the direct path: the same packets, refusals, answers and reasons when
/// the members' packets go straight to each other.
#[test]
fn one_port_allowed_and_another_refused_on_the_direct_path() {
    one_port_allowed_and_another_refused_on(true);
}

fn one_port_allowed_and_another_refused_on(direct: bool) {
    let rules = [rule(Party::Role(1), Party::Any, 6, 22, 22)];
    let mut n = if direct {
        Net::direct(&rules)
    } else {
        Net::new(&rules)
    };
    n.connect();
    let relayed0 = n.a.dp.stats().relayed_out + n.b.dp.stats().relayed_out;
    let syn = tcp(true, 40000, 22, 0x02);
    let (mine, there) = n.send(true, &syn);
    assert!(mine.is_empty(), "nothing back yet: {mine:?}");
    assert_eq!(there, vec![syn], "A's SYN to 22 at B");
    let (mine, there) = n.send(false, &tcp(false, 22, 40000, 0x12));
    assert!(mine.is_empty());
    assert_eq!(there.len(), 1, "B's SYN+ACK at A, a reply on the flow");
    // Port 23: no rule.
    let (mine, there) = n.send(true, &tcp(true, 40001, 23, 0x02));
    assert!(there.is_empty(), "nothing to 23 reaches B: {there:?}");
    assert_eq!(mine.len(), 1, "A's sender told: {mine:?}");
    assert!(prohibited(&mine[0], A_V4, B_V4, 23), "{:?}", mine[0]);
    assert_eq!(
        n.refusals(true).last().copied(),
        Some((6, (40001, 23), Dir::Out, Reason::NoRule))
    );
    // AN2: the rule runs one way.
    let (mine, there) = n.send(false, &tcp(false, 40002, 22, 0x02));
    assert!(there.is_empty());
    assert!(prohibited(&mine[0], B_V4, A_V4, 22));
    assert_eq!(
        n.refusals(false).last().copied(),
        Some((6, (40002, 22), Dir::Out, Reason::NoRule))
    );
    let (sa, sb) = (n.a.dp.stats(), n.b.dp.stats());
    assert_eq!((sa.policy_out_dropped, sa.policy_icmp_local), (1, 1));
    assert_eq!((sb.policy_out_dropped, sb.policy_icmp_local), (1, 1));
    assert_eq!(sa.policy_in_dropped + sb.policy_in_dropped, 0);
    let rules = n.a.dp.observer().policy_view().rules;
    assert!(
        rules
            .iter()
            .any(|r| r.starts_with("role 1 (admin) to any member: TCP port 22")),
        "A's rules in words: {rules:?}"
    );
    if direct {
        assert_eq!(
            n.a.dp.stats().relayed_out + n.b.dp.stats().relayed_out,
            relayed0,
            "every packet went on the direct path"
        );
    }
}

/// §3.2: "at most 10 times a second per peer, answer with ICMP administratively
/// prohibited". Thirty refused segments read from A's TUN at one instant: ten answers to
/// A's sender, twenty not sent and counted; 500 ms later five more refusals are
/// answered, and the sixth is not.
#[test]
fn administratively_prohibited_at_most_ten_a_second_per_peer() {
    let mut n = Net::new(&[rule(Party::Role(1), Party::Any, 6, 22, 22)]);
    n.connect();
    let (d0, l0) = {
        let s = n.a.dp.stats();
        (s.policy_out_dropped, s.policy_icmp_limited)
    };
    for i in 0..30u16 {
        n.inject(true, &tcp(true, 41000 + i, 23, 0x02));
    }
    for _ in 0..30 {
        n.step(1);
    }
    let answers: Vec<Vec<u8>> =
        n.a.dp
            .tun_mut()
            .take()
            .into_iter()
            .filter(|p| prohibited(p, A_V4, B_V4, 23))
            .collect();
    let s = n.a.dp.stats();
    assert_eq!(s.policy_out_dropped - d0, 30, "every one refused");
    assert_eq!(answers.len(), 10, "ten answers in the second");
    assert_eq!(s.policy_icmp_limited - l0, 20, "the rest not sent, counted");
    // Half a second gives five more.
    for _ in 0..470 {
        n.step(1);
    }
    n.a.dp.tun_mut().take();
    for i in 0..6u16 {
        n.inject(true, &tcp(true, 42000 + i, 23, 0x02));
    }
    for _ in 0..10 {
        n.step(1);
    }
    let more =
        n.a.dp
            .tun_mut()
            .take()
            .into_iter()
            .filter(|p| prohibited(p, A_V4, B_V4, 23))
            .count();
    assert_eq!(more, 5, "five answers after half a second");
    assert_eq!(n.a.dp.stats().policy_icmp_limited - l0, 21);
}

/// The receiver decides (§3.2, AC6): A's working state lets it open UDP 6000 on B, B's
/// does not (their states apart for a moment, or A's daemon dishonest). A's check passes
/// the datagram; B's refuses it, "no rule", in, and answers A on the session with
/// "administratively prohibited" from B's address; that answer quotes a packet A sent on
/// a flow in A's table, so A's own check passes it to A's TUN (§3.2 step 1). Then B is
/// given A's state, and the next one reaches B.
#[test]
fn the_receiver_decides() {
    let r5000 = rule(Party::Any, Party::Any, 17, 5000, 5010);
    let r6000 = rule(Party::Any, Party::Any, 17, 6000, 6000);
    let mut n = Net::new(&[r5000]);
    n.rules(true, &[r5000, r6000]);
    n.connect();
    let (_, there) = n.send(true, &udp(true, 40000, 5005, 1));
    assert_eq!(there.len(), 1, "UDP 5005, which both allow");
    let (mine, there) = n.send(true, &udp(true, 40000, 6000, 2));
    assert!(there.is_empty(), "B refused it: {there:?}");
    assert_eq!(
        n.refusals(false).last().copied(),
        Some((17, (40000, 6000), Dir::In, Reason::NoRule))
    );
    assert_eq!(mine.len(), 1, "B's answer reached A's TUN: {mine:?}");
    assert!(prohibited(&mine[0], A_V4, B_V4, 6000));
    let (sa, sb) = (n.a.dp.stats(), n.b.dp.stats());
    assert_eq!((sb.policy_in_dropped, sb.policy_icmp_peer), (1, 1));
    assert_eq!((sa.policy_out_dropped, sa.policy_in_dropped), (0, 0));
    n.rules(false, &[r5000, r6000]);
    let (_, there) = n.send(true, &udp(true, 40000, 6000, 3));
    assert_eq!(there.len(), 1, "allowed at B now");
}

/// Each kind of party (§1: any, a role, one member) and each `proto` (6, 17, 1, and 0 with
/// a range and with every port), one allowed packet and one refused for each rule set.
#[test]
fn each_kind_of_rule() {
    each_kind_of_rule_on(false);
}

/// AB1 on the direct path: each kind of rule allows and refuses the same packets when the
/// members' packets go straight to each other.
#[test]
fn each_kind_of_rule_on_the_direct_path() {
    each_kind_of_rule_on(true);
}

fn each_kind_of_rule_on(direct: bool) {
    let mut n = if direct {
        Net::direct(&[])
    } else {
        Net::new(&[])
    };
    n.connect();
    let relayed0 = n.a.dp.stats().relayed_out + n.b.dp.stats().relayed_out;
    let (a, b) = (n.a.id, n.b.id);
    let cases: Vec<(Vec<Rule>, Vec<u8>, Vec<u8>)> = vec![
        // Kind 2, one member to one member: TCP 443.
        (
            vec![rule(Party::Member(a), Party::Member(b), 6, 443, 443)],
            tcp(true, 41000, 443, 0x02),
            tcp(true, 41001, 444, 0x02),
        ),
        // Kind 1, a role to a role: UDP 5000-5010; 5011 is outside it (AN6).
        (
            vec![rule(Party::Role(1), Party::Role(2), 17, 5000, 5010)],
            udp(true, 41002, 5010, 4),
            udp(true, 41003, 5011, 5),
        ),
        // A rule for role 3 matches neither member.
        (
            vec![
                rule(Party::Role(1), Party::Any, 17, 9000, 9000),
                rule(Party::Role(3), Party::Any, 17, 9001, 9001),
            ],
            udp(true, 41004, 9000, 6),
            udp(true, 41005, 9001, 7),
        ),
        // ICMP echo (proto 1): A pings B; B may not ping A.
        (
            vec![rule(Party::Role(1), Party::Any, 1, 0, 0)],
            echo(true, true, 77),
            echo(false, true, 78),
        ),
        // proto 0 with a range: TCP and UDP in it, no echo (AN19).
        (
            vec![rule(Party::Any, Party::Any, 0, 8443, 8443)],
            udp(true, 41006, 8443, 8),
            echo(true, true, 79),
        ),
        // proto 0 over every port: echo too.
        (
            vec![rule(Party::Role(1), Party::Role(2), 0, 0, u16::MAX)],
            echo(true, true, 80),
            echo(false, true, 81),
        ),
    ];
    for (k, (rules, ok, refused)) in cases.into_iter().enumerate() {
        n.rules(true, &rules);
        n.rules(false, &rules);
        let a_to_b = ok[12..16] == A_V4;
        let (mine, there) = n.send(a_to_b, &ok);
        assert!(mine.is_empty(), "case {k}: {mine:?}");
        assert_eq!(there, vec![ok.clone()], "case {k}: allowed");
        let a_to_b = refused[12..16] == A_V4;
        let before = n.refusals(a_to_b).len();
        let (mine, there) = n.send(a_to_b, &refused);
        assert!(there.is_empty(), "case {k}: refused, yet delivered");
        assert_eq!(mine.len(), 1, "case {k}: the sender told: {mine:?}");
        let log = n.refusals(a_to_b);
        assert!(
            log.len() == before + 1 || log.len() == 32,
            "case {k}: one refusal recorded"
        );
        assert_eq!(
            log.last().map(|r| (r.2, r.3)),
            Some((Dir::Out, Reason::NoRule))
        );
    }
    // The echo reply to an allowed ping passes back as a reply (AV3); one with no flow
    // does not (AN21), and is only counted: no refusal record, and its sender is told
    // nothing (policy draft 5, §3.2 step 3).
    let rules = [rule(Party::Role(1), Party::Any, 1, 0, 0)];
    n.rules(true, &rules);
    n.rules(false, &rules);
    let (_, there) = n.send(true, &echo(true, true, 90));
    assert_eq!(there.len(), 1);
    let (_, there) = n.send(false, &echo(false, false, 90));
    assert_eq!(there.len(), 1, "the reply at A");
    let (logged, dropped) = (n.refusals(false), n.b.dp.stats().policy_out_dropped);
    let (mine, there) = n.send(false, &echo(false, false, 91));
    assert!(there.is_empty(), "an echo reply opens nothing");
    assert!(mine.is_empty(), "its sender is told nothing: {mine:?}");
    assert_eq!(n.refusals(false), logged, "no refusal record");
    assert_eq!(n.b.dp.stats().policy_out_dropped, dropped + 1, "counted");
    if direct {
        assert_eq!(
            n.a.dp.stats().relayed_out + n.b.dp.stats().relayed_out,
            relayed0,
            "every packet went on the direct path"
        );
    }
}

/// The pair's policy (dist/v0.1/pair-network.conf, its one rule `rule member:m member:z
/// tcp 22`): machine Z (B here) admits TCP 22 from machine M (A) alone, by M's
/// `peer_id`, so from M's mesh address alone (a packet from M with another source is the
/// form check's, §3.1); M admits nothing but replies on the flows it opened (AC1).
///
/// - M's SYN to Z's port 22 reaches Z, and Z's SYN+ACK comes back to M as a reply.
/// - Every other port and protocol from M to Z is refused, at M's own check (out): TCP to
///   ports around 22 and the usual others, UDP 22 and others, an echo request. Z's TUN
///   gets none of them.
/// - Nothing Z opens toward M passes: TCP 22, 23, 80 and 443, UDP 22 and 53, an echo
///   request.
/// - The receiver decides (AC6): with M's working state wider than the pair's (any TCP to
///   Z), M's check passes a SYN to Z's port 80 and Z refuses it (in); with Z's wider (any
///   TCP to M), Z's check passes a SYN to M's port 22 and M refuses it (in).
///
/// (The harness's own UDP port 7, between any two members, keeps the paths measured
/// and is not part of the pair's policy: it is left out of what is sent here.)
#[test]
fn the_pair_policy_z_admits_ssh_from_m_alone() {
    let mut n = Net::new(&[]);
    n.connect();
    let (m, z) = (n.a.id, n.b.id);
    let pair = [rule(Party::Member(m), Party::Member(z), 6, 22, 22)];
    n.rules(true, &pair);
    n.rules(false, &pair);
    let syn = tcp(true, 40000, 22, 0x02);
    let (mine, there) = n.send(true, &syn);
    assert!(mine.is_empty(), "nothing back yet: {mine:?}");
    assert_eq!(there, vec![syn], "M's SYN to 22 at Z");
    let (mine, there) = n.send(false, &tcp(false, 22, 40000, 0x12));
    assert!(mine.is_empty());
    assert_eq!(there.len(), 1, "Z's SYN+ACK at M, a reply on M's flow");
    let refused_out = |n: &mut Net, at_m: bool, pkt: Vec<u8>, what: &str| {
        let dropped = if at_m { n.a.dp.stats() } else { n.b.dp.stats() }.policy_out_dropped;
        let (_, there) = n.send(at_m, &pkt);
        assert!(there.is_empty(), "{what}: delivered: {there:?}");
        let after = if at_m { n.a.dp.stats() } else { n.b.dp.stats() }.policy_out_dropped;
        assert_eq!(
            after,
            dropped + 1,
            "{what}: refused at the sender's own check"
        );
        let last = n.refusals(at_m).last().copied().expect("a refusal");
        assert_eq!((last.2, last.3), (Dir::Out, Reason::NoRule), "{what}");
    };
    let mut sport = 41000;
    for port in [1, 20, 21, 23, 25, 53, 80, 443, 2222, 8022, 65535] {
        sport += 1;
        refused_out(
            &mut n,
            true,
            tcp(true, sport, port, 0x02),
            &format!("M to Z, TCP {port}"),
        );
    }
    for port in [22, 53, 443, 51820] {
        sport += 1;
        refused_out(
            &mut n,
            true,
            udp(true, sport, port, sport),
            &format!("M to Z, UDP {port}"),
        );
    }
    refused_out(
        &mut n,
        true,
        echo(true, true, 60),
        "M to Z, an echo request",
    );
    for port in [22, 23, 80, 443] {
        sport += 1;
        refused_out(
            &mut n,
            false,
            tcp(false, sport, port, 0x02),
            &format!("Z to M, TCP {port}"),
        );
    }
    for port in [22, 53] {
        sport += 1;
        refused_out(
            &mut n,
            false,
            udp(false, sport, port, sport),
            &format!("Z to M, UDP {port}"),
        );
    }
    refused_out(
        &mut n,
        false,
        echo(false, true, 61),
        "Z to M, an echo request",
    );
    assert_eq!(
        (
            n.a.dp.stats().policy_in_dropped,
            n.b.dp.stats().policy_in_dropped
        ),
        (0, 0),
        "every refusal so far was the sender's own"
    );
    // The receiver decides. M's state wider than the pair's: Z refuses TCP 80, in.
    n.rules(
        true,
        &[rule(Party::Member(m), Party::Member(z), 6, 0, u16::MAX)],
    );
    let (_, there) = n.send(true, &tcp(true, 42000, 80, 0x02));
    assert!(there.is_empty(), "Z took TCP 80: {there:?}");
    assert_eq!(
        n.refusals(false).last().copied(),
        Some((6, (42000, 80), Dir::In, Reason::NoRule))
    );
    n.rules(true, &pair);
    // Z's state wider: M refuses Z's SYN to its port 22, in.
    n.rules(
        false,
        &[rule(Party::Member(z), Party::Member(m), 6, 0, u16::MAX)],
    );
    let (_, there) = n.send(false, &tcp(false, 42001, 22, 0x02));
    assert!(there.is_empty(), "M took Z's SYN to 22: {there:?}");
    assert_eq!(
        n.refusals(true).last().copied(),
        Some((6, (42001, 22), Dir::In, Reason::NoRule))
    );
    assert_eq!(
        (
            n.a.dp.stats().policy_in_dropped,
            n.b.dp.stats().policy_in_dropped
        ),
        (1, 1)
    );
    n.rules(false, &pair);
    // And M's SSH still opens.
    let syn = tcp(true, 42002, 22, 0x02);
    let (_, there) = n.send(true, &syn);
    assert_eq!(there, vec![syn], "M's next SYN to 22 at Z");
}

/// A rule removed while a flow runs (§4.2, AN10, AB2): the new state reaches B first, and
/// B refuses the flow's next datagram although A's check still passes it (in); then it
/// reaches A, and A refuses it (out). The flow's entries are gone at both.
#[test]
fn a_rule_removed_cuts_a_running_flow() {
    let r = rule(Party::Any, Party::Any, 17, 5005, 5005);
    let mut n = Net::new(&[r]);
    n.connect();
    for i in 0..5 {
        let (_, there) = n.send(true, &udp(true, 40000, 5005, 100 + i));
        assert_eq!(there.len(), 1);
    }
    let flows_b = n.b.dp.observer().policy_view().flows;
    n.rules(false, &[]);
    assert!(
        n.b.dp.observer().policy_view().flows < flows_b,
        "B's entry went"
    );
    let (_, there) = n.send(true, &udp(true, 40000, 5005, 200));
    assert!(there.is_empty());
    assert_eq!(
        n.refusals(false).last().copied(),
        Some((17, (40000, 5005), Dir::In, Reason::NoRule))
    );
    n.rules(true, &[]);
    let (mine, there) = n.send(true, &udp(true, 40000, 5005, 201));
    assert!(there.is_empty());
    assert!(prohibited(&mine[mine.len() - 1], A_V4, B_V4, 5005));
    assert_eq!(
        n.refusals(true).last().copied(),
        Some((17, (40000, 5005), Dir::Out, Reason::NoRule))
    );
}

/// A peer's share of the flow table (§4.1, AN12): 8,192 flows to B pass A's check, the
/// 8,193rd is refused, "table full", and is told nothing; the harness's own flow, made
/// before, carries on.
#[test]
fn a_peers_share_of_the_flow_table() {
    let mut n = Net::new(&[rule(Party::Any, Party::Any, 17, 9999, 9999)]);
    n.connect();
    let before = n.a.dp.observer().policy_view().flows;
    let room = 8_192 - before;
    for k in 0..room + 1 {
        let id = k as u16;
        n.inject(true, &udp(true, 10_000 + id, 9999, id));
        // A few a millisecond: the sender's bulk queue and loopback lose a burst.
        if k % 8 == 7 {
            n.step(1);
        }
    }
    for _ in 0..100 {
        n.step(1);
    }
    let v = n.a.dp.observer().policy_view();
    let full: u64 = v.counts.iter().map(|(_, c)| c.table_full).sum();
    assert_eq!(full, 1, "one refused for a full table: {:?}", v.counts);
    assert_eq!(v.refusals.last().map(|r| r.reason), Some(Reason::TableFull));
    assert_eq!(
        n.a.dp.stats().policy_icmp_local,
        0,
        "a full table is told nothing"
    );
    // What had room crossed (loopback and the hub's bucket may lose a few of a burst
    // of 8,193; none is refused at B, whose share of its table holds them all).
    let got =
        n.b.dp
            .tun_mut()
            .take()
            .iter()
            .filter(|p| dport(p) == 9999)
            .count();
    eprintln!("POLICY table: {room} flows had room at A, {got} reached B");
    assert!(got >= room * 9 / 10, "{got} of {room} reached B");
    assert_eq!(n.b.dp.stats().policy_in_dropped, 0);
}

/// A hub carries no IP packet (§3: "on a session with a hub there are no such packets",
/// §5; AN18 at the hub): a packet the hub's own TUN gives it for a member's address, on a
/// port the members' rules allow between any two members, is refused by the hub's
/// sender check, "not a member" (a hub is no member of the working state, so no rule can
/// make it a source), and counted; it never reaches the member.
#[test]
fn a_hub_puts_no_ip_packet_on_its_sessions() {
    let mut n = Net::new(&[]);
    n.connect();
    let mut pkt = udp(false, 40000, KEEP_PORT, 9);
    pkt[12..16].copy_from_slice(&[198, 18, 0, 10]);
    fix(&mut pkt);
    let mut r = vec![0u8; 10];
    r.extend_from_slice(&pkt);
    n.h.dp.tun_mut().input.push_back(r);
    for _ in 0..30 {
        n.step(1);
    }
    let from_hub = |p: &Vec<u8>| p[12..16] == [198, 18, 0, 10];
    assert!(
        !n.a.dp.tun_mut().take().iter().any(from_hub),
        "the hub's packet reached A"
    );
    assert_eq!(n.h.dp.stats().policy_out_dropped, 1, "{:?}", n.h.dp.stats());
    let v = n.h.dp.observer().policy_view();
    assert_eq!(
        v.refusals.last().map(|r| (r.peer, r.dir, r.reason)),
        Some((n.a.id, Dir::Out, Reason::NotMember)),
        "{:?}",
        v.refusals
    );
}

/// A member that the control plane suspends loses every entry it has in the flow table
/// when the state is applied, and its next packet is refused (§4.2, AN11, AC5): the
/// suspension comes in `Effect::Policy`'s members (interface v2.14), the packet check's
/// one source of it. Lifted, its packets pass again. A member removed (`Forget`, and the
/// `Policy` without it) loses its entries the same way: at B for A suspended, at A for B
/// removed.
#[test]
fn a_suspended_or_removed_members_entries_go() {
    let r = rule(Party::Any, Party::Any, 17, 5005, 5005);
    let mut n = Net::new(&[r]);
    n.connect();
    let (_, there) = n.send(true, &udp(true, 40000, 5005, 1));
    assert_eq!(there.len(), 1);
    let (_, there) = n.send(false, &udp(false, 5005, 40000, 2));
    assert_eq!(there.len(), 1, "B's answer at A");
    let (fa, fb) = (
        n.a.dp.observer().policy_view().flows,
        n.b.dp.observer().policy_view().flows,
    );
    assert!(fa >= 1 && fb >= 1, "entries at A {fa} and B {fb}");
    let (a, b, now) = (n.a.id, n.b.id, n.now);
    let all = n.with_keep(&[r]);
    let marked = |n: &Net, who: [u8; 16]| -> Vec<PolicyMember> {
        n.members()
            .into_iter()
            .map(|m| PolicyMember {
                suspended: m.peer == who,
                ..m
            })
            .collect()
    };
    // A suspended in B's working state: its entries at B go when the state is applied.
    n.b.dp.observer().policy(&all, &marked(&n, a), now);
    assert_eq!(
        n.b.dp.observer().policy_view().flows,
        0,
        "A's entries at B went with its suspension"
    );
    // Its next packet, which A's own state (that does not know) lets go, does not reach
    // B: B's check refuses it, or before that the pair's relayed path, which B's
    // `may_talk` (false for a suspended member) cut at the same step (relay §7).
    let (_, there) = n.send(true, &udp(true, 40000, 5005, 3));
    assert!(there.is_empty(), "a suspended member's packet reached B");
    // Lifted: it may open flows again.
    n.b.dp.observer().policy(&all, &n.members(), n.now);
    let mut passed = false;
    for id in 4..200u16 {
        if !n.send(true, &udp(true, 40000, 5005, id)).1.is_empty() {
            passed = true;
            break;
        }
    }
    assert!(
        passed,
        "A's packets pass again once the suspension is lifted"
    );
    // B removed at A: the control plane forgets it and its `Policy` leaves it out.
    let now = n.now;
    n.a.dp.observer().forget(&b, now);
    let only_a: Vec<PolicyMember> = n.members().into_iter().filter(|m| m.peer == a).collect();
    n.a.dp.observer().policy(&all, &only_a, now);
    assert_eq!(
        n.a.dp.observer().policy_view().flows,
        0,
        "B's entries at A went when it was removed"
    );
}

// ---------------------------------------------------------------------------------------
// The fleet's starting policy (dist/v0.1/fleet-policy.conf) through real loops.

/// A roster's rule (control §3.6) as the node gives it to the data loop.
fn node_rule(r: &k5control::state::Rule) -> Rule {
    let party = |kind: u8, id: [u8; 16]| match kind {
        0 => Party::Any,
        1 => Party::Role(id[0]),
        _ => Party::Member(id),
    };
    Rule {
        from: party(r.from_kind, r.from),
        to: party(r.to_kind, r.to),
        proto: r.proto,
        port_lo: r.port_lo,
        port_hi: r.port_hi,
    }
}

/// The tests' copy of the fleet's file (its service rows filled in with the oracle's
/// sample port), as the data loop is given it.
fn fleet() -> Vec<Rule> {
    fleet_file::rules(oracle::SERVICE)
        .iter()
        .map(node_rule)
        .collect()
}

/// `probe` from A (`at_a`) or B, with source port `sport`.
fn probe_packet(at_a: bool, probe: oracle::Probe, sport: u16) -> Vec<u8> {
    match probe {
        oracle::Probe::Tcp(port) => tcp(at_a, sport, port, 0x02),
        oracle::Probe::Udp(port) => udp(at_a, sport, port, sport),
        oracle::Probe::Echo => echo(at_a, true, sport),
    }
}

/// Whether `p` is `probe` as it was sent (to its port, or the echo request of `ident`).
fn is_probe(p: &[u8], probe: oracle::Probe, ident: u16) -> bool {
    match probe {
        oracle::Probe::Tcp(port) => p[9] == 6 && dport(p) == port,
        oracle::Probe::Udp(port) => p[9] == 17 && dport(p) == port,
        oracle::Probe::Echo => p[9] == 1 && p[20] == 8 && p[24..26] == ident.to_be_bytes(),
    }
}

/// Every pair of roles some row connects (each pair once), on the relayed path or the
/// direct one: every probe both ways, judged by the oracle. An allowed one reaches the
/// receiver's TUN, and a TCP one's answer comes back as a reply on its flow; a refused
/// one reaches nothing, is answered "administratively prohibited" at once, and is the
/// sender's newest refusal, "no rule" (the pair may talk).
fn fleet_pairs_through(direct: bool) {
    use oracle::Role;
    let rules = fleet();
    let mut sport = 41_000u16;
    for (i, &x) in Role::ALL.iter().enumerate() {
        for &y in &Role::ALL[i..] {
            if !oracle::may_talk(x, y) {
                continue;
            }
            let roles = (x.number(), y.number());
            let mut n = Net::build_with(&rules, direct, roles, true);
            n.connect();
            for probe in oracle::PROBES {
                for at_a in [true, false] {
                    let (from, to) = if at_a { (x, y) } else { (y, x) };
                    let what = format!("{from:?} to {to:?}, {probe:?} (direct {direct})");
                    sport += 1;
                    let (mine, theirs) = n.send(at_a, &probe_packet(at_a, probe, sport));
                    let reached = theirs.iter().filter(|p| is_probe(p, probe, sport)).count();
                    if oracle::allowed(from, to, probe) {
                        assert_eq!(reached, 1, "{what}: allowed, so it reaches {to:?}");
                        if let oracle::Probe::Tcp(port) = probe {
                            // The receiver answers: what reaches the opener's TUN.
                            let (_, back) = n.send(!at_a, &tcp(!at_a, port, sport, 0x12));
                            assert!(
                                back.iter().any(|p| p[9] == 6 && dport(p) == sport),
                                "{what}: the answer comes back on the flow"
                            );
                        }
                    } else {
                        assert_eq!(reached, 0, "{what}: refused, so nothing reaches {to:?}");
                        assert!(
                            mine.iter().any(|p| p[9] == 1 && (p[20], p[21]) == (3, 13)),
                            "{what}: answered administratively prohibited: {mine:?}"
                        );
                        let last = n.refusals(at_a).last().copied().expect("a refusal");
                        assert_eq!(
                            (last.2, last.3),
                            (Dir::Out, Reason::NoRule),
                            "{what}: the sender's newest refusal"
                        );
                    }
                }
            }
        }
    }
}

/// The policy on the relayed path: every pair of roles a row connects, every probe both
/// ways, as the oracle says.
#[test]
fn the_fleet_policy_through_the_relayed_path() {
    fleet_pairs_through(false);
}

/// The same on the direct path.
#[test]
fn the_fleet_policy_through_the_direct_path() {
    fleet_pairs_through(true);
}

/// The pairs no row connects (two laptops; the signer's machine with any member, either
/// way): every probe is refused at the sender as "the peer may not talk", before
/// anything is sealed, and nothing reaches the other. The harness's own rule is left out
/// here, so `may_talk` is the fleet's alone.
#[test]
fn the_fleet_policy_pairs_no_row_connects_may_not_talk() {
    use oracle::Role;
    let rules = fleet();
    let mut sport = 42_000u16;
    let mut pairs = 0;
    for (i, &x) in Role::ALL.iter().enumerate() {
        for &y in &Role::ALL[i..] {
            if oracle::may_talk(x, y) {
                continue;
            }
            pairs += 1;
            let mut n = Net::build_with(&rules, false, (x.number(), y.number()), false);
            for probe in oracle::PROBES {
                for at_a in [true, false] {
                    let (from, to) = if at_a { (x, y) } else { (y, x) };
                    let what = format!("{from:?} to {to:?}, {probe:?}");
                    sport += 1;
                    let (_, theirs) = n.send(at_a, &probe_packet(at_a, probe, sport));
                    assert!(theirs.is_empty(), "{what}: nothing reaches {to:?}");
                    let last = n.refusals(at_a).last().copied().expect("a refusal");
                    assert_eq!(
                        (last.2, last.3),
                        (Dir::Out, Reason::MayNotTalk),
                        "{what}: the sender's newest refusal"
                    );
                }
            }
        }
    }
    // Laptop and laptop, and the signer with each of the five roles (itself included).
    assert_eq!(pairs, 6);
}

/// The rules in words (`doctor`, policy §6) for a machine of each role under the tests'
/// copy of the fleet's file (13 rules): each machine is told the rules that name it, as
/// opener ("out") or opened to ("in"), or both. An admin: its three rows (and, as "any
/// member", it is opened to by them too). A laptop: the admin's three in, its own six
/// out. A server and a mini: the admin's three, the laptop's three to it, and the service
/// rows among servers and minis that name it. The signer's machine: none, since `any`
/// leaves it out and no line names it.
#[test]
fn the_fleet_policy_in_words_for_each_role() {
    use oracle::Role;
    let rules = fleet();
    assert_eq!(rules.len(), 13);
    for (role, other, want, says) in [
        (
            Role::Admin,
            Role::Server,
            3,
            "role 1 (admin) to any member: TCP port 22 (out and in)",
        ),
        (
            Role::Laptop,
            Role::Server,
            9,
            "role 4 (laptop) to role 2 (server): TCP port 22 (out)",
        ),
        (
            Role::Server,
            Role::Mini,
            9,
            "role 2 (server) to role 2 (server): TCP port 9443 (out and in)",
        ),
        (
            Role::Mini,
            Role::Server,
            9,
            "role 3 (mini) to role 2 (server): TCP port 9443 (out)",
        ),
        (Role::Signer, Role::Admin, 0, ""),
    ] {
        let n = Net::build_with(&rules, false, (role.number(), other.number()), false);
        let words = n.a.dp.observer().policy_view().rules;
        assert_eq!(words.len(), want, "{role:?}: {words:#?}");
        assert!(
            says.is_empty() || words.iter().any(|w| w == says),
            "{role:?}: no line `{says}` in {words:#?}"
        );
    }
}
