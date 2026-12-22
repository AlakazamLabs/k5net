//! `spec/k5p-paths-v1.md` §11 in the model world: the negative vectors that need several
//! machines, NATs or an attacker (PN5, PN22 to PN25), and the behaviour tests PB1 to PB12
//! as the world can show them. Every run also checks §12's properties as it goes (the
//! world's oracle); a run that breaks one fails here.
//!
//! The world abstracts K5P (a session is made at both ends by fiat, a sealed packet is
//! accepted once) and the relay (a relayed path is a pipe through a hub that the hub
//! doesn't look into). What that leaves out of a PB test is said in it.

use k5net_path::addr::Addr;
use k5net_path::model::{Cut, Filter, Mapping, Nat, Rng, World, a4, b4};
use k5net_path::*;

#[derive(Clone, Copy)]
enum Lan {
    /// A routed LAN: the address is public.
    Public(u32, Addr),
    /// Behind a NAT: (LAN, private address, the NAT's public IP, mapping, filter, timeout).
    Natted(u32, Addr, [u8; 4], Mapping, Filter, u64),
}

struct Net {
    w: World,
    a: usize,
    b: usize,
    hubs: Vec<usize>,
}

fn node(w: &mut World, id: u8, lan: Lan, cfg: Config) -> usize {
    match lan {
        Lan::Public(l, addr) => w.add_node(id, false, cfg, &[(0, addr, 120, l)]),
        Lan::Natted(l, addr, public, mapping, filter, timeout) => {
            if !w.nats.iter().any(|n| n.public == Addr::v4(public, 0).ip) {
                let mut nat = Nat::new(&[l], Addr::v4(public, 0).ip, mapping, filter);
                nat.timeout_ms = timeout;
                w.nats.push(nat);
            } else {
                let n = w
                    .nats
                    .iter_mut()
                    .find(|n| n.public == Addr::v4(public, 0).ip)
                    .unwrap();
                n.lans.push(l);
            }
            w.add_node(id, false, cfg, &[(0, addr, 120, l)])
        }
    }
}

fn net_with(a: Lan, b: Lan, hubs: u8, cfg: Config) -> Net {
    let mut w = World::new();
    let hubs: Vec<usize> = (0..hubs)
        .map(|k| {
            w.add_node(
                1 + k,
                true,
                Config::default(),
                &[(0, b4(0, 1 + k, 7000), 120, 0)],
            )
        })
        .collect();
    let an = node(&mut w, 0xA0, a, cfg.clone());
    let bn = node(&mut w, 0xB0, b, cfg);
    for h in &hubs {
        w.know(an, *h);
        w.know(bn, *h);
    }
    w.know(an, bn);
    for h in &hubs {
        w.session(an, *h, SessionKind::Normal, 1);
        w.session(bn, *h, SessionKind::Normal, 1);
    }
    if let Some(h) = hubs.first() {
        w.relay(an, bn, *h, 0);
    }
    w.session(an, bn, SessionKind::Normal, 1);
    w.run_until(3_000);
    Net {
        w,
        a: an,
        b: bn,
        hubs,
    }
}

fn net(a: Lan, b: Lan, hubs: u8) -> Net {
    net_with(a, b, hubs, Config::default())
}

fn public(lan: u32, d: u8) -> Lan {
    Lan::Public(lan, a4(0, d, 5000))
}

fn natted(lan: u32, d: u8, mapping: Mapping, filter: Filter) -> Lan {
    Lan::Natted(
        lan,
        Addr::v4([192, 168, lan as u8, d], 5000),
        [198, 18, 100, lan as u8],
        mapping,
        filter,
        120_000,
    )
}

impl Net {
    /// IP packets from `from` to `to` every `every` ms until `until`: (sent, received).
    fn flow(&mut self, from: usize, to: usize, until: u64, every: u64) -> (u64, u64) {
        let peer = self.w.nodes[from].id;
        let got0 = self.w.nodes[to].ip_in.get(&peer).copied().unwrap_or(0);
        let mut sent = 0;
        while self.w.now < until {
            if self.w.send_ip(from, to, 0, 1000) {
                sent += 1;
            }
            let t = self.w.now + every;
            self.w.run_until(t);
            self.ok();
        }
        let got = self.w.nodes[to].ip_in.get(&peer).copied().unwrap_or(0) - got0;
        (sent, got)
    }

    /// Both ways at once.
    fn both(&mut self, until: u64, every: u64) {
        while self.w.now < until {
            self.w.send_ip(self.a, self.b, 0, 1000);
            self.w.send_ip(self.b, self.a, 0, 1000);
            let t = self.w.now + every;
            self.w.run_until(t);
            self.ok();
        }
    }

    fn ok(&self) {
        if let Some(v) = self.w.violation() {
            panic!("{v}");
        }
    }

    fn route(&mut self, from: usize, to: usize) -> Option<Route> {
        let peer = self.w.nodes[to].id;
        let now = self.w.now;
        let n = &mut self.w.nodes[from];
        let mut out = Vec::new();
        // A look that sends nothing: the route is asked, the packet not sent.
        let mut pm = n.pm.clone();
        let mut rng = n.rng.clone();
        pm.send_data(&peer, 0, 1056, now, &mut rng, &mut out).ok()
    }

    fn direct_in_use(&mut self, from: usize, to: usize) -> bool {
        self.route(from, to)
            .is_some_and(|r| matches!(r.primary.via, Via::Direct { .. }))
    }

    fn sessions(&self) -> usize {
        self.w.sessions.len()
    }
}

#[test]
fn a_direct_path_forms_between_two_public_machines() {
    let mut n = net(public(1, 1), public(2, 2), 1);
    let (sent, got) = n.flow(n.a, n.b, 10_000, 20);
    assert!(sent > 0 && got >= sent);
    assert!(n.direct_in_use(n.a, n.b));
    let c = n.w.oracle.checked;
    assert!(c[1] > 0 && c[2] > 0 && c[3] > 0 && c[5] > 0, "{c:?}");
}

#[test]
fn pn5_replays_answer_nothing_and_keep_nothing_alive() {
    let mut n = net(public(1, 1), public(2, 2), 1);
    n.both(10_000, 20);
    assert!(n.direct_in_use(n.a, n.b));
    // A probe request replayed from a forged source after the original arrived.
    let victim = a4(66, 6, 666);
    let reqs: Vec<_> = n
        .w
        .recorded
        .iter()
        .filter(|d| matches!(&d.sealed.content, k5net_path::model::Content::Probe(p) if p[0] == 1))
        .cloned()
        .collect();
    assert!(!reqs.is_empty());
    for d in reqs.iter().take(50) {
        let dst = d.dst;
        n.w.inject(d.clone(), victim, dst);
    }
    n.w.run_until(n.w.now + 1_000);
    assert!(n.w.stray_to(&victim.ip).is_empty(), "no response");
    // B goes; its data packets are replayed 1000 times from its address to A.
    let datas: Vec<_> = n
        .w
        .recorded
        .iter()
        .filter(|d| {
            d.src == a4(0, 2, 5000) && matches!(d.sealed.content, k5net_path::model::Content::Ip(_))
        })
        .cloned()
        .collect();
    n.w.cuts.push(Cut {
        a: 1,
        b: 2,
        until: u64::MAX,
        data_only: false,
    });
    let gone = n.w.now;
    let peer = n.w.nodes[n.b].id;
    let mut suspect_at = None;
    let mut probing_at = None;
    let mut k = 0;
    while n.w.now < gone + 10_000 {
        n.w.send_ip(n.a, n.b, 0, 1000);
        for _ in 0..10 {
            let d = datas[k % datas.len()].clone();
            k += 1;
            n.w.inject(d, a4(0, 2, 5000), a4(0, 1, 5000));
        }
        n.w.run_until(n.w.now + 10);
        n.ok();
        let v = n.w.nodes[n.a]
            .pm
            .paths(&peer, n.w.now)
            .into_iter()
            .find(|v| {
                v.via
                    == Via::Direct {
                        local: LocalId(1),
                        remote: a4(0, 2, 5000),
                    }
            })
            .unwrap();
        if v.state == State::Suspect && suspect_at.is_none() {
            suspect_at = Some(n.w.now);
        }
        if v.state == State::Probing && suspect_at.is_some() && probing_at.is_none() {
            probing_at = Some(n.w.now);
        }
    }
    assert!(k >= 1_000);
    let s = suspect_at.expect("Suspect") - gone;
    let p = probing_at.expect("then Probing") - gone;
    // The path in use is probed once a second; unanswered after rto: Suspect. Then
    // max(3 rto, 1 s) later: Probing.
    assert!(s <= 1_000 + 500 + 20, "Suspect after {s} ms");
    assert!(
        p - s >= 1_000 && p - s <= 1_600,
        "Probing {} ms after Suspect",
        p - s
    );
}

#[test]
fn pn22_a_join_from_behind_a_nat() {
    let mut w = World::new();
    let h = w.add_node(1, true, Config::default(), &[(0, b4(0, 1, 7000), 120, 0)]);
    w.nats.push(Nat::new(
        &[3],
        Addr::v4([198, 18, 100, 3], 0).ip,
        Mapping::PerSocket,
        Filter::Ip,
    ));
    let j = w.add_node(
        0xC0,
        false,
        Config::default(),
        &[(0, Addr::v4([192, 168, 3, 9], 5000), 120, 3)],
    );
    w.know(j, h);
    let s = w.session(j, h, SessionKind::Join, 1);
    w.run_until(5_000);
    assert!(w.violation().is_none(), "{:?}", w.violation());
    let hub_side: Vec<PathView> = w.nodes[h].pm.paths(&w.nodes[j].id, w.now);
    let lim = Table::Limited(w.sessions[s].idx[1]);
    assert!(
        hub_side
            .iter()
            .any(|v| v.table == lim && v.state == State::Validated),
        "the hub validated the address it observed: {hub_side:?}"
    );
    // The hub sends J_NONCE: a control frame on the join session goes on that path.
    let jid = w.nodes[j].id;
    let now = w.now;
    assert!(
        w.nodes[h]
            .pm
            .send_control(
                &jid,
                w.sessions[s].idx[1],
                Sending::Control,
                now,
                &mut Rng(1),
                &mut Vec::new()
            )
            .is_ok()
    );
    // Nothing enters any pair table.
    for (n, p) in [(h, w.nodes[j].id), (j, w.nodes[h].id)] {
        assert!(
            w.nodes[n]
                .pm
                .paths(&p, w.now)
                .iter()
                .filter(|v| v.table == Table::Pair)
                .all(|v| v.state == State::Probing)
        );
        assert_eq!(w.nodes[n].pm.list_in_force(&p, Table::Pair), None);
    }
}

#[test]
fn pn23_a_members_first_session_with_a_hub_from_behind_a_nat() {
    let mut w = World::new();
    let h = w.add_node(1, true, Config::default(), &[(0, b4(0, 1, 7000), 120, 0)]);
    w.nats.push(Nat::new(
        &[3],
        Addr::v4([198, 18, 100, 3], 0).ip,
        Mapping::PerSocket,
        Filter::Ip,
    ));
    let m = w.add_node(
        0xC0,
        false,
        Config::default(),
        &[(0, Addr::v4([192, 168, 3, 9], 5000), 120, 3)],
    );
    w.know(m, h);
    let r = w.session(m, h, SessionKind::Restricted, 1);
    w.run_until(5_000);
    let mid = w.nodes[m].id;
    let now = w.now;
    assert!(
        w.nodes[h]
            .pm
            .send_control(
                &mid,
                w.sessions[r].idx[1],
                Sending::Control,
                now,
                &mut Rng(1),
                &mut Vec::new()
            )
            .is_ok(),
        "the hub can send the pair-key frames"
    );
    // The exchange completes; the next session is normal and validates its own paths.
    let s = w.session(m, h, SessionKind::Normal, 1);
    w.end(r);
    w.run_until(10_000);
    assert!(w.violation().is_none(), "{:?}", w.violation());
    let hid = w.nodes[h].id;
    assert!(
        w.nodes[m]
            .pm
            .paths(&hid, w.now)
            .iter()
            .any(|v| v.table == Table::Pair && v.state == State::Validated)
    );
    assert!(
        w.nodes[h]
            .pm
            .paths(&mid, w.now)
            .iter()
            .any(|v| v.table == Table::Pair && v.state == State::Validated)
    );
    assert!(w.sessions[s].alive);
}

#[test]
fn pn24_first_contact_of_two_members_through_a_hub() {
    let mut w = World::new();
    let h = w.add_node(1, true, Config::default(), &[(0, b4(0, 1, 7000), 120, 0)]);
    let a = w.add_node(
        0xA0,
        false,
        Config::default(),
        &[(0, a4(0, 1, 5000), 120, 1)],
    );
    let b = w.add_node(
        0xB0,
        false,
        Config::default(),
        &[(0, a4(0, 2, 5000), 120, 2)],
    );
    for x in [a, b] {
        w.know(x, h);
        w.session(x, h, SessionKind::Normal, 1);
    }
    w.know(a, b);
    w.relay(a, b, h, 0);
    let r = w.session(a, b, SessionKind::Restricted, 1);
    // R has PK1 to send.
    let bid = w.nodes[b].id;
    let ri = w.sessions[r].idx[0];
    w.nodes[a]
        .control_queue
        .push_back((bid, ri, 0x01, vec![0; 1096]));
    w.run_until(3_000);
    let lim = Table::Limited(ri);
    let v: Vec<PathView> = w.nodes[a].pm.paths(&bid, w.now);
    assert!(v.iter().any(|p| p.table == lim
        && matches!(p.via, Via::Relayed(_))
        && p.state == State::Validated));
    assert!(w.nodes[a].control_queue.is_empty(), "PK1 crossed");
    // PK_ACK back.
    let aid = w.nodes[a].id;
    let rb = w.sessions[r].idx[1];
    w.nodes[b]
        .control_queue
        .push_back((aid, rb, 0x05, vec![0; 8]));
    w.run_until(4_000);
    assert!(w.nodes[b].control_queue.is_empty(), "PK_ACK crossed");
    // The pair table's copy of the relayed path is not validated by that.
    let v: Vec<PathView> = w.nodes[a].pm.paths(&bid, w.now);
    assert!(
        v.iter()
            .filter(|p| p.table == Table::Pair)
            .all(|p| p.state == State::Probing)
    );
    // The normal session that follows validates it with its own probe.
    w.session(a, b, SessionKind::Normal, 1);
    w.end(r);
    w.send_ip(a, b, 0, 100);
    w.run_until(8_000);
    assert!(w.violation().is_none(), "{:?}", w.violation());
    assert!(
        w.nodes[a]
            .pm
            .paths(&bid, w.now)
            .iter()
            .any(|p| p.table == Table::Pair
                && matches!(p.via, Via::Relayed(_))
                && p.state == State::Validated)
    );
}

fn lie_own(_: Addr, _: u64) -> Addr {
    // An address of the lying hub's own.
    b4(0, 1, 7001)
}

#[test]
fn pn25_a_lying_smallest_id_hub() {
    // Only Hx (id 1, lying) and Hy (id 2) answer.
    let mut n = net(
        natted(1, 10, Mapping::PerSocket, Filter::Ip),
        natted(2, 20, Mapping::PerSocket, Filter::Ip),
        2,
    );
    n.w.nodes[n.hubs[0]].lie = Some(lie_own);
    n.w.set_locals(n.a, &[(0, Addr::v4([192, 168, 1, 10], 5001), 120, 1)]);
    n.w.set_locals(n.b, &[(0, Addr::v4([192, 168, 2, 20], 5001), 120, 2)]);
    n.both(40_000, 50);
    for x in [n.a, n.b] {
        assert_eq!(
            n.w.nodes[x].pm.hub_reported(LocalId(2)),
            None,
            "the reports differ"
        );
    }
    assert!(!n.direct_in_use(n.a, n.b), "the pair stays relayed");
    let lie = lie_own(Addr::ZERO, 0);
    assert!(n.w.stray_to(&lie.ip).is_empty());
    // A third, honest hub: the two honest reports agree and are used.
    let h3 =
        n.w.add_node(3, true, Config::default(), &[(0, b4(0, 3, 7000), 120, 0)]);
    for x in [n.a, n.b] {
        n.w.know(x, h3);
        n.w.session(x, h3, SessionKind::Normal, 1);
    }
    n.w.set_locals(n.a, &[(0, Addr::v4([192, 168, 1, 10], 5002), 120, 1)]);
    n.w.set_locals(n.b, &[(0, Addr::v4([192, 168, 2, 20], 5002), 120, 2)]);
    n.both(n.w.now + 40_000, 50);
    for x in [n.a, n.b] {
        let r = n.w.nodes[x]
            .pm
            .hub_reported(LocalId(3))
            .expect("two honest hubs agree");
        let lan = if x == n.a { 1 } else { 2 };
        assert_eq!(
            r.ip,
            Addr::v4([198, 18, 100, lan], 0).ip,
            "the NAT's address, not the lie"
        );
    }
    assert!(n.direct_in_use(n.a, n.b), "a direct path through the NATs");
}

#[test]
fn pb1_the_path_in_use_is_cut() {
    let mut n = net(public(1, 1), public(2, 2), 1);
    n.flow(n.a, n.b, 10_000, 10);
    assert!(n.direct_in_use(n.a, n.b));
    let sessions = n.sessions();
    n.w.cuts.push(Cut {
        a: 1,
        b: 2,
        until: u64::MAX,
        data_only: false,
    });
    let cut = n.w.now;
    let peer = n.w.nodes[n.a].id;
    let got0 = n.w.nodes[n.b].ip_in.get(&peer).copied().unwrap_or(0);
    let mut back = None;
    while n.w.now < cut + 5_000 {
        n.w.send_ip(n.a, n.b, 0, 1000);
        n.w.run_until(n.w.now + 10);
        n.ok();
        if back.is_none() && n.w.nodes[n.b].ip_in.get(&peer).copied().unwrap_or(0) > got0 {
            back = Some(n.w.now - cut);
        }
    }
    let back = back.expect("traffic continues");
    // rto (here about 25 ms) plus one probe interval: at most 1 second, and a little.
    assert!(back <= 1_000 + 100, "{back} ms");
    assert_eq!(n.sessions(), sessions, "no handshake");
}

#[test]
fn pb2_a_machine_moves_under_load() {
    let mut n = net(public(1, 1), public(2, 2), 1);
    n.both(10_000, 10);
    let sessions = n.sessions();
    let (a_id, b_id) = (n.w.nodes[n.a].id, n.w.nodes[n.b].id);
    let (a0, b0) = (
        n.w.nodes[n.b].ip_in.get(&a_id).copied().unwrap_or(0),
        n.w.nodes[n.a].ip_in.get(&b_id).copied().unwrap_or(0),
    );
    let (mut sa, mut sb) = (0, 0);
    // A moves to another network: a new address on a new LAN.
    n.w.set_locals(n.a, &[(0, a4(9, 1, 5000), 120, 9)]);
    let moved = n.w.now;
    let mut b_lost_until = moved;
    while n.w.now < moved + 10_000 {
        if n.w.send_ip(n.a, n.b, 0, 1000) {
            sa += 1;
        }
        let before = n.w.nodes[n.a].ip_in.get(&b_id).copied().unwrap_or(0);
        if n.w.send_ip(n.b, n.a, 0, 1000) {
            sb += 1;
        }
        n.w.run_until(n.w.now + 10);
        n.ok();
        let after = n.w.nodes[n.a].ip_in.get(&b_id).copied().unwrap_or(0);
        if after == before && n.w.now < moved + 3_000 {
            b_lost_until = n.w.now;
        }
    }
    n.w.run_until(n.w.now + 100);
    let got_b = n.w.nodes[n.b].ip_in.get(&a_id).copied().unwrap_or(0) - a0;
    let got_a = n.w.nodes[n.a].ip_in.get(&b_id).copied().unwrap_or(0) - b0;
    assert_eq!(got_b, sa, "A's own packets are not lost for the move");
    assert!(got_a + 150 >= sb, "B's packets toward A: {got_a} of {sb}");
    assert!(
        b_lost_until - moved <= 1_000 + 500,
        "lost for {} ms",
        b_lost_until - moved
    );
    assert_eq!(n.sessions(), sessions, "no handshake");
    assert!(n.direct_in_use(n.b, n.a), "B moved to A's new address");
}

#[test]
fn pb3_a_nat_that_forgets_after_30_seconds() {
    let mut lan = natted(1, 10, Mapping::PerSocket, Filter::Ip);
    if let Lan::Natted(_, _, _, _, _, t) = &mut lan {
        *t = 30_000;
    }
    let mut n = net(lan, public(2, 2), 1);
    n.both(10_000, 20);
    assert!(n.direct_in_use(n.a, n.b));
    // The hub session stays warm with no traffic at all, the pair with traffic.
    let hub = n.w.nodes[n.hubs[0]].id;
    let start = n.w.now;
    n.flow(n.a, n.b, start + 300_000, 1_000);
    assert!(n.direct_in_use(n.a, n.b), "the pair's path is warm");
    let hub_paths = n.w.nodes[n.a].pm.paths(&hub, n.w.now);
    assert!(
        hub_paths
            .iter()
            .any(|v| v.table == Table::Pair && v.state == State::Validated)
    );
    // The hub can reach A: its mapping is alive.
    let a_id = n.w.nodes[n.a].id;
    let now = n.w.now;
    let s = n.w.normal_between(n.a, n.hubs[0]).unwrap();
    let idx = n.w.sessions[s].idx[1];
    assert!(
        n.w.nodes[n.hubs[0]]
            .pm
            .send_control(
                &a_id,
                idx,
                Sending::Control,
                now,
                &mut Rng(1),
                &mut Vec::new()
            )
            .is_ok()
    );
    let mapped = n.w.nats[0].mapped(Addr::v4([192, 168, 1, 10], 5000));
    assert!(mapped.is_some(), "the NAT still maps A");
}

#[test]
fn pb4_one_carrier_nat_two_lans() {
    let a = Lan::Natted(
        1,
        Addr::v4([192, 168, 1, 10], 5000),
        [198, 18, 100, 1],
        Mapping::PerSocket,
        Filter::Ip,
        120_000,
    );
    let b = Lan::Natted(
        2,
        Addr::v4([192, 168, 2, 20], 5000),
        [198, 18, 100, 1],
        Mapping::PerSocket,
        Filter::Ip,
        120_000,
    );
    let mut n = net(a, b, 2);
    n.both(30_000, 20);
    let peer = n.w.nodes[n.b].id;
    for v in n.w.nodes[n.a].pm.paths(&peer, n.w.now) {
        if v.rank == 1 && matches!(v.via, Via::Direct { .. }) {
            assert_eq!(v.state, State::Probing, "host probes fail: {v:?}");
        }
    }
    let r = n.route(n.a, n.b).expect("a path is used");
    assert!(
        r.primary.via
            != Via::Direct {
                local: LocalId(1),
                remote: Addr::v4([192, 168, 2, 20], 5000)
            }
    );
}

#[test]
fn pb5_which_nats_a_direct_path_crosses() {
    use Filter::*;
    use Mapping::*;
    for (am, af, bm, bf, direct) in [
        (PerSocket, Ip, PerSocket, Ip, true),
        (PerSocket, Port, PerSocket, Port, true),
        (PerDestination, Port, PerSocket, Ip, true),
        (PerDestination, Port, PerDestination, Port, false),
    ] {
        let mut n = net(natted(1, 10, am, af), natted(2, 20, bm, bf), 2);
        n.both(40_000, 20);
        assert_eq!(
            n.direct_in_use(n.a, n.b),
            direct,
            "{am:?} {af:?} / {bm:?} {bf:?}"
        );
        assert_eq!(
            n.direct_in_use(n.b, n.a),
            direct,
            "{am:?} {af:?} / {bm:?} {bf:?}, the other way"
        );
    }
}

#[test]
fn pb6_an_attacker_off_both_paths_reaches_no_victim() {
    let mut n = net(public(1, 1), public(2, 2), 1);
    n.both(10_000, 20);
    let victim = a4(66, 6, 666);
    let x = a4(77, 7, 777);
    let start = n.w.now;
    let mut k = 0usize;
    while n.w.now < start + 60_000 {
        n.w.send_ip(n.a, n.b, 0, 1000);
        n.w.send_ip(n.b, n.a, 0, 1000);
        // Off both paths: it gets copies only after they arrived, and sends them on
        // from its own address and from the victim's.
        let old: Vec<_> =
            n.w.recorded
                .iter()
                .rev()
                .skip(20)
                .take(4)
                .cloned()
                .collect();
        for d in old {
            let src = if k.is_multiple_of(2) { x } else { victim };
            k += 1;
            let dst = d.dst;
            n.w.inject(d.clone(), src, dst);
            n.w.inject(
                d,
                src,
                if dst == a4(0, 1, 5000) {
                    a4(0, 2, 5000)
                } else {
                    a4(0, 1, 5000)
                },
            );
        }
        n.w.run_until(n.w.now + 20);
        n.ok();
    }
    assert!(k > 1_000);
    assert!(
        n.w.stray_to(&victim.ip).is_empty(),
        "the victim receives nothing"
    );
    assert!(n.w.stray_to(&x.ip).is_empty(), "nor the attacker");
}

#[test]
fn pb7_an_idle_pair_sends_nothing_a_hub_session_one_keepalive_per_25_seconds() {
    let mut n = net(
        natted(1, 10, Mapping::PerSocket, Filter::Ip),
        public(2, 2),
        1,
    );
    n.both(10_000, 20);
    // Traffic stops. After its 60 seconds, the pair sends nothing.
    n.w.run_until(n.w.now + 70_000);
    let quiet = n.w.now;
    let before: Vec<usize> = n.w.recorded.iter().map(|d| d.uid as usize).collect();
    n.w.run_until(quiet + 3_600_000);
    n.ok();
    let a_pub = n.w.nats[0].public;
    let new: Vec<_> =
        n.w.recorded
            .iter()
            .filter(|d| !before.contains(&(d.uid as usize)))
            .collect();
    let pair: Vec<_> = new
        .iter()
        .filter(|d| {
            (d.src.ip == a_pub && d.dst == a4(0, 2, 5000))
                || (d.src == a4(0, 2, 5000) && d.dst.ip == a_pub)
        })
        .collect();
    assert!(
        pair.is_empty(),
        "the idle pair sent {} datagrams",
        pair.len()
    );
    let to_hub = new
        .iter()
        .filter(|d| d.src.ip == a_pub && d.dst == b4(0, 1, 7000))
        .count();
    // One keepalive per 25 seconds, and its answer comes back the other way.
    let expect = 3_600_000 / 25_000;
    assert!(
        to_hub.abs_diff(expect) <= 2,
        "{to_hub} keepalives to the hub, {expect} expected"
    );
}

#[test]
fn pb8_path_mtu_rises_on_a_jumbo_lan_and_falls_back() {
    let cfg = Config {
        max_size: 8944,
        ..Config::default()
    };
    let mut n = net_with(public(1, 1), Lan::Public(1, a4(0, 2, 5000)), 1, cfg);
    n.w.mtus.push((1, 1, 8944));
    n.both(30_000, 20);
    let r = n.route(n.a, n.b).unwrap();
    assert_eq!(r.primary.size, 8944);
    n.w.mtus.retain(|m| m.0 != 1);
    n.w.mtus.push((1, 1, 1472));
    let t0 = n.w.now;
    let mut fell = None;
    while n.w.now < t0 + 15_000 {
        n.both(n.w.now + 100, 20);
        if fell.is_none() && n.route(n.a, n.b).is_some_and(|r| r.primary.size == 1472) {
            fell = Some(n.w.now - t0);
        }
    }
    let fell = fell.expect("it falls");
    assert!(fell <= 10_000, "{fell} ms");
}

#[test]
fn pb9_a_lan_link_lost_for_one_second() {
    let mut n = net(
        Lan::Public(1, a4(0, 1, 5000)),
        Lan::Public(1, a4(0, 2, 5000)),
        1,
    );
    n.both(10_000, 10);
    let sessions = n.sessions();
    let t = n.w.now;
    n.w.cuts.push(Cut {
        a: 1,
        b: 1,
        until: t + 1_000,
        data_only: false,
    });
    let mut back = None;
    while n.w.now < t + 10_000 {
        n.both(n.w.now + 10, 10);
        if n.w.now > t + 1_000 && back.is_none() && n.direct_in_use(n.a, n.b) {
            let r = n.route(n.a, n.b).unwrap();
            if r.duplicate.is_none() {
                back = Some(n.w.now - (t + 1_000));
            }
        }
    }
    let back = back.expect("the direct path comes back");
    assert!(back <= 5_000, "{back} ms after the link returned");
    assert_eq!(n.sessions(), sessions, "no handshake");
}

#[test]
fn pb10_an_idle_pair_behind_a_forgetful_nat_loses_nothing() {
    let mut lan = natted(1, 10, Mapping::PerSocket, Filter::Ip);
    if let Lan::Natted(_, _, _, _, _, t) = &mut lan {
        *t = 30_000;
    }
    let mut n = net(lan, public(2, 2), 1);
    n.both(10_000, 20);
    // Idle for 100 s: the session lives on, the NAT forgets.
    n.w.run_until(n.w.now + 100_000);
    let (a_id, b_id) = (n.w.nodes[n.a].id, n.w.nodes[n.b].id);
    let (a0, b0) = (
        n.w.nodes[n.b].ip_in.get(&a_id).copied().unwrap_or(0),
        n.w.nodes[n.a].ip_in.get(&b_id).copied().unwrap_or(0),
    );
    let (mut sa, mut sb) = (0, 0);
    let t = n.w.now;
    while n.w.now < t + 3_000 {
        if n.w.send_ip(n.a, n.b, 0, 1000) {
            sa += 1;
        }
        if n.w.send_ip(n.b, n.a, 0, 1000) {
            sb += 1;
        }
        n.w.run_until(n.w.now + 20);
        n.ok();
    }
    n.w.run_until(n.w.now + 100);
    assert_eq!(
        n.w.nodes[n.b].ip_in.get(&a_id).copied().unwrap_or(0) - a0,
        sa
    );
    assert_eq!(
        n.w.nodes[n.a].ip_in.get(&b_id).copied().unwrap_or(0) - b0,
        sb,
        "no packet is lost"
    );
}

#[test]
fn pb11_a_restart_while_the_peer_holds_the_old_session() {
    let mut n = net(public(1, 1), public(2, 2), 1);
    n.both(10_000, 20);
    assert!(
        n.w.nodes[n.a].hints.contains_key(&n.w.nodes[n.b].id),
        "A has a hint"
    );
    // A restarts: a new path manager, its key store (the hint) kept.
    let a = n.a;
    let hints = n.w.nodes[a].hints.clone();
    n.w.nodes[a].pm = PathManager::new(Config::default());
    n.w.nodes[a].hints = hints;
    for s in 0..n.w.sessions.len() {
        if n.w.sessions[s].ends.contains(&a) {
            // A holds nothing; B still holds the old session until it ends.
            n.w.sessions[s].alive = false;
        }
    }
    let set: Vec<Local> = n.w.nodes[a].locals.iter().map(|(l, _)| *l).collect();
    n.w.feed(a, Input::Locals(&set));
    let hub = n.hubs[0];
    n.w.know(a, hub);
    n.w.know(a, n.b);
    n.w.session(a, hub, SessionKind::Normal, 1);
    let t = n.w.now;
    n.w.handshake(a, n.b, SessionKind::Normal, 1)
        .expect("the hint is used");
    let mut direct_at = None;
    while n.w.now < t + 2_000 {
        n.both(n.w.now + 5, 5);
        if direct_at.is_none() && n.direct_in_use(n.a, n.b) {
            direct_at = Some(n.w.now - t);
        }
    }
    let at = direct_at.expect("a direct path again");
    // One handshake (by fiat here) and two round trips of 10 ms.
    assert!(at <= 100, "{at} ms");
}

#[test]
fn pb12_a_path_that_passes_probes_and_drops_data() {
    let mut n = net(public(1, 1), public(2, 2), 1);
    n.both(10_000, 10);
    assert!(n.direct_in_use(n.a, n.b));
    let t = n.w.now;
    n.w.cuts.push(Cut {
        a: 1,
        b: 2,
        until: u64::MAX,
        data_only: true,
    });
    let peer = n.w.nodes[n.b].id;
    let mut last = None;
    while n.w.now < t + 6_000 {
        n.both(n.w.now + 10, 10);
        let r = n.route(n.a, n.b).unwrap();
        if last.is_none() && matches!(r.primary.via, Via::Relayed(_)) {
            last = Some(n.w.now - t);
        }
    }
    let at = last.expect("traffic moves to another path");
    assert!(at <= 3_000 + 500, "{at} ms");
    let demoted = n.w.nodes[n.a]
        .pm
        .paths(&peer, n.w.now)
        .into_iter()
        .any(|v| v.demoted && matches!(v.via, Via::Direct { .. }));
    assert!(demoted, "ranked last");
}

/// Whether `from` has a relayed path toward `to` that is Validated or Suspect.
fn relayed_alive(n: &Net, from: usize, to: usize) -> bool {
    let peer = n.w.nodes[to].id;
    n.w.nodes[from]
        .pm
        .paths(&peer, n.w.now)
        .into_iter()
        .any(|v| {
            matches!(v.via, Via::Relayed(_)) && matches!(v.state, State::Validated | State::Suspect)
        })
}

/// A member that only receives has a path in use, probed once a second (§6: a session
/// has traffic if an IP packet was sent **or received** on it; the path in use is probed
/// once a second if nothing authenticated on it in that second). With the direct path
/// cut, A sends to B on the relayed path; then the hub drops everything (a restart). B
/// finds its relayed path dead about when A does: about 1 s, rto, and `max(3 rto, 1 s)`
/// of Suspect, not the 5-second measurement. The hub goes at three points of B's
/// measurement cycle, so a 5-second probe can't pass for the one-second one.
#[test]
fn a_member_that_only_receives_finds_its_relayed_path_dead_as_a_sender_does() {
    for offset in [0u64, 1_700, 3_400] {
        let mut n = net(public(1, 1), public(2, 2), 1);
        n.w.cuts.push(Cut {
            a: 1,
            b: 2,
            until: u64::MAX,
            data_only: false,
        });
        n.flow(n.a, n.b, 20_000 + offset, 10);
        let (a, b) = (n.w.nodes[n.a].id, n.w.nodes[n.b].id);
        for (x, peer) in [(n.a, b), (n.b, a)] {
            let views = n.w.nodes[x].pm.paths(&peer, n.w.now);
            assert!(
                views
                    .iter()
                    .all(|v| matches!(v.via, Via::Relayed(_)) || v.state == State::Probing),
                "only the relayed path is up: {views:?}"
            );
            assert!(relayed_alive(&n, x, if x == n.a { n.b } else { n.a }));
        }
        let t = n.w.now;
        n.w.hubs_up = false;
        let (mut a_at, mut b_at) = (None, None);
        while n.w.now < t + 10_000 && (a_at.is_none() || b_at.is_none()) {
            n.flow(n.a, n.b, n.w.now + 10, 10);
            if a_at.is_none() && !relayed_alive(&n, n.a, n.b) {
                a_at = Some(n.w.now - t);
            }
            if b_at.is_none() && !relayed_alive(&n, n.b, n.a) {
                b_at = Some(n.w.now - t);
            }
        }
        let a_at = a_at.expect("A, the sender, finds its relayed path dead");
        let b_at = b_at.expect("B, which only receives, finds its relayed path dead");
        eprintln!("hub gone at +{offset} ms: A's relayed path dead at {a_at} ms, B's at {b_at} ms");
        assert!(a_at <= 2_500, "A, the sender: {a_at} ms");
        assert!(b_at <= 2_500, "B, which only receives: {b_at} ms");
    }
}
