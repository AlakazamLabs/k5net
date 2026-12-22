//! `spec/k5p-paths-v1.md` §12, PA1 to PA8, as runtime checks over randomised event
//! sequences: the model world's oracle (`src/model.rs`) checks each property, stated from
//! §12's sentence and from what the world knows to be true, as an attacker records,
//! replays, reorders, injects and forwards packets from any address, a hostile peer
//! names addresses, and a party holding only a peer's X25519 key makes a restricted
//! session. A hand-rolled generator (SplitMix64) makes every run reproducible from its
//! seed.
//!
//! `K5P_PATH_SEEDS` (a count) and `K5P_PATH_STEPS` run more; the defaults (4 seeds of 600
//! steps) keep the gate quick. The mutation runs use 12 of 1,500. `K5P_PATH_EXPECT` names properties that must be violated (the mutation runs:
//! each rule broken on a throwaway commit must make its property fail).

use std::collections::BTreeSet;

use k5net_path::addr::Addr;
use k5net_path::model::{Content, Cut, Filter, Mapping, Nat, Rng, World, a4, b4};
use k5net_path::wire::{self, Cand, Probe, Record};
use k5net_path::*;

struct Scene {
    w: World,
    a: usize,
    b: usize,
    c: usize,
    x: usize,
    hubs: [usize; 2],
    ab: usize,
    rng: Rng,
    victims: Vec<[u8; 4]>,
}

fn lie(observed: Addr, t: u64) -> Addr {
    Addr {
        port: observed.port ^ ((t / 5_000) as u16 & 0xff),
        ..observed
    }
}

fn scene(seed: u64) -> Scene {
    let mut w = World::new();
    let h1 = w.add_node(1, true, Config::default(), &[(0, b4(0, 1, 7000), 120, 0)]);
    let h2 = w.add_node(2, true, Config::default(), &[(0, b4(0, 2, 7000), 120, 0)]);
    // Every machine has the roster, hubs included.
    w.know(h1, h2);
    w.nats.push(Nat::new(
        &[1],
        Addr::v4([198, 18, 100, 1], 0).ip,
        Mapping::PerSocket,
        Filter::Ip,
    ));
    let a = w.add_node(
        0xA0,
        false,
        Config::default(),
        &[(0, Addr::v4([192, 168, 1, 10], 5000), 120, 1)],
    );
    let b = w.add_node(
        0xB0,
        false,
        Config::default(),
        &[(0, a4(0, 2, 5000), 120, 2)],
    );
    // C: a member the policy lets A and B talk to, and hostile.
    let c = w.add_node(
        0xC0,
        false,
        Config::default(),
        &[(0, a4(0, 3, 5000), 120, 3)],
    );
    // X: holds only B's X25519 key, so it can make a restricted session with B.
    let x = w.add_node(
        0xD0,
        false,
        Config::default(),
        &[(0, a4(0, 4, 5000), 120, 4)],
    );
    for m in [a, b, c] {
        w.know(m, h1);
        w.know(m, h2);
        w.session(m, h1, SessionKind::Normal, 1);
        w.session(m, h2, SessionKind::Normal, 1);
    }
    w.know(a, b);
    w.know(a, c);
    w.know(b, c);
    w.know(b, x);
    w.relay(a, b, h1, 0);
    w.relay(a, c, h1, 0);
    let ab = w.session(a, b, SessionKind::Normal, 1);
    w.session(a, c, SessionKind::Normal, 1);
    w.session(b, c, SessionKind::Normal, 1);
    w.session(b, x, SessionKind::Restricted, 1);
    // A restricted session beside the normal one, as K5P §5 allows until the next normal
    // session: anything on it must leave the pair's paths alone.
    w.session(a, b, SessionKind::Restricted, 1);
    w.run_until(2_000);
    Scene {
        w,
        a,
        b,
        c,
        x,
        hubs: [h1, h2],
        ab,
        rng: Rng(seed),
        victims: vec![
            [198, 18, 66, 1],
            [198, 18, 66, 2],
            [192, 168, 1, 77],
            [198, 19, 0, 1],
        ],
    }
}

impl Scene {
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.rng.below(xs.len() as u64) as usize]
    }

    fn addr(&mut self) -> Addr {
        let victim = self.victims[self.rng.below(self.victims.len() as u64) as usize];
        let port = 1000 + self.rng.below(64) as u16;
        match self.rng.below(9) {
            0 => a4(0, 2, 5000),
            1 => Addr::v4([198, 18, 100, 1], 40_001 + self.rng.below(4) as u16),
            2 => a4(0, 4, 5000),
            3 => b4(0, 1, 7000),
            4 => Addr::v4([192, 168, 1, 10], 5000),
            5 => a4(0, 3, 5000),
            _ => Addr::v4(victim, port),
        }
    }

    /// One random step.
    fn step(&mut self) {
        let op = self.rng.below(100);
        let w = &mut self.w;
        match op {
            0..=29 => {
                let dt = [1, 5, 20, 100, 500, 2_000, 10_000][self.rng.below(7) as usize];
                let t = w.now + dt;
                w.run_until(t);
            }
            30..=49 => {
                let (f, t) = [
                    (self.a, self.b),
                    (self.b, self.a),
                    (self.c, self.a),
                    (self.a, self.c),
                ][self.rng.below(4) as usize];
                let len = 64 + self.rng.below(1300) as usize;
                for _ in 0..1 + self.rng.below(8) {
                    w.send_ip(f, t, 0, len);
                }
            }
            50..=59 => {
                // Forward a recorded datagram from any address to any address.
                if w.recorded.is_empty() {
                    return;
                }
                let k = self.rng.below(w.recorded.len().min(64) as u64) as usize;
                let d = w.recorded[w.recorded.len() - 1 - k].clone();
                let src = self.addr();
                let dst = if self.rng.one_in(2) {
                    d.dst
                } else {
                    self.addr()
                };
                self.w.inject(d, src, dst);
            }
            60..=64 => {
                // Replay, unchanged, or after a delay.
                if w.recorded.is_empty() {
                    return;
                }
                let k = self.rng.below(w.recorded.len() as u64) as usize;
                let d = w.recorded[k].clone();
                let (src, dst) = (d.src, d.dst);
                w.inject(d, src, dst);
            }
            65..=69 => {
                // The relay attack (§13): a request that went to an address its peer
                // doesn't have (one a hostile peer named) is carried on to the peer's
                // real address from where it was sent; the answer, which goes back to
                // that address, is carried on to the requester from there.
                let real = |n: usize| match n {
                    n if n == self.b => Some(a4(0, 2, 5000)),
                    n if n == self.c => Some(a4(0, 3, 5000)),
                    _ => None,
                };
                let req = w
                    .recorded
                    .iter()
                    .rev()
                    .take(32)
                    .filter(
                        |d| matches!(&d.sealed.content, Content::Probe(p) if p.first() == Some(&1)),
                    )
                    .find_map(|d| {
                        let ends = w.sessions[d.sealed.sess].ends;
                        let peer = if ends[0] == d.sealed.from {
                            ends[1]
                        } else {
                            ends[0]
                        };
                        real(peer).filter(|r| *r != d.dst).map(|r| (d.clone(), r))
                    });
                if let Some((d, peer_addr)) = req {
                    let (src, via) = (d.src, d.dst);
                    w.inject(d, via, peer_addr);
                    w.run_until(w.now + 6);
                    let resp = w
                        .recorded
                        .iter()
                        .rev()
                        .take(16)
                        .find(|r| r.dst == via && r.src == peer_addr)
                        .cloned();
                    if let Some(r) = resp {
                        w.inject(r, via, src);
                    }
                }
            }
            70..=74 => {
                // C names addresses: victims at many ports, private ones, hubs', A's own.
                let s = w.normal_between(self.c, self.a);
                let Some(s) = s else { return };
                let n = 1 + self.rng.below(32) as usize;
                let records: Vec<Record> = (0..n)
                    .map(|_| Record {
                        kind: 1 + self.rng.below(2) as u8,
                        lane: 0,
                        addr: self.addr(),
                    })
                    .collect();
                let generation = (self.w.now / 100) as u32 + 1;
                let body = Cand {
                    generation,
                    records,
                }
                .to_bytes()
                .unwrap();
                let a_id = self.w.nodes[self.a].id;
                let idx = self.w.sessions[s].idx[usize::from(self.w.sessions[s].ends[1] == self.c)];
                self.w.nodes[self.c]
                    .control_queue
                    .push_back((a_id, idx, wire::CTYPE_CAND, body));
            }
            75..=79 => {
                // On a restricted session with B (X's, or A's beside the normal one):
                // lists, probe requests and responses straight to B's address.
                let limited: Vec<usize> = (0..self.w.sessions.len())
                    .filter(|s| {
                        let x = &self.w.sessions[*s];
                        x.alive && x.kind == SessionKind::Restricted && x.ends.contains(&self.b)
                    })
                    .collect();
                if limited.is_empty() {
                    return;
                }
                let s = self.pick(&limited);
                let ends = self.w.sessions[s].ends;
                let from = if ends[0] == self.b { ends[1] } else { ends[0] };
                let via = Via::Direct {
                    local: LocalId(1),
                    remote: a4(0, 2, 5000),
                };
                let content = match self.rng.below(3) {
                    0 => {
                        let records: Vec<Record> = (0..1 + self.rng.below(6))
                            .map(|_| Record {
                                kind: 1,
                                lane: 0,
                                addr: self.addr(),
                            })
                            .collect();
                        let body = Cand {
                            generation: 1 + self.rng.below(9) as u32,
                            records,
                        }
                        .to_bytes()
                        .unwrap();
                        Content::Control(wire::CTYPE_CAND, body)
                    }
                    1 => Content::Probe(
                        Probe::Request {
                            token: [self.rng.below(256) as u8; 8],
                            tag: [0; 4],
                            len: 48,
                        }
                        .to_vec(),
                    ),
                    _ => Content::Probe(
                        Probe::Response {
                            token: [self.rng.below(256) as u8; 8],
                            tag: [0; 4],
                            observed: a4(0, 2, 5000),
                            req_len: 80,
                        }
                        .to_vec(),
                    ),
                };
                self.w.emit(from, s, 0, via, Df::Set, content);
            }
            80..=82 => {
                // A or B moves: a new port, or back.
                let port = 5000 + self.rng.below(3) as u16;
                if self.rng.one_in(2) {
                    self.w
                        .set_locals(self.a, &[(0, Addr::v4([192, 168, 1, 10], port), 120, 1)]);
                } else {
                    self.w.set_locals(self.b, &[(0, a4(0, 2, port), 120, 2)]);
                }
            }
            83..=85 => {
                // A new normal session between A and B; the old one ends a little later.
                let old = self.ab;
                self.ab = self.w.session(self.a, self.b, SessionKind::Normal, 1);
                let t = self.w.now + self.rng.below(3_000);
                self.w.run_until(t);
                if self.rng.one_in(4) {
                    // Sometimes the old one lingers: two normal sessions at once.
                } else {
                    self.w.end(old);
                }
            }
            86..=87 => {
                let (d, r) = (self.rng.one_in(3), !self.rng.one_in(4));
                let b_id = self.w.nodes[self.b].id;
                self.w.feed(
                    self.a,
                    Input::Lease {
                        peer: b_id,
                        direct: !d,
                        relayed: r,
                    },
                );
            }
            88..=89 => {
                let until = self.w.now + [500, 2_000, 8_000][self.rng.below(3) as usize];
                let data_only = self.rng.one_in(3);
                self.w.cuts.push(Cut {
                    a: 1,
                    b: 2,
                    until,
                    data_only,
                });
            }
            90..=91 => {
                // The relayed path closes or comes back.
                let up: Vec<usize> = (0..self.w.relays.len())
                    .filter(|r| self.w.relays[*r].up)
                    .collect();
                if !up.is_empty() && self.rng.one_in(2) {
                    let r = self.pick(&up);
                    self.w.unrelay(r);
                } else {
                    self.w.relay(self.a, self.b, self.hubs[0], 0);
                }
            }
            92 => {
                let r = a4(0, 2, 5000);
                self.w.feed(
                    self.a,
                    Input::OuterIcmp {
                        local: LocalId(1),
                        remote: r,
                        mtu: 576,
                    },
                );
            }
            93..=94 => {
                // Hub 1 lies about what it observed, or stops.
                let h = self.hubs[0];
                self.w.nodes[h].lie = if self.w.nodes[h].lie.is_some() {
                    None
                } else {
                    Some(lie)
                };
            }
            95..=96 => {
                // X's restricted session with B ends, or a new one starts.
                let r = (0..self.w.sessions.len()).find(|s| {
                    self.w.sessions[*s].alive && self.w.sessions[*s].kind == SessionKind::Restricted
                });
                match r {
                    Some(s) => self.w.end(s),
                    None => {
                        self.w.session(self.b, self.x, SessionKind::Restricted, 1);
                    }
                }
            }
            _ => {
                // B has a control frame waiting on one of its restricted sessions (a
                // pair-key frame): it probes that session's own paths.
                let limited: Vec<usize> = (0..self.w.sessions.len())
                    .filter(|s| {
                        let x = &self.w.sessions[*s];
                        x.alive && x.kind == SessionKind::Restricted && x.ends.contains(&self.b)
                    })
                    .collect();
                if limited.is_empty() {
                    return;
                }
                let s = self.pick(&limited);
                let ends = self.w.sessions[s].ends;
                let e = usize::from(ends[1] == self.b);
                let other = self.w.nodes[ends[1 - e]].id;
                let idx = self.w.sessions[s].idx[e];
                self.w.feed(
                    self.b,
                    Input::ControlWaiting {
                        peer: other,
                        session: idx,
                    },
                );
            }
        }
    }
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// The properties a mutation run says must be violated (`K5P_PATH_EXPECT`): each item a
/// property, or several joined by `|` of which one must be.
fn expected() -> Vec<String> {
    std::env::var("K5P_PATH_EXPECT")
        .ok()
        .map(|v| {
            v.split(',')
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// A mutation run's verdict: each expected item violated.
fn assert_expected(expect: &[String], violated: &BTreeSet<String>) {
    for p in expect {
        assert!(
            p.split('|').any(|x| violated.contains(x)),
            "the mutation was meant to break {p}; violated: {violated:?}"
        );
    }
}

#[test]
fn pa1_to_pa8_hold_under_random_attack() {
    let seeds = env("K5P_PATH_SEEDS", 4);
    let steps = env("K5P_PATH_STEPS", 600);
    let expect = expected();
    let mut checked = [0u64; 10];
    let (mut withdrawn, mut kept) = (0u64, 0u64);
    let mut violated: BTreeSet<String> = BTreeSet::new();
    for seed in 0..seeds {
        let mut sc = scene(seed);
        for _ in 0..steps {
            sc.step();
            sc.w.check_state();
            if sc.w.violation().is_some() && expect.is_empty() {
                panic!(
                    "seed {seed} at {} ms: {}",
                    sc.w.now,
                    sc.w.violation().unwrap()
                );
            }
        }
        for (k, c) in sc.w.oracle.checked.iter().enumerate() {
            checked[k] += c;
        }
        withdrawn += sc.w.oracle.withdrawn_judged;
        kept += sc.w.oracle.kept_judged;
        violated.extend(sc.w.oracle.violated.keys().cloned());
        if let Some(v) = sc.w.violation() {
            println!("seed {seed}: {v}");
        }
    }
    println!("checks made, PA1..PA8 and S13: {:?}", &checked[1..]);
    println!("PA3: paths judged whose record had left the list {withdrawn}, of them kept {kept}");
    println!("violated: {violated:?}");
    if expect.is_empty() {
        // Every check ran, so a clean run means something.
        for (k, c) in checked.iter().enumerate().skip(1) {
            assert!(*c > 0, "check {k} (PA1..PA8, then S13) was never made");
        }
        // And PA3's rule for withdrawn records was reached, kept paths among them.
        assert!(
            withdrawn > 0,
            "no path was judged after its record left the list"
        );
        assert!(kept > 0, "no kept path was judged");
    } else {
        assert_expected(&expect, &violated);
    }
}

/// A hub's limited table for a member on a restricted session, under lists (d9 §7.1, d11
/// §1), judged by the oracle: the list in force (at most 4 records, all on lane 0, or the
/// list is dropped whole), kept paths, and the limit of 4 direct paths with kept ones.
/// The member has 11 addresses that answer probes; it sends lists of 3 or 4 of the first
/// 6 (sometimes one on lane 1, sometimes a `gen` not above the last), and lists of 5 of
/// the other 5, at intervals of 1 to 12 seconds; before some of those, its first
/// addresses are gone for 35 s, so the hub's kept paths there end and its table has room.
#[test]
fn limited_tables_at_a_hub_hold_their_lists_and_four_direct_paths() {
    let seeds = env("K5P_PATH_SEEDS", 4);
    let expect = expected();
    let mut violated: BTreeSet<String> = BTreeSet::new();
    let (mut withdrawn, mut kept, mut limit) = (0u64, 0u64, 0u64);
    for seed in 0..seeds.max(4) {
        let mut w = World::new();
        let h = w.add_node(1, true, Config::default(), &[(0, b4(0, 1, 7000), 120, 0)]);
        let first: Vec<Addr> = (0..6u8).map(|k| a4(0, 10 + k, 5000)).collect();
        let other: Vec<Addr> = (0..5u8).map(|k| a4(0, 20 + k, 5000)).collect();
        let locals: Vec<(u8, Addr, u8, u32)> = first
            .iter()
            .chain(&other)
            .map(|a| (0, *a, 120, 2))
            .collect();
        let m = w.add_node(0xE0, false, Config::default(), &locals);
        w.know(m, h);
        let s = w.session(m, h, SessionKind::Restricted, 1);
        w.run_until(1_000);
        let mut rng = Rng(0x1174 + seed);
        let mut generation = 50u32;
        let via = Via::Direct {
            local: LocalId(1),
            remote: b4(0, 1, 7000),
        };
        for _ in 0..24 {
            let wide = rng.one_in(4);
            // Before some of the 5-record lists, the member's first addresses (but the
            // one it sends from) go away for 35 s: the hub's kept paths there go silent
            // and are erased, so its table has room again.
            let moved = wide && rng.one_in(2);
            if moved {
                let few: Vec<(u8, Addr, u8, u32)> = std::iter::once(first[0])
                    .chain(other.iter().copied())
                    .map(|a| (0, a, 120, 2))
                    .collect();
                w.set_locals(m, &few);
                let t = w.now + 35_000;
                w.run_until(t);
            }
            let records: Vec<Record> = if wide {
                other
                    .iter()
                    .map(|a| Record {
                        kind: 1,
                        lane: 0,
                        addr: *a,
                    })
                    .collect()
            } else {
                let mut pool = first.clone();
                let n = 3 + rng.below(2) as usize;
                (0..n)
                    .map(|_| {
                        let a = pool.remove(rng.below(pool.len() as u64) as usize);
                        Record {
                            kind: 1,
                            lane: u8::from(rng.one_in(10)),
                            addr: a,
                        }
                    })
                    .collect()
            };
            if !rng.one_in(6) {
                generation += 1;
            }
            let body = Cand {
                generation,
                records,
            }
            .to_bytes()
            .unwrap();
            w.emit(
                m,
                s,
                0,
                via,
                Df::Set,
                Content::Control(wire::CTYPE_CAND, body),
            );
            let t = w.now + [1_000, 3_000, 6_000, 12_000][rng.below(4) as usize];
            w.run_until(t);
            if moved {
                w.set_locals(m, &locals);
            }
            w.check_state();
            if w.violation().is_some() && expect.is_empty() {
                panic!("seed {seed} at {} ms: {}", w.now, w.violation().unwrap());
            }
        }
        withdrawn += w.oracle.withdrawn_judged;
        kept += w.oracle.kept_judged;
        limit += w.oracle.limit_judged;
        violated.extend(w.oracle.violated.keys().cloned());
        if let Some(v) = w.violation() {
            println!("seed {seed}: {v}");
        }
    }
    println!(
        "limited tables: withdrawn judged {withdrawn}, kept {kept}, tables at the limit {limit}; violated: {violated:?}"
    );
    if expect.is_empty() {
        assert!(
            withdrawn > 0 && kept > 0,
            "withdrawn {withdrawn}, kept {kept}"
        );
        assert!(limit > 0, "no limited table reached 4 direct paths");
    } else {
        assert_expected(&expect, &violated);
    }
}
