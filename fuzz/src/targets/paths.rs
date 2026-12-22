//! Target 21: the path manager (`k5-net-path`) under arbitrary event sequences and
//! frame bytes, in its model world: two members (one behind a NAT), a hub, a hostile
//! member, and an attacker who replays, reorders and forwards what it recorded from any
//! address.
//!
//! The input is a script of one-byte operations, each with a few bytes of arguments:
//! time passing, IP packets either way, the attacker's copies, raw bytes sent as a probe
//! or as a control frame of this file's range by a peer on its own session, a hostile
//! list, a move, a new session, the leases, a cut link, and a peer's fresh request sent on
//! from the receiver's own address ahead of the original (paths draft 7 §2).
//!
//! Besides the driver's oracles (no panic, the time bound, the allocation bound): the
//! world's own oracle, which checks `spec/k5p-paths-v1.md` §12's PA1 to PA8 at every
//! step (see `k5-net-path`'s `model`), as draft 7 words them. A violation is a failure.

use k5net_path::addr::Addr;
use k5net_path::model::{Content, Cut, Filter, Mapping, Nat, World, a4, b4};
use k5net_path::wire::{self, Cand, LaneRecord, Probe, Record, Report, ReportRecord};
use k5net_path::{Config, Input, LocalId, SessionKind, State, Table, Via};

use crate::Target;
use crate::mutate::Shape;
use crate::reach::{Reached, hit};

/// The most operations one input runs.
const MAX_OPS: usize = 48;
/// The most simulated time one input covers.
const MAX_TIME_MS: u64 = 90_000;

struct Script<'a> {
    d: &'a [u8],
    i: usize,
}

impl Script<'_> {
    fn byte(&mut self) -> u8 {
        let b = self.d.get(self.i).copied().unwrap_or(0);
        self.i += 1;
        b
    }

    fn bytes(&mut self, n: usize) -> &[u8] {
        let start = self.i.min(self.d.len());
        let end = (self.i + n).min(self.d.len());
        self.i += n;
        &self.d[start..end]
    }

    fn done(&self) -> bool {
        self.i >= self.d.len()
    }
}

struct Scene {
    w: World,
    a: usize,
    b: usize,
    c: usize,
    ab: usize,
}

fn scene() -> Scene {
    let mut w = World::new();
    let h = w.add_node(1, true, Config::default(), &[(0, b4(0, 1, 7000), 120, 0)]);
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
    let c = w.add_node(
        0xC0,
        false,
        Config::default(),
        &[(0, a4(0, 3, 5000), 120, 3)],
    );
    for m in [a, b, c] {
        w.know(m, h);
        w.session(m, h, SessionKind::Normal, 1);
    }
    w.know(a, b);
    w.know(b, c);
    w.relay(a, b, h, 0);
    // A first session needs a relayed path (§7.1): B and C have one too.
    w.relay(b, c, h, 0);
    let ab = w.session(a, b, SessionKind::Normal, 1);
    w.session(b, c, SessionKind::Normal, 1);
    Scene { w, a, b, c, ab }
}

fn addr_of(code: u8) -> Addr {
    match code % 8 {
        0 => a4(0, 2, 5000),
        1 => Addr::v4([198, 18, 100, 1], 40_001),
        2 => b4(0, 1, 7000),
        3 => a4(66, 1, 1000 + u16::from(code)),
        4 => Addr::v4([192, 168, 1, 10], 5000),
        5 => a4(0, 3, 5000),
        6 => Addr::v4([10, 0, 0, 1], 53),
        _ => a4(77, 7, 777),
    }
}

fn paths_manager(d: &[u8]) {
    let mut sc = scene();
    let mut s = Script { d, i: 0 };
    let mut ops = 0;
    while !s.done() && ops < MAX_OPS && sc.w.now < MAX_TIME_MS {
        ops += 1;
        let op = s.byte();
        match op % 13 {
            0 => {
                let dt = u64::from(s.byte()) * 23;
                let t = sc.w.now + dt;
                sc.w.run_until(t);
            }
            1 | 2 => {
                let len = 32 + usize::from(s.byte()) * 5;
                let count = s.byte();
                // The count byte's top bit: the hostile member sends to B instead.
                let (f, t) = match (op % 13, count >> 7) {
                    (_, 1) => (sc.c, sc.b),
                    (1, _) => (sc.a, sc.b),
                    _ => (sc.b, sc.a),
                };
                for _ in 0..1 + count % 4 {
                    sc.w.send_ip(f, t, 0, len);
                }
            }
            3 => {
                let k = usize::from(s.byte());
                let (src, dst) = (s.byte(), s.byte());
                if let Some(d) = sc.w.recorded.iter().rev().nth(k % 64).cloned() {
                    let dst = if dst.is_multiple_of(2) {
                        d.dst
                    } else {
                        addr_of(dst)
                    };
                    sc.w.inject(d, addr_of(src), dst);
                }
            }
            4 => {
                let k = usize::from(s.byte());
                if let Some(d) = sc.w.recorded.iter().rev().nth(k % 64).cloned() {
                    let (src, dst) = (d.src, d.dst);
                    sc.w.inject(d, src, dst);
                }
            }
            5 | 6 => {
                // A peer sends raw bytes of its own on its session: as a probe, or as a
                // control frame of this file's range.
                let (from, to) = if op % 13 == 5 {
                    (sc.b, sc.a)
                } else {
                    (sc.c, sc.b)
                };
                let ctype = 0x30 + s.byte() % 8;
                let n = usize::from(s.byte()) * 3;
                let body = s.bytes(n).to_vec();
                // The REPORT codec (d10 §7.3): what parses encodes back to the same bytes.
                if ctype == wire::CTYPE_REPORT
                    && let Ok(r) = Report::parse(&body)
                {
                    assert_eq!(r.to_bytes().as_deref(), Some(&body[..]), "{r:?}");
                    if !r.lanes.is_empty() {
                        hit(Reached::PathLaneRecords);
                    }
                }
                let Some(sess) = sc.w.normal_between(from, to) else {
                    continue;
                };
                let remote = sc.w.nodes[to].locals[0].0.addr;
                let remote = if to == sc.a {
                    Addr::v4([198, 18, 100, 1], 40_001)
                } else {
                    remote
                };
                let via = Via::Direct {
                    local: LocalId(1),
                    remote,
                };
                let content = if op % 13 == 5 {
                    Content::Probe(body)
                } else {
                    Content::Control(ctype, body)
                };
                sc.w.emit(from, sess, 0, via, k5net_path::Df::Set, content);
            }
            7 => {
                // The hostile member names addresses to B.
                let n = usize::from(s.byte() % 33);
                let records: Vec<Record> = (0..n)
                    .map(|_| Record {
                        kind: s.byte() % 4,
                        lane: s.byte() % 3,
                        addr: addr_of(s.byte()),
                    })
                    .collect();
                if let Some(sess) = sc.w.normal_between(sc.c, sc.b) {
                    let generation = u32::from(s.byte()) + 1;
                    let body = Cand {
                        generation,
                        records,
                    }
                    .to_bytes()
                    .expect("at most 32");
                    let b_id = sc.w.nodes[sc.b].id;
                    let e = usize::from(sc.w.sessions[sess].ends[1] == sc.c);
                    let idx = sc.w.sessions[sess].idx[e];
                    sc.w.nodes[sc.c]
                        .control_queue
                        .push_back((b_id, idx, wire::CTYPE_CAND, body));
                }
            }
            8 => {
                let port = 5000 + u16::from(s.byte() % 3);
                if s.byte().is_multiple_of(2) {
                    sc.w.set_locals(sc.a, &[(0, Addr::v4([192, 168, 1, 10], port), 120, 1)]);
                } else {
                    sc.w.set_locals(sc.b, &[(0, a4(0, 2, port), 120, 2)]);
                }
            }
            9 => {
                let old = sc.ab;
                sc.ab = sc.w.session(sc.a, sc.b, SessionKind::Normal, 1);
                if s.byte().is_multiple_of(2) {
                    sc.w.end(old);
                }
            }
            10 => {
                let x = s.byte();
                let b_id = sc.w.nodes[sc.b].id;
                sc.w.feed(
                    sc.a,
                    Input::Lease {
                        peer: b_id,
                        direct: x & 1 == 0,
                        relayed: x & 2 == 0,
                    },
                );
            }
            12 => {
                // A fresh probe request from A to B, sent on by the attacker from B's own
                // address before the original arrives: authentic and new to B's replay
                // window, so it reaches B's path manager, which doesn't answer it (d7 §2);
                // the original, arriving after, is a replay.
                let Some(sess) = sc.w.normal_between(sc.a, sc.b) else {
                    continue;
                };
                let token = [s.byte(); 8];
                let req = Probe::Request {
                    token,
                    tag: [0; 4],
                    len: 48,
                }
                .to_vec();
                let remote = sc.w.nodes[sc.b].locals[0].0.addr;
                let via = Via::Direct {
                    local: LocalId(1),
                    remote,
                };
                sc.w.emit(sc.a, sess, 0, via, k5net_path::Df::Set, Content::Probe(req));
                if let Some(d) = sc.w.recorded.back().cloned()
                    && d.dst == remote
                {
                    sc.w.inject(d, remote, remote);
                }
            }
            _ => {
                let until = sc.w.now + u64::from(s.byte()) * 40;
                let data_only = s.byte().is_multiple_of(2);
                sc.w.cuts.push(Cut {
                    a: 1,
                    b: 2,
                    until,
                    data_only,
                });
            }
        }
        sc.w.check_state();
        if let Some(v) = sc.w.violation() {
            panic!("{v}");
        }
        reached(&sc);
    }
    reached(&sc);
}

/// What the world reached, counted for the reach test.
fn reached(sc: &Scene) {
    for n in [sc.a, sc.b] {
        let node = &sc.w.nodes[n];
        let c = node.pm.counters();
        for p in node.pm.peer_ids() {
            for v in node.pm.paths(&p, sc.w.now) {
                if v.table == Table::Pair
                    && v.state != State::Probing
                    && matches!(v.via, Via::Direct { .. })
                {
                    hit(Reached::PathValidated);
                }
                if v.state == State::Suspect {
                    hit(Reached::PathSuspect);
                }
            }
        }
        if c.requests_answered > 0 {
            hit(Reached::PathAnswered);
        }
        if c.probe_malformed
            + c.cand_refused
            + c.report_refused
            + c.ctype_unknown
            + c.records_skipped
            > 0
        {
            hit(Reached::PathRefused);
        }
        if c.budget_waits > 0 {
            hit(Reached::PathBudget);
        }
        if c.request_refused > 0 {
            hit(Reached::PathOwnRefused);
        }
    }
}

/// The seeds: scripts that make a direct path, send hostile lists, and send the frames
/// of `spec/k5p-paths-v1.md` §11 as raw bytes.
fn paths_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // Traffic both ways for a while (8 rounds of 4.6 s, 24 of the 48 operations an
    // input may run): a direct path forms.
    let mut s = Vec::new();
    for _ in 0..8 {
        s.extend([1, 40, 1, 2, 40, 1, 0, 200]);
    }
    seeds.push(s.clone());
    // The same with an attacker's copies and replays among it.
    let mut t = s.clone();
    for k in 0..8u8 {
        t.extend([3, k, k, k + 1, 4, k, 0, 9]);
    }
    seeds.push(t);
    // A hostile list naming victims, many times, under traffic.
    let mut h = Vec::new();
    for g in 0..12u8 {
        h.extend([7, 32]);
        for k in 0..32u8 {
            h.extend([1, 0, 3 + 8 * k]);
        }
        // Generations above the member's own lists.
        h.push(100 + g);
        // Traffic between C and B, so B probes what C names.
        h.extend([1, 40, 0x81, 0, 200]);
    }
    seeds.push(h);
    // The §11 frames as raw bytes from a peer: a request, a response, a CAND, a REPORT.
    let req = Probe::Request {
        token: [0x31; 8],
        tag: [0x32; 4],
        len: 48,
    }
    .to_vec();
    let mut r = s.clone();
    r.extend([5, 0, 16]);
    r.extend(&req);
    let cand = Cand {
        generation: 1,
        records: vec![Record {
            kind: 1,
            lane: 0,
            addr: Addr::v4([192, 0, 2, 1], 51820),
        }],
    }
    .to_bytes()
    .expect("one record");
    r.extend([6, 0, 10]);
    r.extend(&cand);
    r.extend([0, 0]);
    r.extend([6, 3, 10]);
    r.extend([1, 0, 0, 0, 0x32, 0x32, 0x32, 0x32]);
    r.extend([0u8; 22]);
    seeds.push(r);
    // A REPORT with lane records (d10 §7.3), from C to B on their session: one tag
    // record and four lane records, 108 bytes; and one with a reserved byte set.
    let rep = Report {
        records: vec![ReportRecord {
            tag: [0x32; 4],
            rx_packets: 9,
            rx_bytes: 900,
            rx_rate: 1000,
        }],
        lanes: (0..4u8)
            .map(|lane| LaneRecord {
                lane,
                settled: 100 + u64::from(lane),
                count: 90,
            })
            .collect(),
    }
    .to_bytes()
    .expect("1 and 4 records");
    let mut l = s.clone();
    l.extend([6, 3, 36]);
    l.extend(&rep);
    let mut bad = rep.clone();
    bad[30] = 1;
    l.extend([6, 3, 36]);
    l.extend(&bad);
    seeds.push(l);
    // The path in use is cut under traffic: it goes Suspect, then back to Probing.
    let mut c = s.clone();
    c.extend([11, 100, 1]);
    for _ in 0..10 {
        c.extend([1, 40, 1, 0, 20]);
    }
    seeds.push(c);
    // Recorded datagrams sent on again from the receiver's own address and from a hub's
    // (paths draft 7 §2: the first kind of request is refused, the second answered).
    let mut o = s.clone();
    for k in 0..8u8 {
        o.extend([3, k, 0, 0, 3, k, 2, 0]);
    }
    o.extend([12, 7, 0, 10, 12, 8]);
    seeds.push(o);
    // A move, a new session, leases off and on, a cut, under traffic.
    let mut m = s.clone();
    m.extend([
        8, 1, 0, 1, 40, 2, 9, 0, 10, 1, 1, 40, 2, 10, 0, 11, 50, 1, 1, 40, 2, 0, 250, 0, 250,
    ]);
    seeds.push(m);
    seeds
}

/// Target 21.
pub fn targets() -> Vec<Target> {
    vec![Target {
        name: "path_manager",
        what: "k5-net-path: arbitrary event sequences and frame bytes in the model world, with spec/k5p-paths-v1.md §12's PA1-PA8 checked at every step",
        run: paths_manager,
        seeds: paths_seeds,
        shape: Shape {
            fields: &[(0, 1), (1, 1), (2, 1), (3, 1)],
            lengths: &[8, 16, 64, 160],
            max_len: 2_048,
        },
        max_alloc: 512 * 1024 * 1024,
    }]
}
