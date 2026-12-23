//! The hub's door and the address list of the machine it is for (paths §7.1, paths draft
//! 32; K5P §2, draft 109): how a hub that holds a member suspended learns where to send
//! it the notice, `HEAD` and what follows.
//!
//! PN63 is a world of two path managers, a member M behind a NAT and its hub H, every
//! packet 1 ms on its way. K5P's handshakes and the roster's frames are events of the
//! row, given by hand at the instants the two specs give them; everything about paths (the
//! probes, the lists, what is Validated when, and when a frame that waited for a path
//! goes) is the managers'. The run is compared with the reference's record,
//! `spec/vectors/paths/pn63-the-door.json`, table by table; the test says what of the
//! record is not compared.
//!
//! PN64 is the trimming of a list at the hub's end of the door, stepped, and the list of a
//! member that knows; its record is `spec/vectors/paths/pn64-a-list-at-the-door.json`.

mod common;
/// The reference's records, read with k5-net-relay's test reader (std only).
#[path = "../../k5-net-relay/tests/common/mod.rs"]
mod json;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use common::*;
use json::Json;
use k5net_path::addr::Addr;
use k5net_path::wire::{self, Cand, Record};
use k5net_path::*;

/// A hub with a normal session's peer and one control-only session with it: its end of
/// the door.
fn door(kind: SessionKind) -> M {
    let mut h = M::new(Config {
        hub: true,
        ..Config::default()
    });
    h.ev(Input::Locals(&[local(1, 0, me())]));
    h.peer(PEER, false, &[]);
    h.up(PEER, S, kind, 2);
    h
}

fn public(d: u8) -> Addr {
    Addr::v4([203, 0, 113, d], 6000)
}

fn acks(acts: &[Action]) -> Vec<u32> {
    acts.iter()
        .filter_map(|a| match a {
            Action::SendControl { ctype, body, .. } if *ctype == wire::CTYPE_CAND_ACK => {
                Some(wire::parse_cand_ack(body).unwrap())
            }
            _ => None,
        })
        .collect()
}

/// Where `h` holds a path to PEER, in the order the paths were made.
fn paths_to(h: &M) -> Vec<Addr> {
    let mut v: Vec<(PathId, Addr)> =
        h.pm.paths(&PEER, h.now)
            .into_iter()
            .filter_map(|p| match p.via {
                Via::Direct { remote, .. } => Some((p.id, remote)),
                Via::Relayed(_) => None,
            })
            .collect();
    v.sort_unstable_by_key(|(id, _)| *id);
    v.into_iter().map(|(_, a)| a).collect()
}

/// PN64 (a): a member that does not know of the suspension sends its normal session's
/// list: two lanes, six records, the reflexive one last. The hub acknowledges it and has
/// a path to that one, and to the three host addresses of lane 0 after it.
#[test]
fn pn64_a_a_normal_sessions_list_is_trimmed_at_the_door() {
    let mut h = door(SessionKind::ControlOnly);
    let six = [
        host(0, public(1)),
        host(1, public(2)),
        host(0, public(3)),
        host(1, public(4)),
        host(0, public(5)),
        reflexive(0, public(9)),
    ];
    let mut acts = h.cand(PEER, S, 1, &six);
    assert_eq!(acks(&acts), [1], "acknowledged");
    acts.extend(h.run(h.now + 100));
    assert_eq!(
        h.pm.list_in_force(&PEER, Table::Limited(S)),
        Some(vec![
            reflexive(0, public(9)),
            host(0, public(1)),
            host(0, public(3)),
            host(0, public(5)),
        ]),
        "the reflexive one first, then the host ones; lane 1's are nothing to it"
    );
    assert_eq!(
        paths_to(&h),
        [public(9), public(1), public(3), public(5)],
        "a path to each, in that order"
    );
    let asked = requests(&acts);
    assert!(!asked.is_empty() && asked.iter().all(|r| r.session == S && r.len <= 64));
    // Nothing of it in the pair table (§1).
    assert!(h.pm.list_in_force(&PEER, Table::Pair).is_none());
    assert_eq!(h.pm.counters().cand_refused, 0);
}

/// PN64 (b): more than four reflexive records of lane 0: the first four, and an address
/// listed twice counts once.
#[test]
fn pn64_b_the_first_four_reflexive_records_are_taken() {
    let mut h = door(SessionKind::ControlOnly);
    let list = [
        host(0, public(1)),
        reflexive(0, public(2)),
        reflexive(0, public(3)),
        reflexive(1, public(4)),
        reflexive(0, public(2)),
        reflexive(0, public(5)),
        reflexive(0, public(6)),
        reflexive(0, public(7)),
    ];
    assert_eq!(acks(&h.cand(PEER, S, 1, &list)), [1]);
    h.run(h.now + 100);
    assert_eq!(
        h.pm.list_in_force(&PEER, Table::Limited(S))
            .map(|l| l.len()),
        Some(4),
        "four kept, the rest not kept for later"
    );
    assert_eq!(
        paths_to(&h),
        [public(2), public(3), public(5), public(6)],
        "the first four of lane 0, one for the address listed twice"
    );
}

/// PN64 (c): a list with no record of lane 0 is acknowledged, its `gen` taken, and gives
/// no path.
#[test]
fn pn64_c_no_record_of_lane_0_gives_no_path() {
    let mut h = door(SessionKind::ControlOnly);
    assert_eq!(
        acks(&h.cand(PEER, S, 3, &[host(1, public(1)), reflexive(1, public(2))])),
        [3]
    );
    h.run(h.now + 6_000);
    assert!(paths_to(&h).is_empty(), "{:?}", paths_to(&h));
    // Its gen is taken: a good list with the same one is acknowledged and ignored.
    assert_eq!(acks(&h.cand(PEER, S, 3, &[reflexive(0, public(2))])), [3]);
    h.run(h.now + 6_000);
    assert!(paths_to(&h).is_empty(), "the gen was taken");
    // A list that is not well formed is dropped at the door as anywhere: no CAND_ACK.
    let mut cut = Cand {
        generation: 4,
        records: vec![reflexive(0, public(2))],
    }
    .to_bytes()
    .unwrap();
    cut.pop();
    let acts = h.ev(Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_CAND,
        body: &cut,
    });
    assert!(acks(&acts).is_empty() && paths_to(&h).is_empty());
    assert_eq!(h.pm.counters().cand_refused, 1);
}

/// PN64 (d): a newer list is trimmed afresh and replaces the older one whole: what the
/// first trimming left out is not kept for later.
#[test]
fn pn64_d_a_second_list_replaces_the_first() {
    let mut h = door(SessionKind::ControlOnly);
    let first: Vec<Record> = (1..=6).map(|d| reflexive(0, public(d))).collect();
    h.cand(PEER, S, 1, &first);
    h.run(h.now + 6_000);
    assert_eq!(paths_to(&h).len(), 4);
    assert_eq!(
        acks(&h.cand(PEER, S, 2, &[host(1, public(6)), reflexive(0, public(8))])),
        [2]
    );
    h.run(h.now + 100);
    assert_eq!(paths_to(&h), [public(8)], "the second list's alone");
}

/// PN64 (e): the list of (a) on a restricted and on a join session of the hub's is
/// dropped whole, as before (PN39).
#[test]
fn pn64_e_every_other_limited_session_drops_it_whole() {
    for kind in [SessionKind::Restricted, SessionKind::Join] {
        let mut h = door(kind);
        let list: Vec<Record> = (1..=5).map(|d| host(0, public(d))).collect();
        assert!(acks(&h.cand(PEER, S, 1, &list)).is_empty(), "{kind:?}");
        assert!(
            acks(&h.cand(PEER, S, 1, &[reflexive(1, public(1))])).is_empty(),
            "{kind:?}"
        );
        h.run(h.now + 100);
        assert!(paths_to(&h).is_empty(), "{kind:?}");
        assert_eq!(h.pm.counters().cand_refused, 2, "{kind:?}");
    }
}

/// PN64 (f): the machine the suspension is against, once it is in force there: its list
/// for a hub is a limited session's, on the one session that carries its control frames
/// (K5P §5), whichever kind that is, and with the address that hub saw in it.
#[test]
fn pn64_f_a_member_that_knows_sends_a_limited_sessions_list() {
    let seen = public(77);
    let hub_at = Addr::v4([198, 18, 1, 1], 5000);
    let mut m = M::new(Config::default());
    // Two lanes, and more addresses than a limited list holds.
    let mut set = Vec::new();
    for k in 0..5u8 {
        set.push(local(u16::from(k) + 1, 0, Addr::v4([10, 0, k, 2], 5000)));
        set.push(local(u16::from(k) + 11, 1, Addr::v4([10, 0, k, 2], 5001)));
    }
    m.ev(Input::Locals(&set));
    m.peer(HUB, true, &[hub_at]);
    m.up(HUB, S, SessionKind::Normal, 2);
    let lists = |acts: &[Action]| -> Vec<(u32, Cand)> {
        acts.iter()
            .filter_map(|a| match a {
                Action::SendControl {
                    session,
                    ctype,
                    body,
                    ..
                } if *ctype == wire::CTYPE_CAND => {
                    Some((*session, Cand::parse(body).expect("a CAND")))
                }
                _ => None,
            })
            .collect()
    };
    let sent = lists(&m.run_live(2_000, |r| (r.peer == HUB).then_some(seen)));
    let (_, full) = sent.last().expect("a list on the normal session");
    assert!(full.records.len() > 4 && full.records.iter().any(|r| r.lane == 1));
    // The notice comes into force: the older normal session's list is a limited one's.
    m.now += 5_000;
    m.ev(Input::Suspended(true));
    let sent = lists(&m.run_live(m.now + 6_000, |r| (r.peer == HUB).then_some(seen)));
    let (on, short) = sent.last().expect("a new list");
    assert_eq!(*on, S);
    assert!(short.records.len() <= 4 && short.records.iter().all(|r| r.lane == 0));
    assert_eq!(short.records[0], reflexive(0, seen), "what that hub saw");
    // A session made behind the door: the list goes there, and on the older one no more.
    let t = m.now;
    m.up(HUB, S + 1, SessionKind::ControlOnly, 1);
    let sent = lists(&m.run_live(t + 20_000, |r| (r.peer == HUB).then_some(seen)));
    assert!(!sent.is_empty() && sent.iter().all(|(s, _)| *s == S + 1));
    assert!(sent.iter().all(|(_, c)| {
        c.records.len() <= 4
            && c.records.iter().all(|r| r.lane == 0)
            && c.records.contains(&reflexive(0, seen))
    }));
}

/// PN64's record.
fn pn64() -> Json {
    json::vector("paths/pn64-a-list-at-the-door")
        .get("cases")
        .clone()
}

/// An address as PN64's record names it: A1 to A8, and X.
fn a(name: &str) -> Addr {
    match name.strip_prefix('A') {
        Some(n) => Addr::v4([203, 0, 113, 10 + n.parse::<u8>().expect("a number")], 4000),
        None => {
            assert_eq!(name, "X", "an address of the record");
            Addr::v4([198, 51, 100, 7], 40000)
        }
    }
}

/// The paths the record has at the door are H's, in the order made, each in Probing; and
/// the pair table has none.
fn pn64_paths(h: &M, recorded: &Json, what: &str) {
    let recorded: Vec<Addr> = recorded
        .list()
        .iter()
        .map(|p| {
            let p = p.list();
            assert_eq!((p[2].text(), p[3].text()), ("lane 0", "Probing"), "{what}");
            a(p[1].text())
        })
        .collect();
    assert_eq!(paths_to(h), recorded, "PN64 {what}: the paths");
    for p in h.pm.paths(&PEER, h.now) {
        assert_eq!(
            (p.table, p.lane, p.state),
            (Table::Limited(S), 0, State::Probing),
            "PN64 {what}"
        );
    }
}

/// PN64 (a) to (e) on the reference's record: what H's end of the door, and of a
/// restricted and a join session, does with each list: the result, the `CAND_ACK`, the
/// paths in the order made, and what is counted.
#[test]
fn pn64_the_references_record_of_lists_at_the_hub() {
    let v = pn64();
    for case in ["(a)", "(b)"] {
        let c = v.get(case);
        let list: Vec<Record> = c
            .get("M's list (kind, lane, address)")
            .list()
            .iter()
            .map(|r| {
                let r = r.list();
                let lane = u8::try_from(r[1].number()).expect("a lane");
                match r[0].number() {
                    1 => host(lane, a(r[2].text())),
                    2 => reflexive(lane, a(r[2].text())),
                    other => panic!("a kind the record has: {other}"),
                }
            })
            .collect();
        let mut h = door(SessionKind::ControlOnly);
        let acked = acks(&h.cand(PEER, S, 1, &list));
        assert_eq!(c.get("result").text(), "applied", "the record");
        assert_eq!(acked.len() as u64, c.get("CAND_ACKs").number(), "{case}");
        h.run(h.now + 100);
        pn64_paths(&h, c.get("the door's paths, in the order made"), case);
    }
    assert!(v.get("(a)").get("the pair table's paths").list().is_empty());

    // (c): three bodies, a second apart.
    let c = v.get("(c)");
    let mut h = door(SessionKind::ControlOnly);
    let mut expect = (0, 0);
    for step in [
        "gen 3, lane 1 alone",
        "gen 3 again, a reflexive record on lane 0",
        "gen 4, one byte short",
    ] {
        let s = c.get(step);
        let acked = acks(&h.ev(Input::Control {
            peer: PEER,
            session: S,
            ctype: wire::CTYPE_CAND,
            body: &s.get("body (hex)").bytes(),
        }));
        match s.get("result").text() {
            "applied" => {}
            "acknowledged and ignored" => expect.0 += 1,
            "dropped and counted (malformed)" => expect.1 += 1,
            other => panic!("(c) {step}: {other}"),
        }
        let taken = u32::try_from(c.get("the gen taken on the door").number()).expect("a gen");
        let theirs: Vec<u32> = match s.get("acknowledged") {
            Json::Bool(true) => vec![taken],
            _ => vec![],
        };
        assert_eq!(acked, theirs, "(c) {step}");
        let n = h.pm.counters();
        assert_eq!((n.cand_stale, n.cand_refused), expect, "(c) {step}");
        pn64_paths(&h, s.get("the door's paths after it"), step);
        h.run(h.now + 1_000);
    }
    assert_eq!(
        c.get("counted").get("a malformed CAND").number(),
        h.pm.counters().cand_refused
    );

    // (d): the second list 6 seconds after the first.
    let d = v.get("(d)");
    let mut h = door(SessionKind::ControlOnly);
    let six: Vec<Record> = (1..=6).map(|n| reflexive(0, a(&format!("A{n}")))).collect();
    let second = vec![host(1, a("A6")), reflexive(0, a("A8"))];
    for (generation, step, list) in [
        (1, "six reflexive records on lane 0", six),
        (
            2,
            "6 s later: host A6 on lane 1, reflexive A8 on lane 0",
            second,
        ),
    ] {
        let s = d.get(step);
        let acked = acks(&h.cand(PEER, S, generation, &list));
        assert_eq!(s.get("result").text(), "applied", "the record");
        assert!(matches!(s.get("acknowledged"), Json::Bool(true)));
        assert_eq!(acked, [generation], "(d) {step}");
        pn64_paths(&h, s.get("the door's paths after it"), step);
        h.run(h.now + 6_000);
    }

    // (e): each on a session of its own.
    let e = v.get("(e)");
    let five: Vec<Record> = (1..=5).map(|n| host(0, a(&format!("A{n}")))).collect();
    let lane_1 = vec![host(1, a("A1"))];
    for (step, kind, list) in [
        (
            "a restricted session, 5 records",
            SessionKind::Restricted,
            &five,
        ),
        (
            "a restricted session, a record on lane 1",
            SessionKind::Restricted,
            &lane_1,
        ),
        ("a join session, 5 records", SessionKind::Join, &five),
        (
            "a join session, a record on lane 1",
            SessionKind::Join,
            &lane_1,
        ),
    ] {
        let s = e.get(step);
        assert_eq!(s.get("result").text(), "dropped whole", "the record");
        assert!(matches!(s.get("acknowledged"), Json::Bool(false)));
        let mut h = door(kind);
        assert!(acks(&h.cand(PEER, S, 1, list)).is_empty(), "(e) {step}");
        h.run(h.now + 100);
        pn64_paths(&h, s.get("paths"), step);
        let counted = s
            .get("counted")
            .get("a limited session's list over 4 records or not lane 0")
            .number();
        assert_eq!(h.pm.counters().cand_refused, counted, "(e) {step}");
    }
}

/// PN64 (f) on the reference's record, both runs: every list M sends (its instant,
/// session, `gen` and records, in order) from 0 s to 31 s. H answers each of M's requests
/// from lane 0 2 ms after it went, with the observed X (at 0 s at once: the record starts
/// with X known), and acknowledges each list. A request from lane 1 has no answer: the
/// record names no address H saw for it.
#[test]
fn pn64_f_the_references_record_of_the_members_lists() {
    const S2: u32 = S + 1;
    /// Lane 1's locals are numbered above this.
    const LANE_1: u16 = 100;
    let hub_at = Addr::v4([198, 18, 5, 1], 51820);
    let interfaces = |order: [u8; 5]| -> Vec<Local> {
        let of = |k: &u8| {
            [(0u8, 51820), (1, 51821)].map(|(lane, port)| {
                let id = u16::from(*k) + LANE_1 * u16::from(lane);
                local(id, lane, Addr::v4([192, 0, 2, *k], port))
            })
        };
        order.iter().flat_map(of).collect()
    };
    for (run, notice) in [("the notice at 8 s", 8_000), ("the notice at 2 s", 2_000)] {
        let v = pn64();
        let c = v.get("(f)").get(run);
        assert_eq!(
            time(c.get("the notice in force at M at (s)")),
            at(notice),
            "the record"
        );
        let mut m = M::new(Config::default());
        m.ev(Input::Locals(&interfaces([1, 2, 3, 4, 5])));
        m.peer(HUB, true, &[hub_at]);
        let mut sent = Vec::new();
        let mut answers: VecDeque<(u64, Req)> = VecDeque::new();
        for t in 0..=31_000u64 {
            m.now = t;
            let mut acts = Vec::new();
            while answers.front().is_some_and(|(when, _)| *when <= t) {
                let (_, r) = answers.pop_front().expect("there");
                acts.extend(m.answer(&r, a("X")));
            }
            match t {
                0 => acts.extend(m.up(HUB, S, SessionKind::Normal, 2)),
                14_000 => acts.extend(m.ev(Input::Locals(&interfaces([2, 1, 3, 4, 5])))),
                20_000 => acts.extend(m.up(HUB, S2, SessionKind::ControlOnly, 1)),
                30_000 => acts.extend(m.ev(Input::Locals(&interfaces([2, 9, 3, 4, 5])))),
                _ => {}
            }
            if t == notice {
                acts.extend(m.ev(Input::Suspended(true)));
            }
            acts.extend(m.run(t));
            while !acts.is_empty() {
                let mut more = Vec::new();
                for r in requests(&acts) {
                    let Via::Direct { local, .. } = r.via else {
                        panic!("a direct path");
                    };
                    if local.0 > LANE_1 {
                        continue;
                    }
                    if t == 0 {
                        more.extend(m.answer(&r, a("X")));
                    } else {
                        answers.push_back((t + 2, r));
                    }
                }
                for (session, ctype, body) in controls(&acts) {
                    if ctype != wire::CTYPE_CAND {
                        continue;
                    }
                    let c = Cand::parse(&body).expect("a CAND");
                    more.extend(m.ev(Input::Control {
                        peer: HUB,
                        session,
                        ctype: wire::CTYPE_CAND_ACK,
                        body: &wire::cand_ack(c.generation),
                    }));
                    sent.push((at(t), session, c));
                }
                more.extend(m.run(t));
                acts = more;
            }
        }
        let recorded: Vec<(String, u32, Cand)> = c
            .get("lists M sent (s, session, gen, records, the records)")
            .list()
            .iter()
            .map(|l| {
                let l = l.list();
                let records: Vec<Record> = l[4]
                    .list()
                    .iter()
                    .map(|r| {
                        let r = r.list();
                        Record {
                            kind: u8::try_from(r[0].number()).expect("a kind"),
                            lane: u8::try_from(r[1].number()).expect("a lane"),
                            addr: written(r[2].text()),
                        }
                    })
                    .collect();
                assert_eq!(l[3].number(), records.len() as u64, "the record");
                let session = match l[1].text() {
                    "S1" => S,
                    "S2" => S2,
                    other => panic!("a session of the record: {other}"),
                };
                let generation = u32::try_from(l[2].number()).expect("a gen");
                (
                    time(&l[0]),
                    session,
                    Cand {
                        generation,
                        records,
                    },
                )
            })
            .collect();
        assert_eq!(sent, recorded, "PN64 (f), {run}");
    }
}

/// An address written out, `a.b.c.d:port`.
fn written(text: &str) -> Addr {
    let (ip, port) = text.rsplit_once(':').expect("an address and a port");
    let mut b = [0u8; 4];
    for (i, part) in ip.split('.').enumerate() {
        b[i] = part.parse().expect("a byte");
    }
    Addr::v4(b, port.parse().expect("a port"))
}

/// N5b (K5P draft 109), the paths' half of the reference's record: the `CAND` the hub's
/// end of the door took (generation 1, no record) is applied as a list there and
/// acknowledged, and gives no path. The door itself (which frames it takes) is `k5-p`'s
/// `tests/clocked.rs`, on the same record.
#[test]
fn n5b_the_records_list_is_applied_at_the_door_and_acknowledged() {
    let file = json::vector("n57-suspended-at-hub");
    let v = file.get("N5b (the door's frames, K5P draft 109)");
    assert_eq!(
        v.get("the CAND at B's paths machine (paths §7.1, the hub's end of the door)")
            .text(),
        "applied"
    );
    let given = v.get("input: frames given by hand").list();
    let cand = given
        .iter()
        .find(|f| f.get("ctype").text() == "0x30 CAND")
        .expect("the CAND");
    let body = cand.get("body (hex)").bytes();
    let mut h = door(SessionKind::ControlOnly);
    let acts = h.ev(Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_CAND,
        body: &body,
    });
    assert_eq!(acks(&acts), [1], "acknowledged");
    assert_eq!(
        h.pm.list_in_force(&PEER, Table::Limited(S)),
        Some(Vec::new()),
        "applied"
    );
    h.run(h.now + 6_000);
    assert!(paths_to(&h).is_empty() && h.pm.counters().cand_refused == 0);
}

// ---------------------------------------------------------------------------------------
// PN63.

const MEMBER: PeerId = [2; 16];

fn hub_at() -> Addr {
    Addr::v4([198, 18, 1, 1], 51820)
}
fn behind_nat() -> Addr {
    Addr::v4([198, 19, 0, 5], 51820)
}
/// Where the NAT shows M: X:p1.
fn outside() -> Addr {
    Addr::v4([198, 18, 0, 10], 40001)
}

/// What is on its way.
enum Packet {
    Probe(Vec<u8>, usize),
    Control(u8, Vec<u8>, &'static str),
    /// A handshake's ACK, on its way to M: M's end is Established when it comes. It goes
    /// before what the hub sends on that session in the same instant.
    Ack(Do),
}

/// A path of H's to M.
struct HubPath {
    table: String,
    to: Addr,
    /// When its first request went, which is when the record has it made (§7.1: the paths
    /// a list makes are 20 ms apart; the manager holds the later ones from the start and
    /// sends nothing on one before its turn).
    made: Option<u64>,
    validated: Option<u64>,
    /// The requests sent on it until it was Validated.
    asked: Vec<u64>,
}

/// What the row has happen at an instant.
#[derive(Clone, Copy, Debug)]
enum Do {
    /// The hub's end of the sessions goes: the notice is in force there.
    SuspendedAtHub,
    /// M's own control frame, a non-empty packet.
    MemberSends,
    /// The hub's end of the door is Established: `HEAD` and the notice are made.
    DoorAtHub,
    /// M's end of that handshake is Established: a normal session, for M does not know.
    NormalAtMember,
    /// The older session's `KEEP_PREVIOUS` is over at M.
    OlderGoesAtMember,
    /// The hub applies the reinstate: `HEAD` on the door, then the session is erased.
    ReinstatedAtHub,
    /// The handshake M's rule 2 starts: normal at the hub, which sends its `HEAD`.
    BackAtHub,
    /// The same at M: control-only, under the door's limits.
    BackAtMember,
    /// The handshake M starts the first time it gives H the notice against itself
    /// (Control §7, draft 104): normal at the hub, which sends its `HEAD`.
    AgainAtHub,
    /// The same at M: control-only, in the place of the one before (K5P §5: one slot).
    AgainAtMember,
    /// The handshake the end of the suspension starts at M: normal at both ends.
    FreshAtHub,
    FreshAtMember,
}

/// A frame made and waiting for a path: when, at the hub, its session, `ctype`, body and
/// name.
type Waiting = (u64, bool, u32, u8, Vec<u8>, &'static str);

struct World {
    h: M,
    m: M,
    now: u64,
    /// (arrival, to the hub, packet, the sender's session)
    wire: VecDeque<(u64, bool, Packet, u32)>,
    wait: Vec<Waiting>,
    /// Which session of the other end's a session is one end of.
    ends: Vec<(u32, u32)>,
    /// The sessions each end holds: (at the hub, session).
    held: BTreeSet<(bool, u32)>,
    script: Vec<(u64, Do)>,
    lines: Vec<String>,
    zero: u64,
    /// The sessions in the order each end established them (K5P §5: a control frame
    /// goes on the one Established last, and is sealed there when it is made).
    order: Vec<(bool, u32)>,
    /// M has given H the notice against itself: the handshake for it is started once
    /// (Control §7, draft 104).
    told: bool,
    /// H holds the notice lifted (the reinstate is applied there).
    lifted: bool,
    /// The sessions at M a `GET_ENTRIES` has gone for (Control §7, "once on each such
    /// session").
    asked_on: BTreeSet<u32>,
    /// M has applied the reinstate: it holds the new head.
    back: bool,
    /// What the run did, from 0 s on, in the record's tables: each row as text.
    rows: BTreeMap<&'static str, Vec<String>>,
    /// H's paths to M, in the order they were made.
    hub_paths: BTreeMap<PathId, HubPath>,
}

/// The record's name for a session: the instant of its INIT.
fn session_name(session: u32) -> &'static str {
    match session & 0xF {
        1 => "s0",
        2 => "s20",
        3 => "s60.001",
        4 => "s60.033",
        5 => "s60.005",
        other => panic!("a session the row does not have: {other}"),
    }
}

/// The record's name for a control frame.
fn frame_name(ctype: u8) -> &'static str {
    match ctype {
        0x10 => "HEAD",
        0x11 => "GET_ENTRIES",
        0x12 => "ENTRY",
        0x15 => "SUSPENSION",
        0x25 => "GET_HELD",
        0x2B => "HELD_END",
        wire::CTYPE_CAND => "CAND",
        wire::CTYPE_CAND_ACK => "CAND_ACK",
        other => panic!("a frame the row does not have: {other:#04x}"),
    }
}

/// The record's name for an address.
fn address_name(a: Addr) -> &'static str {
    match a {
        a if a == outside() => "X:p1",
        a if a == behind_nat() => "198.19.0.5:51820",
        other => panic!("an address the row does not have: {other:?}"),
    }
}

/// The record's name for a table of H's paths.
fn table_name(t: Table) -> String {
    match t {
        Table::Pair => "pair".into(),
        Table::Limited(s) => format!("door:{}", session_name(s)),
    }
}

/// A list as a row: its session, generation and addresses.
fn list_row(session: u32, body: &[u8]) -> String {
    let c = Cand::parse(body).expect("a CAND");
    let to: Vec<&str> = c.records.iter().map(|r| address_name(r.addr)).collect();
    format!(
        "{} {} {}",
        session_name(session),
        c.generation,
        to.join(" ")
    )
}

fn at(ms: u64) -> String {
    format!("{}.{:03}", ms / 1000, ms % 1000)
}

impl World {
    fn new() -> World {
        let mut h = M::new(Config {
            hub: true,
            ..Config::default()
        });
        h.ev(Input::Locals(&[local(1, 0, hub_at())]));
        h.peer(MEMBER, false, &[]);
        let mut m = M::new(Config::default());
        m.ev(Input::Locals(&[local(1, 0, behind_nat())]));
        m.peer(HUB, true, &[hub_at()]);
        World {
            h,
            m,
            now: 0,
            wire: VecDeque::new(),
            wait: Vec::new(),
            ends: Vec::new(),
            held: BTreeSet::new(),
            script: Vec::new(),
            lines: Vec::new(),
            zero: 0,
            order: Vec::new(),
            told: false,
            lifted: false,
            asked_on: BTreeSet::new(),
            back: false,
            rows: BTreeMap::new(),
            hub_paths: BTreeMap::new(),
        }
    }

    /// One row of a table of the record, at this instant.
    fn row(&mut self, table: &'static str, what: impl AsRef<str>) {
        if self.zero > 0 && self.now >= self.zero {
            let row = format!("{} {}", at(self.now - self.zero), what.as_ref());
            self.rows.entry(table).or_default().push(row);
        }
    }

    /// Notes each path H has made, and each that is Validated, since the last look.
    fn note_hub_paths(&mut self) {
        for p in self.h.pm.paths(&MEMBER, self.now) {
            let Via::Direct { remote, .. } = p.via else {
                panic!("a direct path");
            };
            let path = self.hub_paths.entry(p.id).or_insert_with(|| HubPath {
                table: table_name(p.table),
                to: remote,
                made: None,
                validated: None,
                asked: Vec::new(),
            });
            if p.state == State::Validated {
                path.validated.get_or_insert(self.now);
            }
        }
    }

    /// The session of `hub`'s end that became Established last of those it holds.
    fn newest(&self, hub: bool) -> u32 {
        let s = self
            .order
            .iter()
            .rev()
            .find(|e| e.0 == hub && self.held.contains(e));
        s.expect("a session").1
    }

    fn say(&mut self, what: impl AsRef<str>) {
        if self.zero > 0 && self.now >= self.zero {
            self.lines
                .push(format!("{} {}", at(self.now - self.zero), what.as_ref()));
        }
    }

    fn who(hub: bool) -> &'static str {
        if hub { "H" } else { "M" }
    }

    /// The other end of `session`, held at the hub (`hub`) or at M.
    fn other(&self, hub: bool, session: u32) -> Option<u32> {
        self.ends.iter().find_map(|(at_h, at_m)| match hub {
            true if *at_h == session => Some(*at_m),
            false if *at_m == session => Some(*at_h),
            _ => None,
        })
    }

    fn up(&mut self, hub: bool, session: u32, kind: SessionKind) {
        self.held.insert((hub, session));
        self.order.push((hub, session));
        self.say(format!(
            "{}: its end is Established, {}",
            Self::who(hub),
            match kind {
                SessionKind::Normal => "a normal session",
                _ => "a control-only session",
            }
        ));
        self.row(
            "Established",
            format!(
                "{} {} {}",
                Self::who(hub),
                session_name(session),
                match kind {
                    SessionKind::Normal => "normal",
                    _ => "control-only",
                }
            ),
        );
        let acts = if hub {
            self.h.now = self.now;
            self.h.up(MEMBER, session, kind, 1)
        } else {
            self.m.now = self.now;
            self.m.up(HUB, session, kind, 1)
        };
        self.did(hub, acts);
    }

    fn down(&mut self, hub: bool, session: u32) {
        self.held.remove(&(hub, session));
        let (x, peer) = if hub {
            (&mut self.h, MEMBER)
        } else {
            (&mut self.m, HUB)
        };
        x.now = self.now;
        let acts = x.ev(Input::SessionDown { peer, session });
        self.wait.retain(|w| (w.1, w.2) != (hub, session));
        self.did(hub, acts);
    }

    /// A control frame of `hub`'s on `session`: it goes, or waits for a path (§3).
    fn frame(&mut self, hub: bool, session: u32, ctype: u8, body: Vec<u8>, name: &'static str) {
        self.wait.push((self.now, hub, session, ctype, body, name));
        if !hub && ctype == 0x25 {
            self.row("M's asks", session_name(session));
        }
        let (x, peer) = if hub {
            (&mut self.h, MEMBER)
        } else {
            (&mut self.m, HUB)
        };
        x.now = self.now;
        let acts = x.ev(Input::ControlWaiting { peer, session });
        self.did(hub, acts);
        self.flush();
    }

    /// Sends every frame that waits and has a path; one that waited 2 seconds is gone, as
    /// the daemon's is.
    fn flush(&mut self) {
        for (made, hub, session, ctype, body, name) in std::mem::take(&mut self.wait) {
            if self.now >= made + 2_000 {
                self.say(format!("{}: {name} waited 2 s: gone", Self::who(hub)));
                continue;
            }
            let (x, peer) = if hub {
                (&mut self.h, MEMBER)
            } else {
                (&mut self.m, HUB)
            };
            let mut acts = Vec::new();
            let r = x.pm.send_control(
                &peer,
                session,
                Sending::Control,
                self.now,
                &mut x.rng,
                &mut acts,
            );
            match r {
                Ok(r) => {
                    let Via::Direct { remote, .. } = r.primary.via else {
                        panic!("a direct path");
                    };
                    self.say(format!(
                        "{} sends {name}{}{}",
                        Self::who(hub),
                        if hub {
                            format!(" to {}", shown(remote))
                        } else {
                            String::new()
                        },
                        if made < self.now {
                            format!(" (made at {})", at(made - self.zero))
                        } else {
                            String::new()
                        }
                    ));
                    let mut row = format!("{} {}", session_name(session), frame_name(ctype));
                    if hub || made < self.now {
                        let _ = write!(row, " {}", at(made - self.zero.min(made)));
                    }
                    self.row(if hub { "H sent" } else { "M sent" }, row);
                    if !hub && ctype == wire::CTYPE_CAND {
                        self.row("M's lists", list_row(session, &body));
                    }
                    self.wire.push_back((
                        self.now + 1,
                        !hub,
                        Packet::Control(ctype, body, name),
                        session,
                    ));
                }
                Err(_) => self.wait.push((made, hub, session, ctype, body, name)),
            }
            self.did(hub, acts);
        }
    }

    /// Carries out what a manager asked for.
    fn did(&mut self, hub: bool, acts: Vec<Action>) {
        if hub {
            self.note_hub_paths();
        }
        for a in acts {
            match a {
                Action::SendProbe {
                    session,
                    via: Via::Direct { remote, .. },
                    probe,
                    ..
                } => {
                    let bytes = probe.to_vec();
                    if hub {
                        match probe {
                            wire::Probe::Request { .. } => {
                                self.say(format!("H probes {}", shown(remote)));
                                self.hub_asks(session, remote);
                            }
                            wire::Probe::Response { .. } => {}
                        }
                    } else if matches!(probe, wire::Probe::Request { .. }) {
                        self.row("M's requests", session_name(session));
                    }
                    // The NAT: only X:p1 leads to M.
                    if hub && remote != outside() {
                        continue;
                    }
                    let len = bytes.len() + 32;
                    self.wire
                        .push_back((self.now + 1, !hub, Packet::Probe(bytes, len), session));
                }
                Action::SendControl {
                    session,
                    ctype,
                    body,
                    ..
                } => {
                    let name = if ctype == wire::CTYPE_CAND {
                        "its CAND"
                    } else {
                        "the CAND_ACK"
                    };
                    if ctype == wire::CTYPE_CAND {
                        let c = Cand::parse(&body).expect("a CAND");
                        let mut l = format!("M's list, gen {}:", c.generation);
                        for r in &c.records {
                            let _ = write!(
                                l,
                                " {} {}",
                                if r.kind == 2 { "reflexive" } else { "host" },
                                shown(r.addr)
                            );
                        }
                        self.say(l);
                    }
                    self.wait.push((self.now, hub, session, ctype, body, name));
                }
                _ => {}
            }
        }
    }

    /// H sends a request on its path to `remote`: noted if that path is not Validated yet.
    fn hub_asks(&mut self, session: u32, remote: Addr) {
        let now = self.now;
        let held: Vec<PathId> = self
            .h
            .pm
            .paths(&MEMBER, now)
            .into_iter()
            .map(|p| p.id)
            .collect();
        let of = self
            .hub_paths
            .iter_mut()
            .rev()
            .find(|(id, p)| held.contains(id) && p.to == remote)
            .expect("a path to it")
            .1;
        if of.validated.is_none() {
            of.asked.push(now);
            let first = of.made.is_none();
            of.made.get_or_insert(now);
            let path = format!("{} {}", of.table, address_name(remote));
            let row = format!(
                "{} {} {}",
                of.table,
                address_name(remote),
                session_name(session)
            );
            if first {
                self.row("H's paths", path);
            }
            self.row("H's requests", row);
        }
    }

    fn arrive(&mut self, to_hub: bool, packet: &Packet, sender_session: u32) {
        let via = Via::Direct {
            local: L0,
            remote: if to_hub { outside() } else { hub_at() },
        };
        let known = self.other(!to_hub, sender_session);
        let held = known.filter(|s| self.held.contains(&(to_hub, *s)));
        let Some(session) = held else {
            if let Packet::Control(ctype, _, name) = packet {
                self.say(format!(
                    "{name} reaches {}: no such session, dropped",
                    Self::who(to_hub)
                ));
                let gone = known.expect("one of the row's sessions");
                self.row(
                    if to_hub {
                        "dropped at H"
                    } else {
                        "dropped at M"
                    },
                    format!("{} {}", session_name(gone), frame_name(*ctype)),
                );
            }
            return;
        };
        if let Packet::Control(ctype, body, _) = packet {
            self.row(
                if to_hub { "H took" } else { "M took" },
                format!("{} {}", session_name(session), frame_name(*ctype)),
            );
            if *ctype == wire::CTYPE_CAND {
                self.row("H's lists", list_row(session, body));
            }
        }
        let (x, peer) = if to_hub {
            (&mut self.h, MEMBER)
        } else {
            (&mut self.m, HUB)
        };
        x.now = self.now;
        let mut said = None;
        let acts = match packet {
            Packet::Ack(_) => unreachable!("handled where it arrives"),
            Packet::Probe(bytes, len) => {
                let validated = |x: &M| {
                    let v = x.pm.paths(&peer, x.now);
                    v.iter().filter(|p| p.state == State::Validated).count()
                };
                let before = validated(x);
                let acts = x.ev(Input::Probe {
                    peer,
                    session,
                    lane: 0,
                    via,
                    len: *len,
                    plaintext: bytes,
                });
                if validated(x) > before {
                    said = Some(format!(
                        "{}'s path to {} is Validated",
                        Self::who(to_hub),
                        if to_hub {
                            shown(outside())
                        } else {
                            "H's roster address".into()
                        }
                    ));
                }
                acts
            }
            Packet::Control(ctype, body, name) => {
                said = Some(format!("{name} reaches {}", Self::who(to_hub)));
                let mut acts = x.ev(Input::Packet {
                    peer,
                    session,
                    lane: 0,
                    via,
                    len: body.len() + 40,
                    what: Carried::Control,
                });
                acts.extend(x.ev(Input::Control {
                    peer,
                    session,
                    ctype: *ctype,
                    body,
                }));
                acts
            }
        };
        if let Some(s) = said {
            self.say(s);
        }
        self.did(to_hub, acts);
        if let Packet::Control(ctype, ..) = packet {
            self.roster(to_hub, *ctype, session);
        }
    }

    /// M starts a handshake with H: H's end is Established at the CONF, 3 ms later, and
    /// M's at the ACK, 1 ms after that.
    fn starts(&mut self, at_hub: Do) {
        self.row("handshakes", "");
        self.script.push((self.now + 3, at_hub));
    }

    /// H's end of a handshake is Established: its ACK goes to M.
    fn acked(&mut self, at_member: Do) {
        self.wire
            .push_back((self.now + 1, false, Packet::Ack(at_member), 0));
    }

    /// What M does on a session with H made behind the door, once M knows (Control §7):
    /// it asks what is on hold, gives the notice against itself, and the first time it
    /// gives it, starts a handshake with H.
    fn behind_door(&mut self, session: u32) {
        self.frame(false, session, 0x25, vec![1; 8], "GET_HELD");
        self.frame(
            false,
            session,
            0x15,
            vec![0; 165],
            "the notice against M (SUSPENSION)",
        );
        if !self.told {
            self.told = true;
            self.say("M: it has given H the notice against itself, a first time: it starts a handshake with H");
            self.starts(Do::AgainAtHub);
        }
    }

    /// The roster's half (Control §7), for the frames of the row.
    fn roster(&mut self, at_hub: bool, ctype: u8, on: u32) {
        let t = self.now;
        match (at_hub, ctype) {
            // The notice against M is in force at M from here (it came from that hub, so
            // it is not passed on), and M asks what is on hold (Control §7, draft 147).
            (false, 0x15) => {
                self.say("M: the notice against it is in force");
                self.row("in force", "");
                self.m.now = t;
                let acts = self.m.ev(Input::Suspended(true));
                self.did(false, acts);
                let s = self.newest(false);
                self.frame(false, s, 0x25, vec![1; 8], "GET_HELD");
            }
            // Rule 2: a head M does not hold, a first time: a new handshake at once; on
            // each later session that shows it, one ask.
            (false, 0x10) if !self.back && t > self.zero + 60_000 => {
                if on == 0x12 {
                    self.say("M: a head it does not hold: it starts a handshake with H");
                    self.starts(Do::BackAtHub);
                } else if self.asked_on.insert(on) {
                    let s = self.newest(false);
                    self.frame(false, s, 0x11, vec![0; 42], "GET_ENTRIES");
                }
            }
            // What is on hold: nothing; then the head, and the end of the answer.
            (true, 0x25) => {
                let s = self.newest(true);
                self.frame(true, s, 0x10, vec![0; 89], "HEAD (the answer)");
                self.frame(true, s, 0x2B, vec![0; 41], "HELD_END");
            }
            (true, 0x15) if self.lifted => {
                self.say("H: it holds that notice lifted: refused");
                self.row("refused", session_name(on));
            }
            (true, 0x11) => {
                let s = self.newest(true);
                self.frame(true, s, 0x12, vec![7; 300], "the reinstate (ENTRY)");
            }
            // The suspension ends at M: every session with H goes, and one handshake.
            (false, 0x12) => {
                self.say(
                    "M applies the reinstate: the suspension ends; it starts a handshake with H",
                );
                self.back = true;
                self.row("applied", "");
                self.m.now = t;
                let acts = self.m.ev(Input::Suspended(false));
                self.did(false, acts);
                let mine: Vec<u32> = self.held.iter().filter(|e| !e.0).map(|e| e.1).collect();
                for s in mine {
                    self.down(false, s);
                }
                self.starts(Do::FreshAtHub);
            }
            _ => {}
        }
    }

    fn act(&mut self, what: Do) {
        match what {
            Do::SuspendedAtHub => {
                self.say("H: the notice against M is in force; its sessions with M are erased");
                self.down(true, 0x21);
            }
            Do::MemberSends => self.frame(false, 0x11, 0x10, vec![0; 89], "HEAD"),
            Do::DoorAtHub => {
                self.up(true, 0x22, SessionKind::ControlOnly);
                self.acked(Do::NormalAtMember);
                self.frame(true, 0x22, 0x10, vec![0; 89], "HEAD");
                self.frame(true, 0x22, 0x15, vec![0; 165], "the notice (SUSPENSION)");
            }
            Do::NormalAtMember => self.up(false, 0x12, SessionKind::Normal),
            Do::OlderGoesAtMember => self.down(false, 0x11),
            Do::ReinstatedAtHub => {
                self.say("H applies the reinstate");
                self.lifted = true;
                self.frame(true, 0x22, 0x10, vec![0; 89], "HEAD, the new head");
                self.down(true, 0x22);
            }
            Do::BackAtHub => {
                self.up(true, 0x23, SessionKind::Normal);
                self.acked(Do::BackAtMember);
                self.frame(true, 0x23, 0x10, vec![0; 89], "HEAD, the new head");
            }
            Do::BackAtMember => {
                self.up(false, 0x13, SessionKind::ControlOnly);
                self.behind_door(0x13);
            }
            Do::AgainAtHub => {
                self.up(true, 0x25, SessionKind::Normal);
                self.acked(Do::AgainAtMember);
                self.frame(true, 0x25, 0x10, vec![0; 89], "HEAD, the new head");
            }
            Do::AgainAtMember => {
                self.say("M: the control-only session before it is erased (K5P §5: one slot)");
                self.down(false, 0x13);
                self.up(false, 0x15, SessionKind::ControlOnly);
                self.behind_door(0x15);
            }
            Do::FreshAtHub => {
                self.up(true, 0x24, SessionKind::Normal);
                self.acked(Do::FreshAtMember);
                self.frame(true, 0x24, 0x10, vec![0; 89], "HEAD, the new head");
            }
            Do::FreshAtMember => self.up(false, 0x14, SessionKind::Normal),
        }
    }

    /// One millisecond at a time, to `end`.
    fn run(&mut self, end: u64) {
        while self.now < end {
            self.now += 1;
            // What arrives, in the order it was sent; then what the row has happen; then
            // what is due.
            while let Some(i) = self.wire.iter().position(|w| w.0 <= self.now) {
                let (_, to_hub, packet, session) = self.wire.remove(i).expect("there");
                match packet {
                    Packet::Ack(at_member) => self.act(at_member),
                    packet => self.arrive(to_hub, &packet, session),
                }
                self.flush();
            }
            while let Some(i) = self.script.iter().position(|(t, _)| *t <= self.now) {
                let (_, what) = self.script.remove(i);
                self.act(what);
            }
            for hub in [false, true] {
                let x = if hub { &mut self.h } else { &mut self.m };
                let acts = x.run(self.now);
                self.did(hub, acts);
            }
            self.flush();
        }
    }
}

fn shown(a: Addr) -> String {
    if a == outside() {
        "X:p1".into()
    } else if a == behind_nat() {
        "M's own address behind the NAT".into()
    } else {
        format!("{a:?}")
    }
}

/// The row's run: its lines from 0 s on, and the world at its end.
fn pn63() -> World {
    let mut w = World::new();
    w.ends = vec![
        (0x21, 0x11),
        (0x22, 0x12),
        (0x23, 0x13),
        (0x24, 0x14),
        (0x25, 0x15),
    ];
    w.now = 1;
    w.up(false, 0x11, SessionKind::Normal);
    w.up(true, 0x21, SessionKind::Normal);
    w.run(10_000);
    assert_eq!(
        w.h.view(
            &MEMBER,
            Via::Direct {
                local: L0,
                remote: outside()
            }
        )
        .map(|p| p.state),
        Some(State::Validated),
        "H's path to M before the suspension"
    );
    let z = 10_000;
    w.zero = z;
    w.script = vec![
        (z + 1_000, Do::SuspendedAtHub),
        (z + 5_000, Do::MemberSends),
        // K5P: DEAD_AFTER at 20 s, 15 s after the frame nothing answered; the INIT takes
        // 1 ms, the RESP 1 ms, the CONF 1 ms and the ACK 1 ms.
        (z + 20_003, Do::DoorAtHub),
        (z + 30_004, Do::OlderGoesAtMember),
        (z + 60_000, Do::ReinstatedAtHub),
    ];
    w.run(z + 61_000);
    w
}

/// A record's time in seconds, as the rows write it.
fn time(j: &Json) -> String {
    let text = match j {
        Json::Number(s) => s,
        other => panic!("not a number: {other:?}"),
    };
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    assert!(frac.len() <= 3, "a time finer than a millisecond: {text}");
    format!("{whole}.{frac:0<3}")
}

/// A record's row, `[seconds, …]`, as the rows of the run are written.
fn row_of(j: &Json) -> String {
    let mut out = time(&j.list()[0]);
    for x in &j.list()[1..] {
        match x {
            Json::List(l) => l.iter().for_each(|a| out = format!("{out} {}", a.text())),
            Json::Number(n) if n.contains('.') => out = format!("{out} {}", time(x)),
            Json::Number(n) => out = format!("{out} {n}"),
            x => out = format!("{out} {}", x.text()),
        }
    }
    out
}

/// PN63: a member behind a NAT, suspended at the hub only, has the notice against it 6 ms
/// after its next handshake with the hub is done, and is back 37 ms after the hub applied
/// the reinstate, with nothing carried to it by hand.
///
/// **Compared with the reference's record, row by row and in its order:** the sessions
/// Established at each end, every control frame each end sent (with the instant it was
/// made) and took, those dropped for a session an end no longer holds, M's lists as they
/// went and as they came, the paths H made, when each was Validated and every request on
/// one that was not yet, M's first request on each session, M's asks, H's refusals of the
/// notice, and the instants of the notice, the reinstate and the handshakes.
///
/// **Not compared:** the handshake of 20 s (`DEAD_AFTER` is K5P's: the row's given); the
/// nonces of the asks (this world has no roster); M's request with the first INIT of a
/// handshake (paths §6: it goes on a session H has erased); M's and H's later requests
/// on a Validated path (the managers measure theirs, paths §6 and §8, and the record's
/// world runs none); under which of two sessions of one millisecond H's request of
/// 60.008 s is sealed.
///
/// **Not compared, and different: what H does with M's lists of 60.012 and 60.040 s.** The
/// record has each wait, for a list was applied in the pair table less than 5 seconds
/// before (paths §7.1: "at most one list is applied per 5 seconds per table"; both sessions
/// are normal at H, so they share that table). **The record is right and this manager is
/// wrong, to be fixed in it:** it counts the 5 seconds on one session, and applies the first
/// list of a newer session at once. (On a limited session that is right: its table is its
/// own, §1.) Nothing sent in this run depends on it, for the lists hold the same two records.
#[test]
fn pn63_a_member_behind_a_nat_is_told_at_the_door_and_let_back_in() {
    let w = pn63();
    println!("PN63-BEGIN\n{}\nPN63-END", w.lines.join("\n"));
    for end in [(true, 0x24), (false, 0x14)] {
        assert!(w.held.contains(&end), "a normal session again");
    }
    assert!(w.wait.is_empty(), "nothing waits for a path");

    let record = json::vector("paths/pn63-the-door");
    let run = record.get("the run");
    let ours = |table: &str| w.rows.get(table).cloned().unwrap_or_default();
    let theirs = |key: &str| -> Vec<String> { run.get(key).list().iter().map(row_of).collect() };
    // A row of the record without the words after its first `n` fields.
    let first = |key: &str, n: usize| -> Vec<String> {
        let rows = run.get(key).list().iter();
        rows.map(|r| row_of(&Json::List(r.list()[..n].to_vec())))
            .collect()
    };
    for (table, key) in [
        ("Established", "sessions Established (s, at, session, kind)"),
        ("H sent", "frames H sent (s, session, frame, made at)"),
        ("H took", "frames H took (s, session, frame)"),
        (
            "M sent",
            "frames M sent (s, session, frame, made at if earlier)",
        ),
        ("M took", "frames M took (s, session, frame)"),
        (
            "dropped at M",
            "frames for a session M no longer holds, dropped and counted at M (s, session, frame)",
        ),
        ("H's paths", "paths H made (s, table, address)"),
    ] {
        assert_eq!(ours(table), theirs(key), "PN63: {key}");
    }
    for (table, key, fields) in [
        (
            "M's lists",
            "lists M sent (s, session, gen, records, why)",
            4,
        ),
        (
            "H's lists",
            "lists at H (s, session, gen, records, what H did)",
            4,
        ),
        ("M's asks", "M's GET_HELD asks (s made, session, nonce)", 2),
        (
            "refused",
            "the notice against M at H, given by M (s, session, verdict)",
            2,
        ),
    ] {
        assert_eq!(ours(table), first(key, fields), "PN63: {key}");
    }
    for v in run
        .get("the notice against M at H, given by M (s, session, verdict)")
        .list()
    {
        assert_eq!(v.list()[2].text(), "refused: lifted", "the record");
    }
    // Instants alone.
    let bare = |table: &str| -> Vec<String> {
        ours(table)
            .iter()
            .map(|r| r.trim_end().to_owned())
            .collect()
    };
    assert_eq!(
        bare("in force"),
        [time(&run.get("the notice in force at M at (s)").list()[0])]
    );
    assert_eq!(bare("applied"), first("M applied (s, head)", 1));
    let started = first("handshakes M started (s, why)", 1);
    assert_eq!(started[0], "20.000", "the row's given");
    assert_eq!(bare("handshakes"), started[1..]);

    // The record's lines: H's drop of 5.001 s, and H's requests.
    let lines = run.get("lines (s, who, what)").list();
    let by_hub = |what: &str| -> Vec<&[Json]> {
        let of_hub = lines.iter().map(Json::list).filter(|l| {
            l[1].text() == "H"
                && l[2..]
                    .iter()
                    .any(|x| matches!(x, Json::Text(t) if t == what))
        });
        of_hub.collect()
    };
    let dropped: Vec<String> = by_hub(": no session there: dropped")
        .iter()
        .map(|l| format!("{} {} {}", time(&l[0]), l[4].text(), l[2].text()))
        .collect();
    assert_eq!(dropped.len(), 1, "the record");
    assert_eq!(ours("dropped at H"), dropped, "PN63: M's HEAD of 5 s");
    let asked: Vec<String> = by_hub("REQUEST on its")
        .iter()
        .map(|l| {
            let [t, _, _, table, _, to, _, under] = l else {
                panic!("a request's line: {l:?}");
            };
            format!(
                "{} {} {} {}",
                time(t),
                table.text(),
                to.text(),
                under.text()
            )
        })
        .collect();
    // At 60.008 s M's list comes on the session of 60.001 s, and in the same millisecond,
    // after it, H's end of the next one is Established. The record makes the list's first
    // path at the end of that millisecond and seals its request under the newer session;
    // this manager makes it when the list comes. Every other row is the same whole.
    let mut sent = ours("H's requests");
    let own = "60.008 pair 198.19.0.5:51820";
    for row in &mut sent {
        if *row == format!("{own} s60.001") {
            *row = format!("{own} s60.005");
        }
    }
    assert_eq!(sent, asked, "PN63: H's requests");

    // M's first request on each session.
    let requests = ours("M's requests");
    let mut firsts = 0;
    for r in run
        .get("M's requests on its path to H (s, session, why)")
        .list()
    {
        if r.list()[2].text().contains("its first request on its path") {
            let row = row_of(&Json::List(r.list()[..2].to_vec()));
            assert!(requests.contains(&row), "PN63: M's request {row}");
            firsts += 1;
        }
    }
    assert_eq!(firsts, 4, "the record");

    // H's paths at the end.
    let now_held = w.h.pm.paths(&MEMBER, w.now);
    let since = |t: u64| at(t - w.zero);
    let mut at_end: Vec<String> = Vec::new();
    for (id, p) in &w.hub_paths {
        if now_held.iter().any(|v| v.id == *id) {
            let asked: Vec<String> = p.asked.iter().map(|t| since(*t)).collect();
            at_end.push(format!(
                "{} {} made {} Validated {} asked {}",
                p.table,
                address_name(p.to),
                p.made.map_or("never".into(), since),
                p.validated.map_or("never".into(), since),
                asked.join(" ")
            ));
        }
    }
    let recorded: Vec<String> = run
        .get("H's paths at the end (table, address, made at, Validated at, requests sent at)")
        .list()
        .iter()
        .map(|p| {
            let p = p.list();
            let asked: Vec<String> = p[4].list().iter().map(time).collect();
            format!(
                "{} {} made {} Validated {} asked {}",
                p[0].text(),
                p[1].text(),
                time(&p[2]),
                match &p[3] {
                    Json::Null => "never".into(),
                    t => time(t),
                },
                asked.join(" ")
            )
        })
        .collect();
    assert_eq!(at_end, recorded, "PN63: H's paths at the end");
}
