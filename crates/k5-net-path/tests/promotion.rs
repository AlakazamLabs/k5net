//! PN52 (paths drafts 19, 21 and 23, §1): a control-only session becomes normal. The
//! reference's record `spec/vectors/paths/pn52-promotion.json`, on one path
//! manager driven by hand: B started the session's handshake (its INIT to its hint), so
//! its limited table has the direct path P to the address the RESP came from (§1, cause
//! 3); both of B's leases for A are out, so B holds no relayed path to A.

mod common;
/// The reference's records, read with k5-net-relay's test reader (std only).
#[path = "../../k5-net-relay/tests/common/mod.rs"]
mod json;

use common::*;
use json::Json;
use k5net_path::addr::Addr;
use k5net_path::wire;
use k5net_path::*;

/// The control-only session.
const CO: u32 = 0x60;

/// The record, and one of its runs.
fn run(name: &str) -> Json {
    json::vector("paths/pn52-promotion").get(name).clone()
}

/// The time at the head of one of a record's log lines.
fn ms_of(line: &str) -> u64 {
    line.trim_start()
        .split(' ')
        .next()
        .and_then(|t| t.parse().ok())
        .unwrap_or_else(|| panic!("no time in {line:?}"))
}

/// The first log line of a run that holds `text`, and its time.
fn log_at(run: &Json, text: &str) -> u64 {
    run.get("log")
        .list()
        .iter()
        .map(Json::text)
        .find(|l| l.contains(text))
        .map(ms_of)
        .unwrap_or_else(|| panic!("no {text:?} in the record's log"))
}

/// A record's path row: (id, table, kind, remote, state, srtt, tag), the remote parsed.
struct Row {
    table: String,
    kind: String,
    remote: Addr,
    state: String,
    srtt: Option<u64>,
    tag: Option<String>,
}

fn row(j: &Json) -> Row {
    let f = j.list();
    let addr: std::net::SocketAddrV4 = f[3].text().parse().expect("ip:port");
    Row {
        table: f[1].text().into(),
        kind: f[2].text().into(),
        remote: Addr::v4(addr.ip().octets(), addr.port()),
        state: f[4].text().into(),
        srtt: match &f[5] {
            Json::Null => None,
            n => Some(n.number()),
        },
        tag: match &f[6] {
            Json::Null => None,
            t => Some(t.text().into()),
        },
    }
}

/// A path as the record has it: in the pair table, direct, to its remote, in its state,
/// with its round trip; and a tag if the record's has one (its value is the reference's
/// fixed randomness: `want_tag` is the one this manager gave, where the record keeps one).
fn same_as_row(v: &PathView, r: &Row, want_tag: Option<[u8; 4]>, what: &str) {
    assert_eq!(r.table, "pair", "{what}");
    assert_eq!(v.table, Table::Pair, "{what}: in the pair table");
    assert_eq!(r.kind, "direct", "{what}");
    assert_eq!(
        v.via,
        Via::Direct {
            local: L0,
            remote: r.remote
        },
        "{what}: direct, to its remote"
    );
    assert_eq!(format!("{:?}", v.state), r.state, "{what}: its state");
    assert_eq!(v.srtt_ms, r.srtt, "{what}: its round trip");
    assert_eq!(v.tag.is_some(), r.tag.is_some(), "{what}: a tag or none");
    if r.tag.is_some() {
        assert_eq!(v.tag, want_tag, "{what}: the tag it kept");
    }
}

/// The time the record gives the session's change (`what`: "given at t = 10,000 ms").
fn change_at() -> u64 {
    let what = json::vector("paths/pn52-promotion")
        .get("what")
        .text()
        .to_string();
    let at = what.find("given at t = ").expect("the change's time") + "given at t = ".len();
    what[at..]
        .split(' ')
        .next()
        .unwrap()
        .replace(',', "")
        .parse()
        .unwrap()
}

/// The round trip the record gives P in the limited table: its row at the instant.
fn record_rtt() -> u64 {
    row(&run("(a) as stated")
        .get("at the instant")
        .get("paths")
        .list()[0])
    .srtt
    .expect("a round trip")
}

fn p_addr() -> Addr {
    Addr::v4([198, 51, 100, 20], 51820)
}

/// B's interface (192.0.2.1).
fn b_addr() -> Addr {
    Addr::v4([192, 0, 2, 1], 5000)
}

fn p() -> Via {
    Via::Direct {
        local: L0,
        remote: p_addr(),
    }
}

/// B, knowing A (PEER) with its hint P.
fn b() -> M {
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[local(1, 0, b_addr())]));
    m.ev(Input::PeerUp {
        peer: PEER,
        hub: false,
        roster: &[],
        hint: Some((
            Hint {
                addr: p_addr(),
                kind: wire::CandKind::Host,
            },
            60_000,
        )),
    });
    m
}

fn leases(m: &mut M, on: bool) {
    m.ev(Input::Lease {
        peer: PEER,
        direct: on,
        relayed: on,
    });
}

/// The next request on P under `session`, answered `rtt` ms later: its tag, and what
/// the answer and the instant after it did.
fn round_trip(m: &mut M, session: u32, rtt: u64) -> ([u8; 4], Vec<Action>) {
    let mut seen = Vec::new();
    for _ in 0..2_000 {
        let acts = m.run(m.now + 50);
        let reqs = requests(&acts);
        seen.extend(reqs.iter().map(|r| (r.session, r.via)).take(8));
        if let Some(r) = reqs
            .into_iter()
            .find(|r| r.session == session && r.via == p())
        {
            m.now += rtt;
            let mut out = m.answer(&r, b_addr());
            out.extend(m.run(m.now));
            return (r.tag, out);
        }
    }
    seen.truncate(16);
    panic!(
        "no request on P under {session:#x}; requests {seen:?}; paths {:?}",
        m.pm.paths(&PEER, m.now)
    );
}

/// B's limited session `s` of `kind`, made by B's own handshake: P from the RESP's
/// address, validated by a token round trip of 20 ms when a control frame waits for a
/// path (§3: a limited table probes for its control frames).
fn limited(m: &mut M, s: u32, kind: SessionKind) {
    let rtt = record_rtt();
    let t = m.pm.init_targets(&PEER, m.now);
    assert_eq!(t.direct, vec![(L0, p_addr())], "B's INIT goes to its hint");
    m.up(PEER, s, kind, 1);
    m.ev(Input::RespFrom {
        peer: PEER,
        session: s,
        local: L0,
        from: p_addr(),
    });
    m.ev(Input::ControlWaiting {
        peer: PEER,
        session: s,
    });
    let (tag, _) = round_trip(m, s, rtt);
    assert_eq!(tag, [0; 4], "a limited table's requests carry zeros (§7.2)");
    let v = view(m, Table::Limited(s)).expect("P in the limited table");
    assert_eq!(
        (v.state, v.srtt_ms),
        (State::Validated, Some(rtt)),
        "P in the limited table"
    );
}

fn view(m: &M, t: Table) -> Option<PathView> {
    m.pm.paths(&PEER, m.now)
        .into_iter()
        .find(|v| v.table == t && v.via == p())
}

fn promote(m: &mut M, session: u32) -> Vec<Action> {
    m.ev(Input::SessionPromoted {
        peer: PEER,
        session,
        lanes: 1,
    })
}

/// The promotion counters: (limited tables taken, paths they gave the pair table).
fn promoted(m: &M) -> (u64, u64) {
    let c = m.pm.counters();
    (c.tables_promoted, c.paths_promoted)
}

fn probes(acts: &[Action]) -> usize {
    acts.iter()
        .filter(|a| matches!(a, Action::SendProbe { .. }))
        .count()
}

fn lists(acts: &[Action]) -> usize {
    acts.iter()
        .filter(|a| matches!(a, Action::SendControl { ctype, .. } if *ctype == wire::CTYPE_CAND))
        .count()
}

fn hints(acts: &[Action]) -> Vec<Addr> {
    acts.iter()
        .filter_map(|a| match a {
            Action::WriteHint { hint, .. } => Some(hint.addr),
            _ => None,
        })
        .collect()
}

/// The record's cases are the ones run here (a new case fails this until it is).
#[test]
fn pn52_the_records_cases_are_the_ones_run_here() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors/paths/pn52-promotion.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let cases: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with(" \"("))
        .map(|l| l.trim().trim_end_matches(": {").trim_matches('"'))
        .collect();
    assert_eq!(
        cases,
        [
            "(a) as stated",
            "(b) the pair table holds P's address, not Validated",
            "(b) a second run: that path had a tag of its own",
            "(c) a restricted session (a normal one becomes Established)",
            "(d) a hub's session with a suspended member (the suspension ends)",
        ]
    );
    assert!(
        text.contains("no relayed path is part of the move (draft 23)"),
        "the record is the one remade for paths draft 23"
    );
}

/// (a) At the instant the pair table holds P, Validated, with the limited table's round
/// trip and no tag, and nothing else; nothing is probed because of the move; an IP packet
/// for A goes on P; no hint yet; B sends A its list. P's next request carries zeros, the
/// response gives P its tag, a request with that tag follows at once, and the hint is
/// written then. Every value from the record's run (a).
#[test]
fn pn52a_the_limited_table_is_taken_in_with_no_tag() {
    let rec = run("(a) as stated");
    let instant = rec.get("at the instant");
    let rows: Vec<Row> = instant.get("paths").list().iter().map(row).collect();
    assert_eq!(rows[0].remote, p_addr(), "the record's P is this test's");
    let mut m = b();
    leases(&mut m, false);
    m.now = log_at(&rec, "B PATH p1 A control-only direct");
    limited(&mut m, CO, SessionKind::ControlOnly);
    assert_eq!(
        view(&m, Table::Limited(CO)).unwrap().tag.is_some(),
        !matches!(rec.get("P's tag in the limited table"), Json::Null),
        "P's tag in the limited table"
    );
    m.now = change_at();
    assert_eq!(log_at(&rec, "B MOVE p1 into the pair table"), m.now);
    let mut acts = promote(&mut m, CO);
    // The daemon's order: the promotion, then the lease that came with it.
    leases(&mut m, true);
    acts.extend(m.run(m.now));
    assert_eq!(
        probes(&acts),
        instant.get("probes sent by the move").list().len(),
        "probes sent by the move"
    );
    let sent = instant.get("lists sent").list();
    assert_eq!(lists(&acts), sent.len(), "lists sent");
    assert_eq!(
        sent[0].list()[0].number(),
        m.now,
        "the list at the promotion"
    );
    assert_eq!(
        hints(&acts).len(),
        instant.get("hint writes so far").list().len(),
        "hint writes so far"
    );
    let all = m.pm.paths(&PEER, m.now);
    assert_eq!(all.len(), rows.len(), "the paths at the instant: {all:?}");
    let v = view(&m, Table::Pair).expect("P in the pair table");
    same_as_row(&v, &rows[0], None, "(a) P at the instant");
    assert_eq!(
        promoted(&m),
        (1, rows.len() as u64),
        "the table taken, P moved in"
    );
    assert_eq!(
        instant
            .get("an IP packet for A at that instant goes on")
            .text(),
        instant.get("paths").list()[0].list()[0].text(),
        "the record's IP packet goes on P"
    );
    let mut out = Vec::new();
    let route =
        m.pm.send_data(&PEER, 0, 100, m.now, &mut m.rng, &mut out)
            .expect("an IP packet for A");
    assert_eq!(route.primary.path, v.id, "it goes on P");
    // The requests on P after the move: (t, tag carried). The first carries zeros; its
    // answer comes the record's 20 ms later; the second carries P's tag (the record's
    // value is its fixed randomness, here this manager's), at the instant of the answer.
    // When the first goes is §6's: the moved path is "a path of the pair table as it
    // is" (§1 L45), with its schedule, so one already due goes at once here; the
    // record's 15,000 ms is the reference's own choice, and only the order is asserted.
    let reqs = rec
        .get("requests on P after the move (t, tag carried)")
        .list();
    let (t1, tag1) = (
        reqs[0].list()[0].number(),
        reqs[0].list()[1].text().to_string(),
    );
    let (t2, tag2) = (
        reqs[1].list()[0].number(),
        reqs[1].list()[1].text().to_string(),
    );
    assert_eq!(tag1, "00000000");
    assert_eq!(
        tag2,
        rec.get("P's tag after its next accepted response").text()
    );
    // A millisecond at a time, so the request's instant is the clock's.
    let (first, at, out) = loop {
        let acts = m.run(m.now + 1);
        if let Some(r) = requests(&acts)
            .into_iter()
            .find(|r| r.session == CO && r.via == p())
        {
            let at = m.now;
            m.now = at + (t2 - t1);
            let mut out = m.answer(&r, b_addr());
            out.extend(m.run(m.now));
            break (r, at, out);
        }
        assert!(m.now < t1 + 60_000, "no request on P");
    };
    assert!(at >= change_at(), "P's next request, after the move");
    assert_eq!(json::hex(&first.tag), tag1, "it carries zeros");
    let t = view(&m, Table::Pair).unwrap().tag.expect("P's tag");
    let again: Vec<Req> = requests(&out)
        .into_iter()
        .filter(|r| r.via == p() && r.tag == t)
        .collect();
    assert!(
        !again.is_empty(),
        "a request with the tag, at once: at the record's time, {t2}"
    );
    let want: Vec<(u64, Addr)> = rec
        .get("hint writes after P's next answered request")
        .list()
        .iter()
        .map(|h| {
            let f = h.list();
            assert_eq!(f[1].text(), "A");
            let a: std::net::SocketAddrV4 = f[2].text().parse().unwrap();
            (f[0].number(), Addr::v4(a.ip().octets(), a.port()))
        })
        .collect();
    // The hint at P's next answered request: at the answer's instant (the record's t is
    // its answer's, 15,020; here, ours).
    assert_eq!(want.len(), 1, "the record's one hint");
    assert_eq!(want[0].0, t2, "the record writes it at the answer");
    let got: Vec<Addr> = hints(&out);
    assert_eq!(
        got,
        vec![want[0].1],
        "the hint at P's next answered request"
    );
}

/// (b) An older normal session's pair table holds P's address in Probing: it takes
/// Validated and the limited table's round trip with no tag; nothing else of the pair
/// table changes; its tag comes at its next accepted response. Every value from the
/// record's run (b).
#[test]
fn pn52b_a_pair_path_in_probing_takes_the_state() {
    let rec = run("(b) the pair table holds P's address, not Validated");
    let before_row = rec.get("pair table before").list()[0].list().to_vec();
    let after_rows: Vec<Row> = rec.get("paths after").list().iter().map(row).collect();
    let tags = rec.get("the pair path's tag before, after").list();
    let mut m = b();
    m.now = log_at(&rec, "B PATH p2 A pair direct");
    m.up(PEER, S, SessionKind::Normal, 1);
    m.cand(PEER, S, 1, &[host(0, p_addr())]);
    let before = view(&m, Table::Pair).expect("P's address in the pair table");
    assert_eq!(
        format!("{:?}", before.state),
        before_row[1].text(),
        "the pair path before"
    );
    assert_eq!(
        before.tag.is_some(),
        !matches!(tags[0], Json::Null),
        "its tag before"
    );
    leases(&mut m, false);
    m.now = log_at(&rec, "B PATH p1 A control-only direct");
    limited(&mut m, CO, SessionKind::ControlOnly);
    m.now = change_at();
    assert_eq!(log_at(&rec, "B TAKE p2 Validated from p1"), m.now);
    let acts = promote(&mut m, CO);
    assert_eq!(probes(&acts), 0);
    assert_eq!(promoted(&m), (1, 1), "the table taken, its state given");
    let all = m.pm.paths(&PEER, m.now);
    assert_eq!(
        all.len(),
        after_rows.len(),
        "nothing else of the pair table: {all:?}"
    );
    let v = view(&m, Table::Pair).unwrap();
    assert_eq!(v.id, before.id, "the pair path took the state");
    same_as_row(&v, &after_rows[0], None, "(b) after");
    assert_eq!(
        v.tag.is_some(),
        !matches!(tags[1], Json::Null),
        "its tag after"
    );
    leases(&mut m, true);
    // An IP packet for A: the pair table's paths are probed while there is traffic.
    let mut out = Vec::new();
    let route =
        m.pm.send_data(&PEER, 0, 100, m.now, &mut m.rng, &mut out)
            .expect("an IP packet for A");
    assert_eq!(
        route.primary.path, v.id,
        "it goes on the path that took the state"
    );
    // Its next request carries zeros, and is answered the record's round trip later
    // (its REQUEST and TAG lines); its instant is the path's schedule's (§1 L45, as for
    // (a)): with traffic, the path in use is measured at once (§6).
    let rtt = log_at(&rec, "B TAG p2") - log_at(&rec, "B REQUEST on p2");
    let first = loop {
        let acts = m.run(m.now + 1);
        if let Some(r) = requests(&acts).into_iter().find(|r| r.via == p()) {
            break r;
        }
        assert!(
            m.now < change_at() + 60_000,
            "no request on P after the move"
        );
    };
    m.now += rtt;
    m.answer(&first, b_addr());
    let tag = first.tag;
    assert_eq!(tag, [0; 4]);
    assert_eq!(
        view(&m, Table::Pair).unwrap().tag.is_some(),
        !rec.get("its tag after its next accepted response")
            .text()
            .is_empty(),
        "its tag now"
    );
}

/// (b) a second run: that pair path had a tag of its own: it keeps it. Every value from
/// the record's second run (b).
#[test]
fn pn52b2_a_pair_path_with_a_tag_of_its_own_keeps_it() {
    let rec = run("(b) a second run: that path had a tag of its own");
    let after_rows: Vec<Row> = rec.get("paths after").list().iter().map(row).collect();
    let tags = rec.get("the pair path's tag before, after").list();
    assert_eq!(tags[0].text(), tags[1].text(), "the record keeps it");
    let mut m = b();
    m.now = log_at(&rec, "B PATH p2 A pair direct");
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let mut acts = m.cand(PEER, S, 1, &[host(0, p_addr())]);
    // Its request answered at the record's time for its validation.
    let validated = log_at(&rec, "B VALIDATED p2");
    loop {
        if let Some(r) = requests(&acts)
            .into_iter()
            .find(|r| r.session == S && r.via == p())
        {
            assert!(m.now < validated, "its request before {validated}");
            m.now = validated;
            m.answer(&r, b_addr());
            break;
        }
        assert!(m.now < validated, "no request on P before {validated}");
        acts = m.run(m.now + 1);
    }
    let own = view(&m, Table::Pair)
        .unwrap()
        .tag
        .expect("a tag of its own");
    leases(&mut m, false);
    m.now = m.now.max(log_at(&rec, "B PATH p1 A control-only direct"));
    limited(&mut m, CO, SessionKind::ControlOnly);
    m.now = change_at();
    let before = view(&m, Table::Pair).unwrap();
    // The record's "pair table before" is the path as made (Probing, no tag yet); it
    // was Validated at its own time and has its tag (the record's log), and here went
    // Suspect when its traffic stopped: either way not Validated, which is what the rule
    // reads.
    assert!(
        before.state != State::Validated && before.tag == Some(own),
        "not Validated, with its tag: {before:?}"
    );
    promote(&mut m, CO);
    assert_eq!(promoted(&m), (1, 1), "the table taken; its state given");
    let v = view(&m, Table::Pair).unwrap();
    assert_eq!(v.id, before.id);
    same_as_row(&v, &after_rows[0], Some(own), "(b2) after");
}

/// (c) A restricted session's table is never taken: it goes with its session when a
/// normal one becomes Established (K5P §8.5).
#[test]
fn pn52c_a_restricted_sessions_table_is_never_taken() {
    let rec = run("(c) a restricted session (a normal one becomes Established)");
    assert_eq!(rec.get("the session").text(), "restricted");
    let mut m = b();
    m.now = log_at(&rec, "B PATH p1 A restricted direct");
    let r = 0x70;
    limited(&mut m, r, SessionKind::Restricted);
    m.now = log_at(&rec, "B ERASE p1");
    let acts = promote(&mut m, r);
    assert!(
        acts.is_empty(),
        "a restricted session is never promoted: {acts:?}"
    );
    assert_eq!(promoted(&m), (0, 0));
    assert!(view(&m, Table::Pair).is_none(), "nothing moved");
    m.up(PEER, S, SessionKind::Normal, 1);
    let acts = m.ev(Input::SessionDown {
        peer: PEER,
        session: r,
    });
    assert_eq!(probes(&acts), 0);
    assert_eq!(
        lists(&acts),
        rec.get("lists sent").list().len(),
        "lists sent"
    );
    assert!(
        view(&m, Table::Limited(r)).is_none(),
        "its table went with it"
    );
    assert_eq!(
        m.pm.paths(&PEER, m.now).len(),
        rec.get("paths after").list().len(),
        "the paths after: nothing moved"
    );
}

/// (d) A hub's session with a suspended member (the door), its table holding a
/// candidate the member listed: when the suspension ends K5P erases it, and nothing
/// moves.
#[test]
fn pn52d_a_doors_table_is_never_taken() {
    let mut h = M::new(Config {
        hub: true,
        ..Config::default()
    });
    let rec = run("(d) a hub's session with a suspended member (the suspension ends)");
    assert_eq!(rec.get("the session").text(), "the door");
    h.ev(Input::Locals(&[local(1, 0, b_addr())]));
    h.peer(PEER, false, &[]);
    h.now = log_at(&rec, "B PATH p1 A door direct");
    let door = 0x80;
    h.up(PEER, door, SessionKind::ControlOnly, 1);
    h.cand(PEER, door, 1, &[host(0, p_addr())]);
    round_trip(&mut h, door, record_rtt());
    assert_eq!(
        view(&h, Table::Limited(door)).map(|v| v.state),
        Some(State::Validated)
    );
    h.now = log_at(&rec, "B ERASE p1");
    let acts = h.ev(Input::SessionDown {
        peer: PEER,
        session: door,
    });
    assert_eq!(probes(&acts), 0);
    assert_eq!(
        lists(&acts),
        rec.get("lists sent").list().len(),
        "lists sent"
    );
    assert_eq!(
        h.pm.paths(&PEER, h.now).len(),
        rec.get("paths after").list().len(),
        "the paths after: nothing moved"
    );
    assert_eq!(promoted(&h), (0, 0));
}

/// Paths draft 23: a control-only session's table holds no relayed path; a grant goes
/// in the pair table only, and the promotion moves nothing relayed.
#[test]
fn pn52_draft23_a_control_only_table_holds_no_relayed_path() {
    let mut m = b();
    leases(&mut m, false);
    m.now = 1_000;
    limited(&mut m, CO, SessionKind::ControlOnly);
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1422,
    });
    let relayed = |m: &M, t: Table| {
        m.pm.paths(&PEER, m.now)
            .into_iter()
            .filter(|v| v.table == t && matches!(v.via, Via::Relayed(_)))
            .count()
    };
    assert_eq!(
        relayed(&m, Table::Limited(CO)),
        0,
        "none in the control-only table"
    );
    assert_eq!(relayed(&m, Table::Pair), 1, "the grant in the pair table");
    // A restricted session's table does take it (§1: a grant is in both).
    let r = 0x70;
    m.up(PEER, r, SessionKind::Restricted, 1);
    assert_eq!(relayed(&m, Table::Limited(r)), 1);
    let pair_relayed =
        m.pm.paths(&PEER, m.now)
            .into_iter()
            .find(|v| v.table == Table::Pair && matches!(v.via, Via::Relayed(_)))
            .unwrap();
    m.now = change_at();
    promote(&mut m, CO);
    assert_eq!(promoted(&m), (1, 1), "P moved in, and nothing relayed");
    let after =
        m.pm.paths(&PEER, m.now)
            .into_iter()
            .find(|v| v.table == Table::Pair && matches!(v.via, Via::Relayed(_)))
            .unwrap();
    assert_eq!(
        (after.id, after.state),
        (pair_relayed.id, pair_relayed.state),
        "nothing relayed moves"
    );
}
