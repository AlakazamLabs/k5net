//! The reference's records of PN57 to PN61 (paths drafts 29 and 30: a member whose NAT
//! gives it another address), replayed on one path manager, the member M's; and, at the
//! end, PN62 (paths draft 31) and the paths' halves of EN19's second run and of EN44
//! (relay draft 27), each said where it is:
//! `spec/vectors/paths/pn57-busy-member-learns-its-address.json`,
//! `pn58-request-with-the-handshake.json`, `pn59-relaying-starts-again.json`,
//! `pn60-another-ip.json` and `pn61-two-hubs-another-ip.json`.
//!
//! The records are of names and instants, with the record's own addresses. M is set up
//! as each record's "what" says, at the record's 0 s. Then **M's lines of the record are
//! the script, in their order:** what M is given at each instant (a control frame to
//! send, a hub's answer, a handshake that starts, a hub's probe request, and each
//! response, with the `observed` the record names) is given at that instant, and what M
//! does by itself is compared.
//!
//! **Compared with the record:** every probe request M sends a hub (its instant and
//! the hub); for every response, the verdict (accepted, or failed the address check and
//! counted) and that it came 2 ms after its request; the responses dropped and counted;
//! every new list M sends a hub (its instant, its `gen` counted from the list before
//! 0 s, and its records: the host record and the reflexive ones); M's hub-reported
//! address wherever a line states it, and at the end; and for PN59 the relayed path's
//! requests and the instant it is Validated.
//!
//! **Not replayed: the hubs' side** (what each hub does with the list, its paths to M
//! and its path in use at the end, what it sent to the old address). That needs a hub's
//! manager beside M's; the record's lines of the hubs are read only for the requests
//! they send M. **PN59's relayed path** goes to Probing when this manager's own timers
//! take it there, not at the row's 4.5 s, which is the row's given: its scheduled
//! requests are compared as gaps from that instant, and its requests after the restart
//! as instants. The record's list is the schedule's, the requests of the smallest size.
//! The 5-second measurement of the path in use, which §8 has sent at the path's own
//! size and which this manager sends in the instant the path is Validated again, is
//! outside the record: the reference's world runs none.

mod common;
/// The reference's records, read with k5-net-relay's test reader (std only).
#[path = "../../k5-net-relay/tests/common/mod.rs"]
mod json;

use common::*;
use json::Json;
use k5net_path::addr::Addr;
use k5net_path::wire::{self, Probe};
use k5net_path::*;

/// A record's time in seconds, as milliseconds.
fn ms(j: &Json) -> u64 {
    let Json::Number(s) = j else {
        panic!("not a number: {j:?}");
    };
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    assert!(frac.len() <= 3, "a time finer than a millisecond: {s}");
    let frac = format!("{frac:0<3}");
    whole.parse::<u64>().expect("seconds") * 1000 + frac.parse::<u64>().expect("ms")
}

/// The record's addresses, by the names it gives them.
fn named(name: &str) -> Addr {
    match name {
        "X1:p1" => Addr::v4([198, 18, 0, 10], 40001),
        "X1:p2" => Addr::v4([198, 18, 0, 10], 40002),
        "X2:p2" => Addr::v4([198, 18, 0, 20], 40002),
        other => panic!("an address the record does not name: {other}"),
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

/// M's interface behind the NAT.
fn m_addr() -> Addr {
    written("198.19.0.5:51820")
}

/// A hub by the record's name for it: `H` or `H1` is hub 1, `H2` hub 2.
fn hub_no(name: &str) -> u8 {
    match name {
        "H" | "H1" => 1,
        "H2" => 2,
        other => panic!("a hub the record does not name: {other}"),
    }
}
fn hub_id(h: u8) -> PeerId {
    let mut id = [0u8; 16];
    id[0] = h;
    id
}
fn hub_session(h: u8) -> u32 {
    0x50 + u32::from(h) - 1
}
/// M's path to a hub's roster address (198.18.1.1:51820 and 198.18.1.2:51820).
fn hub_via(h: u8) -> Via {
    direct(Addr::v4([198, 18, 1, h], 51820))
}
fn is_hub(peer: &PeerId) -> bool {
    *peer == hub_id(1) || *peer == hub_id(2)
}

/// Runs `m` deadline by deadline to `until`, logging every action with its instant.
fn timed(m: &mut M, until: u64, log: &mut Vec<(u64, Action)>) {
    while let Some(d) = m.pm.next_deadline(m.now) {
        if d > until {
            break;
        }
        let acts = m.run(d.max(m.now));
        log.extend(acts.into_iter().map(|a| (m.now, a)));
    }
    m.now = m.now.max(until);
}

/// Runs `m` to `until`, answering each request for which `answer` gives an `observed`
/// 2 ms after it went, and the requests those answers lead to.
fn live(
    m: &mut M,
    until: u64,
    log: &mut Vec<(u64, Action)>,
    answer: &dyn Fn(&Req) -> Option<Addr>,
) {
    let mut seen = log.len();
    loop {
        while seen < log.len() {
            let (t, a) = log[seen].clone();
            seen += 1;
            let Some(r) = requests(std::slice::from_ref(&a)).first().copied() else {
                continue;
            };
            let Some(observed) = answer(&r) else {
                continue;
            };
            let at = (t + 2).max(m.now);
            timed(m, at, log);
            let acts = m.answer(&r, observed);
            log.extend(acts.into_iter().map(|x| (m.now, x)));
        }
        if m.now >= until {
            return;
        }
        let d =
            m.pm.next_deadline(m.now)
                .unwrap_or(until)
                .clamp(m.now, until);
        timed(m, d, log);
        if d == until && seen == log.len() {
            return;
        }
    }
}

/// The requests in a log, with their instants.
fn reqs_in(log: &[(u64, Action)]) -> Vec<(u64, Req)> {
    log.iter()
        .filter_map(|(t, a)| requests(std::slice::from_ref(a)).first().map(|r| (*t, *r)))
        .collect()
}

/// The new lists sent to `peer` in a log: the first sending of each `gen`.
fn new_lists(log: &[(u64, Action)], peer: PeerId) -> Vec<(u64, wire::Cand)> {
    let mut out: Vec<(u64, wire::Cand)> = Vec::new();
    for (t, a) in log {
        let Action::SendControl {
            peer: p,
            ctype,
            body,
            ..
        } = a
        else {
            continue;
        };
        if *p != peer || *ctype != wire::CTYPE_CAND {
            continue;
        }
        let c = wire::Cand::parse(body).expect("a CAND");
        if out.last().is_none_or(|(_, x)| x.generation != c.generation) {
            out.push((*t, c));
        }
    }
    out
}

/// A probe request from hub `h` on its session, as when it probes M's path.
fn hub_request(m: &mut M, h: u8) -> Vec<Action> {
    let pt = Probe::Request {
        token: [0x5A; 8],
        tag: [0; 4],
        len: wire::PROBE_MIN,
    }
    .to_vec();
    m.ev(Input::Probe {
        peer: hub_id(h),
        session: hub_session(h),
        lane: 0,
        via: hub_via(h),
        len: 80,
        plaintext: &pt,
    })
}

/// The record's M at its 0 s: behind a NAT, its hubs seeing it at X1:p1, its paths to
/// them Validated, X1:p1 its hub-reported address and its list sent, and each hub's
/// probe after that list answered. 0 s is the instant M's last request to the first hub
/// went. Returns M, that instant, and everything M did before it.
fn settled(hubs: &[u8]) -> (M, u64, Vec<(u64, Action)>) {
    let x1 = named("X1:p1");
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[local(1, 0, m_addr())]));
    for h in hubs {
        let Via::Direct { remote, .. } = hub_via(*h) else {
            panic!("a direct path");
        };
        m.peer(hub_id(*h), true, &[remote]);
        m.up(hub_id(*h), hub_session(*h), SessionKind::Normal, 1);
    }
    let mut log = Vec::new();
    let answer = |r: &Req| is_hub(&r.peer).then_some(x1);
    live(&mut m, 2_000, &mut log, &answer);
    assert_eq!(m.pm.hub_reported(L0), Some(x1), "X1:p1 is hub-reported");
    let first = hub_id(hubs[0]);
    let t0 = loop {
        assert!(m.now < 90_000, "no keepalive to the first hub");
        let (from, end) = (log.len(), m.now + 100);
        live(&mut m, end, &mut log, &answer);
        let last = reqs_in(&log[from..])
            .into_iter()
            .rfind(|(_, r)| r.peer == first && r.via == hub_via(hubs[0]));
        if let Some((t, _)) = last
            && m.now >= t + 2
        {
            break t;
        }
    };
    for h in hubs {
        hub_request(&mut m, *h);
    }
    (m, t0, log)
}

/// A new list: its instant, the hub, its `gen` counted from the list before 0 s, and
/// its records as kind and address.
type Listed = (u64, u8, u32, Vec<(u8, Addr)>);

/// What a replay collects of M.
struct Got {
    /// Each response given to M: its instant, the hub, the `observed`, and whether M
    /// accepted it.
    responses: Vec<(u64, u8, Addr, bool)>,
    /// The instants at which a handshake was started.
    handshakes: Vec<u64>,
}

/// Gives M its lines of the record from `from` on, in their order, each at its instant,
/// and logs what M does. PEER's relayed path, if M has one, is `relayed`.
fn follow(
    m: &mut M,
    t0: u64,
    lines: &[&[Json]],
    log: &mut Vec<(u64, Action)>,
    relayed: Option<Via>,
) -> Got {
    let mut got = Got {
        responses: Vec::new(),
        handshakes: Vec::new(),
    };
    let mut answered: Vec<[u8; 8]> = Vec::new();
    for row in lines.iter().filter(|row| row[1].text() == "M") {
        let at = t0 + ms(&row[0]);
        timed(m, at, log);
        let what = row[2].text();
        let last = row.last().expect("a line").text();
        match what {
            "sends" => {
                let h = hub_no(row[3].text());
                let mut out = Vec::new();
                m.pm.send_control(
                    &hub_id(h),
                    hub_session(h),
                    Sending::Control,
                    at,
                    &mut m.rng,
                    &mut out,
                )
                .expect("a path to the hub");
                log.extend(out.into_iter().map(|a| (at, a)));
            }
            "an answer from" => {
                let h = hub_no(row[3].text());
                let _ = m.pm.packet(
                    hub_id(h),
                    hub_session(h),
                    0,
                    hub_via(h),
                    64,
                    Carried::Control,
                    at,
                );
            }
            "DEAD_AFTER: starts a handshake with" => {
                let h = hub_no(row[3].text());
                m.pm.handshake_started(&hub_id(h), 0xA001);
                got.handshakes.push(at - t0);
                timed(m, at, log);
            }
            "REQUEST from" => {
                let acts = hub_request(m, hub_no(row[3].text()));
                log.extend(acts.into_iter().map(|a| (at, a)));
                timed(m, at, log);
            }
            "RESPONSE from" => {
                let h = hub_no(row[3].text());
                assert_eq!(row[4].text(), "observed");
                let observed = named(row[5].text());
                let (sent, r) = reqs_in(log)
                    .into_iter()
                    .rfind(|(_, r)| r.peer == hub_id(h) && !answered.contains(&r.token))
                    .unwrap_or_else(|| panic!("no request to hub {h} is out at {at} ms"));
                assert_eq!(sent + 2, at, "the response comes 2 ms after its request");
                answered.push(r.token);
                let before = m.pm.counters();
                let acts = m.answer(&r, observed);
                log.extend(acts.into_iter().map(|a| (at, a)));
                let after = m.pm.counters();
                let accepted = after.response_accepted == before.response_accepted + 1;
                let failed = after.response_address == before.response_address + 1;
                assert!(accepted != failed, "accepted, or failed the address check");
                let says = if last.starts_with(": accepted") {
                    true
                } else {
                    assert!(last.contains("report"), "{last}");
                    assert!(row[6].text().starts_with(": fails the address check"));
                    false
                };
                assert_eq!(
                    accepted,
                    says,
                    "the response from hub {h} at {} ms: the record says '{}'",
                    at - t0,
                    row[6].text()
                );
                got.responses.push((at - t0, h, observed, accepted));
                timed(m, at, log);
            }
            "hub-reported address:" => {
                let want = match row[3].text() {
                    "none" => None,
                    name => Some(named(name)),
                };
                assert_eq!(
                    m.pm.hub_reported(L0),
                    want,
                    "M's hub-reported address at {} ms",
                    at - t0
                );
            }
            "the relayed path to P through" => {
                // "is Validated (a response through H)": the response to its last
                // request, 4 ms after it (1 ms on each of the four legs).
                assert!(row[4].text().starts_with("is Validated"), "{row:?}");
                let via = relayed.expect("a relayed path");
                let (sent, r) = reqs_in(log)
                    .into_iter()
                    .rfind(|(_, r)| r.peer == PEER && r.via == via)
                    .expect("a request on the relayed path");
                assert_eq!(sent + 4, at, "answered through the hub in 4 ms");
                let acts = m.answer(&r, Addr::ZERO);
                log.extend(acts.into_iter().map(|a| (at, a)));
                assert_eq!(
                    m.view(&PEER, via).expect("the relayed path").state,
                    State::Validated,
                    "the relayed path is Validated at {} ms",
                    at - t0
                );
            }
            // What M does by itself, compared from the log; and words about it.
            "REQUEST to"
            | "LIST gen"
            | "REQUEST on the relayed path to P"
            | "RESP from"
            | "the first request from" => {}
            other if other.ends_with("report has changed") => {}
            other if other.starts_with("the relayed path to P through H goes to Probing") => {}
            other => panic!("a line of M's this replay does not know: {other}"),
        }
    }
    got
}

/// The record's lists compared with what M did from 0 s on.
fn compare(
    record: &str,
    run: &Json,
    t0: u64,
    before: &[(u64, Action)],
    log: &[(u64, Action)],
    got: &Got,
    m: &M,
) {
    // M's hubs: those it sent a list before 0 s.
    let hubs: Vec<u8> = [1u8, 2]
        .into_iter()
        .filter(|h| !new_lists(before, hub_id(*h)).is_empty())
        .collect();
    // Every request M sent a hub.
    let mut mine: Vec<(u64, u8)> = reqs_in(log)
        .into_iter()
        .filter(|(_, r)| is_hub(&r.peer))
        .map(|(t, r)| {
            assert_eq!(r.via, hub_via(r.peer[0]), "on its path to the hub");
            assert_eq!(r.len, wire::PROBE_MIN, "of the smallest size");
            (t - t0, r.peer[0])
        })
        .collect();
    mine.sort();
    let mut want: Vec<(u64, u8)> = run
        .get("M's requests to hubs (t, hub, why)")
        .list()
        .iter()
        .map(|row| (ms(&row.list()[0]), hub_no(row.list()[1].text())))
        .collect();
    want.sort();
    assert_eq!(mine, want, "{record}: M's requests to its hubs");
    // Every response, and its verdict.
    let want: Vec<(u64, u8, Addr, bool)> = run
        .get("responses at M (t, hub, observed, verdict)")
        .list()
        .iter()
        .map(|row| {
            let row = row.list();
            (
                ms(&row[0]),
                hub_no(row[1].text()),
                named(row[2].text()),
                match row[3].text() {
                    "accepted" => true,
                    "fails the address check" => false,
                    other => panic!("a verdict the record does not name: {other}"),
                },
            )
        })
        .collect();
    assert_eq!(got.responses, want, "{record}: the responses at M");
    let dropped: Vec<(u64, u8, Addr)> = got
        .responses
        .iter()
        .filter(|r| !r.3)
        .map(|r| (r.0, r.1, r.2))
        .collect();
    let want: Vec<(u64, u8, Addr)> = run
        .get("responses dropped and counted (t, hub, observed)")
        .list()
        .iter()
        .map(|row| {
            let row = row.list();
            (ms(&row[0]), hub_no(row[1].text()), named(row[2].text()))
        })
        .collect();
    assert_eq!(dropped, want, "{record}: the responses dropped and counted");
    // Every new list: its instant, the hub, its gen counted from the list before 0 s
    // (the record's is 1), and its records.
    let mut mine: Vec<Listed> = Vec::new();
    for h in &hubs {
        let gen0 = new_lists(before, hub_id(*h))
            .last()
            .expect("a list before 0 s")
            .1
            .generation;
        for (t, c) in new_lists(log, hub_id(*h)) {
            mine.push((
                t - t0,
                *h,
                c.generation - gen0 + 1,
                c.records.iter().map(|r| (r.kind, r.addr)).collect(),
            ));
        }
    }
    mine.sort_by_key(|l| (l.0, l.1));
    let mut want: Vec<Listed> = run
        .get("lists M sent (t, to, gen, records)")
        .list()
        .iter()
        .map(|row| {
            let row = row.list();
            (
                ms(&row[0]),
                hub_no(row[1].text()),
                row[2].number() as u32,
                row[3]
                    .list()
                    .iter()
                    .map(|r| match r.text() {
                        name if name.starts_with('X') => (2, named(name)),
                        text => (1, written(text)),
                    })
                    .collect(),
            )
        })
        .collect();
    want.sort_by_key(|l| (l.0, l.1));
    assert_eq!(mine, want, "{record}: the lists M sent its hubs");
    let want: Vec<u64> = run
        .get("handshakes M started (t)")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(got.handshakes, want, "{record}: the handshakes M started");
    let want = match run.get("M's hub-reported address at the end").text() {
        "none" => None,
        name => Some(named(name)),
    };
    assert_eq!(
        m.pm.hub_reported(L0),
        want,
        "{record}: M's hub-reported address at the end"
    );
}

/// The record's run, and its lines.
fn record(name: &str) -> Json {
    json::vector(&format!("paths/{name}"))
        .get("the run")
        .clone()
}
fn lines(run: &Json) -> Vec<&[Json]> {
    run.get("lines (t, who, what)")
        .list()
        .iter()
        .map(Json::list)
        .collect()
}

/// PN57, PN58 and PN60: one hub, and nothing but M's own lines.
fn one_hub(name: &str) {
    let run = record(name);
    let (mut m, t0, before) = settled(&[1]);
    let mut log = Vec::new();
    let got = follow(&mut m, t0, &lines(&run), &mut log, None);
    compare(name, &run, t0, &before, &log, &got, &m);
}

/// PN57 on the reference's record: a busy member's request to its hub goes at 25 s, the
/// response with the same IP and another port is accepted, and the list follows at once.
#[test]
fn pn57_on_the_references_record() {
    one_hub("pn57-busy-member-learns-its-address");
}

/// PN58 on the reference's record: a request with the first INIT of the handshake that
/// `DEAD_AFTER` starts at 17 s.
#[test]
fn pn58_on_the_references_record() {
    one_hub("pn58-request-with-the-handshake");
}

/// PN60 on the reference's record: another IP, one hub. **The response of 25.002 s fails
/// the address check** (it is judged against the hub-reported address as it stood when
/// the response came, before that response is taken as the hub's report), is dropped and
/// counted, and is the hub's report all the same; the list goes at once with the new
/// address as its one reflexive record; the response of 50.002 s is accepted.
#[test]
fn pn60_on_the_references_record() {
    one_hub("pn60-another-ip");
}

/// PN61 on the reference's record: two hubs and another IP. M's last request to H2 went
/// at 10 s (a handshake with it starts then, which is what sends one, §6).
#[test]
fn pn61_on_the_references_record() {
    let name = "pn61-two-hubs-another-ip";
    let run = record(name);
    let (mut m, t0, mut before) = settled(&[1, 2]);
    timed(&mut m, t0 + 10_000, &mut before);
    m.pm.handshake_started(&hub_id(2), 0xB001);
    let x1 = named("X1:p1");
    live(&mut m, t0 + 10_002, &mut before, &|r| {
        is_hub(&r.peer).then_some(x1)
    });
    let last_to_h2 = reqs_in(&before)
        .into_iter()
        .rfind(|(_, r)| r.peer == hub_id(2))
        .map(|(t, _)| t - t0);
    assert_eq!(last_to_h2, Some(10_000), "M's last request to H2, at 10 s");
    let mut log = Vec::new();
    let got = follow(&mut m, t0, &lines(&run), &mut log, None);
    // To the end of H2's own 25 seconds: nothing more goes to it.
    timed(&mut m, t0 + 36_000, &mut log);
    compare(name, &run, t0, &before, &log, &got, &m);
}

/// PN59 on the reference's record: relaying starts again as soon as the hub has the new
/// address. M has a member P with traffic whose one path is the relayed path through H.
/// Nothing through H is answered after the NAT moves, and the path goes to Probing; from
/// then its requests are the schedule's (the record's gaps from that instant: 1, 3, 7 and
/// 15 s). The first request from H after M's new list starts the schedule again, from
/// its first request; the one of 25.304 s is answered and the path is Validated.
#[test]
fn pn59_on_the_references_record() {
    let name = "pn59-relaying-starts-again";
    let run = record(name);
    let (mut m, t0, mut before) = settled(&[1]);
    let relayed = Via::Relayed(RelayId(5));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: hub_id(1),
        lane: 0,
        size: 1232,
    });
    // P answers until the NAT moves, at 2 s.
    live(&mut m, t0 + 2_000, &mut before, &|r| {
        (r.via == relayed).then_some(Addr::ZERO)
    });
    assert_eq!(
        m.view(&PEER, relayed).expect("the relayed path").state,
        State::Validated
    );
    // Nothing through H is answered now: the relayed path goes to Probing.
    let mut log = Vec::new();
    while m.view(&PEER, relayed).expect("the relayed path").state != State::Probing {
        assert!(m.now < t0 + 10_000, "the relayed path still not in Probing");
        let end = m.now + 1;
        timed(&mut m, end, &mut log);
    }
    let probing = m.now;
    let all = lines(&run);
    let row_probing = all
        .iter()
        .find(|row| {
            row[2]
                .text()
                .starts_with("the relayed path to P through H goes to Probing")
        })
        .map(|row| ms(&row[0]))
        .expect("the record's line for the path going to Probing");
    let got = follow(&mut m, t0, &all, &mut log, Some(relayed));
    compare(name, &run, t0, &before, &log, &got, &m);
    // The relayed path's requests: before M's request to H, as gaps from the instant
    // the path went to Probing; from then on, as instants.
    let asked = got.responses.first().expect("M's response from H").0 - 2;
    // The record's list is the schedule's: requests of the smallest size. One larger
    // request goes on the path in the instant it is Validated again (25.308 s here): the
    // 5-second measurement of the path in use, sent at the path's own size (§6; §8,
    // "Watching the current size"), 1,232 bytes, the hub's figure. It is no upward
    // probe: none goes above the hub's figure (Relay §5). It is outside the record,
    // whose world runs no measurement (PN59).
    let mine: Vec<u64> = reqs_in(&log)
        .into_iter()
        .filter(|(t, r)| {
            r.peer == PEER && r.via == relayed && *t > probing && r.len == wire::PROBE_MIN
        })
        .map(|(t, _)| t)
        .collect();
    let larger: Vec<(u64, usize)> = reqs_in(&log)
        .into_iter()
        .filter(|(_, r)| r.peer == PEER && r.via == relayed && r.len != wire::PROBE_MIN)
        .map(|(t, r)| (t - t0, r.len))
        .collect();
    let validated_at = ms(run.get("the relayed path to P: Validated at"));
    assert!(
        larger.iter().all(|(t, _)| *t >= validated_at),
        "{name}: no larger request on the relayed path before it is Validated: {larger:?}"
    );
    let want: Vec<u64> = run
        .get("the relayed path to P: requests (t)")
        .list()
        .iter()
        .map(ms)
        .collect();
    let mine_gaps: Vec<u64> = mine
        .iter()
        .filter(|t| **t < t0 + asked)
        .map(|t| t - probing)
        .collect();
    let want_gaps: Vec<u64> = want
        .iter()
        .filter(|t| **t < asked)
        .map(|t| t - row_probing)
        .collect();
    assert_eq!(
        mine_gaps,
        want_gaps,
        "{name}: the schedule's requests, from the instant of Probing (here {} ms, the row's {row_probing} ms)",
        probing - t0
    );
    let mine_after: Vec<u64> = mine
        .iter()
        .filter(|t| **t >= t0 + asked)
        .map(|t| t - t0)
        .collect();
    let want_after: Vec<u64> = want.iter().filter(|t| **t >= asked).copied().collect();
    assert_eq!(
        mine_after, want_after,
        "{name}: the schedule started again by the hub's request"
    );
    let validated = all
        .iter()
        .find(|row| {
            row.get(4)
                .is_some_and(|w| w.text().starts_with("is Validated"))
        })
        .map(|row| ms(&row[0]));
    assert_eq!(
        validated,
        Some(ms(run.get("the relayed path to P: Validated at"))),
        "{name}: the instant the relayed path is Validated is the line's"
    );
}

/// PN62 on the reference's record (`pn62-measured-at-once-and-the-ceiling`; paths draft
/// 31, §6 and §8; Relay §5): M's one path to P is the relayed path through H, the hub's
/// figure 1232, with traffic, its round trip 2 ms. A request of its probing schedule is
/// answered at T: the path is Validated, and **M sends a request on it at once whose K5P
/// packet is 1232 bytes** (the 5-second measurement, none having gone on that path for
/// 5 seconds, at the path's size); the next goes at T + 5 s; **no request larger than
/// 1232 bytes goes on the path,** though the network would carry more; its size at the
/// end is 1232.
///
/// **Compared with the record, as offsets from T** (the record's T is 20 s, which is the
/// row's given: it follows from no schedule that starts at 0 s; here T is the answer to
/// the schedule's request of 15.6 s): each request on the path from the one that is
/// answered at T, by its offset, the path's state when it went and its size as a K5P
/// packet (the plaintext and 32 bytes); the instant the path is Validated; the size at
/// the end; that no request is larger; and, by running 4 s past the record's end, that
/// the next measurement goes at T + 10 s, where the record says it is due. **Not
/// compared:** the record's log, whose line for the request at T reads "smallest"
/// where its list has 1232 bytes; the round-trip figures.
#[test]
fn pn62_on_the_references_record() {
    let name = "pn62-measured-at-once-and-the-ceiling";
    let run = record(name);
    let relayed = Via::Relayed(RelayId(5));
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[local(1, 0, m_addr())]));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    // The pair has traffic (an IP packet from P, by a path of no account here).
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1232,
    });
    // Nothing is answered until the schedule's request before its 32-second gap.
    let mut log = Vec::new();
    timed(&mut m, 15_600, &mut log);
    let (asked, first) = reqs_in(&log)
        .into_iter()
        .rfind(|(_, r)| r.peer == PEER && r.via == relayed)
        .expect("a request of the schedule");
    assert_eq!(
        m.view(&PEER, relayed).expect("the relayed path").state,
        State::Probing,
        "{name}: in Probing until it is answered"
    );
    let t = asked + 2;
    // From T: every request on the path is answered 2 ms after it went, and a packet of
    // the pair's traffic authenticates on the path every 100 ms.
    let mut states: Vec<(u64, State)> = vec![(asked, State::Probing)];
    let mut answered = vec![first.token];
    let mut pending: Vec<(u64, Req)> = vec![(t, first)];
    let end = t + 10_001;
    let mut next_packet = t + 100;
    while m.now < end {
        let due = pending.iter().map(|(at, _)| *at).min();
        let step = [due, Some(next_packet), m.pm.next_deadline(m.now), Some(end)]
            .into_iter()
            .flatten()
            .min()
            .expect("an instant")
            .max(m.now);
        let before = log.len();
        timed(&mut m, step, &mut log);
        while let Some(at) = pending.iter().position(|(at, _)| *at <= m.now) {
            let (_, r) = pending.remove(at);
            let acts = m.answer(&r, Addr::ZERO);
            log.extend(acts.into_iter().map(|a| (m.now, a)));
        }
        if m.now >= next_packet {
            let now = m.now;
            let _ = m.pm.packet(PEER, S, 0, relayed, 132, Carried::Ip, now);
            next_packet += 100;
        }
        timed(&mut m, step, &mut log);
        // Each new request: answered 2 ms on; and the state the path was in when it
        // went, read at the end of its instant.
        let state = m.view(&PEER, relayed).expect("the relayed path").state;
        for (at, r) in reqs_in(&log[before..]) {
            if r.peer != PEER || r.via != relayed || answered.contains(&r.token) {
                continue;
            }
            answered.push(r.token);
            pending.push((at + 2, r));
            states.push((at, state));
        }
        if step == end {
            break;
        }
    }
    // Every request on the path from the one answered at T: offset from T in ms, the
    // state it went in, its size as a K5P packet.
    let mine: Vec<(i64, State, usize)> = reqs_in(&log)
        .into_iter()
        .filter(|(at, r)| r.peer == PEER && r.via == relayed && *at >= asked)
        .map(|(at, r)| {
            let state = states
                .iter()
                .find(|(t, _)| *t == at)
                .map_or(State::Validated, |(_, s)| *s);
            (at as i64 - t as i64, state, r.len + 32)
        })
        .collect();
    let t_rec = ms(run.get("Validated at"));
    let want: Vec<(i64, State, usize)> = run
        .get("requests on the path from 19.998 s (t, its state then, K5P bytes, why)")
        .list()
        .iter()
        .map(|row| {
            let row = row.list();
            let state = match row[1].text() {
                "Probing" => State::Probing,
                "Validated" => State::Validated,
                other => panic!("a state the record does not name: {other}"),
            };
            (
                ms(&row[0]) as i64 - t_rec as i64,
                state,
                row[2].number() as usize,
            )
        })
        .collect();
    // The record runs 6 s past T; this run goes on to the next measurement.
    let within: Vec<(i64, State, usize)> = mine.iter().filter(|r| r.0 <= 6_000).copied().collect();
    assert_eq!(within, want, "{name}: the requests on the path, from T");
    let due = ms(run.get("the next measurement due at the end")) as i64 - t_rec as i64;
    let later: Vec<(i64, State, usize)> = mine.iter().filter(|r| r.0 > 6_000).copied().collect();
    assert_eq!(
        later,
        vec![(due, State::Validated, 1232)],
        "{name}: the next measurement, where the record says it is due"
    );
    assert!(
        run.get("§8's tries above it").list().is_empty(),
        "{name}: the record has no try above the figure"
    );
    assert!(
        mine.iter().all(|r| r.2 <= 1232),
        "{name}: no request larger than the hub's figure: {mine:?}"
    );
    assert_eq!(
        m.view(&PEER, relayed).expect("the relayed path").size as u64,
        run.get("§8's size at the end").number(),
        "{name}: the path's size at the end"
    );
}

/// M with a member P that has traffic and one path to it, the relayed path through a
/// hub (relay 5, the hub's figure 1232), made at 0 s.
fn with_one_relayed_path() -> (M, Via) {
    let relayed = Via::Relayed(RelayId(5));
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[local(1, 0, m_addr())]));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1232,
    });
    (m, relayed)
}

/// The instants of the requests on `via` to P in a log.
fn on_path(log: &[(u64, Action)], via: Via) -> Vec<u64> {
    reqs_in(log)
        .into_iter()
        .filter(|(_, r)| r.peer == PEER && r.via == via)
        .map(|(t, _)| t)
        .collect()
}

/// EN19's second run on the reference's record (`relay-en-stepped`; relay draft 27, §3
/// "The same `set_no`"), the paths' half: a grant repeated with the same `set_no` while
/// A's relayed path is in Probing. **Compared with the record:** the lane; the instant
/// the path's probing schedule starts again (a request at 3 s, and the schedule from
/// its first request after it); and the path's state after the grant, Probing.
#[test]
fn en19_in_probing_on_the_references_record() {
    let row = json::vector("relay-en-stepped")
        .get("rows")
        .get("EN19")
        .clone();
    let seen = row.get("A_path_in_probing");
    assert_eq!(seen.get("lane").number(), 0, "EN19: the lane");
    let starts: Vec<u64> = seen
        .get("schedule started again at (s)")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(starts.len(), 1, "EN19: the record has one restart");
    let at = starts[0];
    let (mut m, relayed) = with_one_relayed_path();
    // Nothing on the path is answered: it is in Probing, its schedule at its own gaps.
    let mut log = Vec::new();
    timed(&mut m, at, &mut log);
    assert!(
        !on_path(&log, relayed).contains(&at),
        "EN19: nothing of the schedule's own at {at} ms"
    );
    // The grant repeats: the relay layer says so, and the set's paths in Probing start
    // again.
    let n = m.pm.restart_relayed(&PEER, |id| id == RelayId(5), at);
    assert_eq!(n, 1, "EN19: one path of the set in Probing");
    let mut log = Vec::new();
    timed(&mut m, at + 2_000, &mut log);
    assert_eq!(
        on_path(&log, relayed),
        vec![at, at + 300, at + 600, at + 1_600],
        "EN19: the schedule from its first request, at the record's instant"
    );
    let state = m.view(&PEER, relayed).expect("the relayed path").state;
    assert_eq!(
        format!("{state:?}"),
        seen.get("state after the grant").text(),
        "EN19: the path's state after the grant"
    );
}

/// EN44 on the reference's record (`relay-draft-27`), the paths' half: at A and at B the
/// set's relayed path, in Probing since the cut, starts its probing schedule again in
/// the instant the repeated grant arrives, and is Validated by its first request that
/// is answered, through H 4 ms later (the record's reading). **Compared with the
/// record, for each of the two peers:** that a request goes on the path at the record's
/// instant of the restart, and that the path is Validated at the record's instant when
/// that request is answered then. The relay layer's half (the open on the old session,
/// the grants) is k5-net-relay's replay of this record.
#[test]
fn en44_the_relayed_paths_on_the_references_record() {
    let file = json::vector("relay-draft-27");
    let row = file
        .get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == "EN44")
        .expect("EN44");
    let seen = row.get("observed");
    let paths = seen
        .get("relayed paths: schedule restarted, Validated (peer, t, t)")
        .list();
    assert_eq!(paths.len(), 2, "EN44: A's path and B's");
    for path in paths.iter().map(Json::list) {
        let (who, restarted, validated) = (path[0].text(), ms(&path[1]), ms(&path[2]));
        let (mut m, relayed) = with_one_relayed_path();
        // Validated until the cut at 10 s; nothing is answered after it.
        let mut log = Vec::new();
        live(&mut m, 10_000, &mut log, &|r| {
            (r.via == relayed).then_some(Addr::ZERO)
        });
        timed(&mut m, restarted, &mut log);
        assert_eq!(
            m.view(&PEER, relayed).expect("the relayed path").state,
            State::Probing,
            "EN44 ({who}): in Probing since the cut"
        );
        let own: Vec<u64> = on_path(&log, relayed);
        assert!(
            !own.contains(&restarted),
            "EN44 ({who}): nothing of the schedule's own at {restarted} ms"
        );
        let n =
            m.pm.restart_relayed(&PEER, |id| id == RelayId(5), restarted);
        assert_eq!(n, 1, "EN44 ({who}): its one path in Probing");
        let mut log = Vec::new();
        timed(&mut m, restarted, &mut log);
        let (sent, first) = reqs_in(&log)
            .into_iter()
            .find(|(_, r)| r.peer == PEER && r.via == relayed)
            .unwrap_or_else(|| panic!("EN44 ({who}): no request at the restart"));
        assert_eq!(
            sent, restarted,
            "EN44 ({who}): the first request goes in the instant of the grant"
        );
        timed(&mut m, validated, &mut log);
        m.answer(&first, Addr::ZERO);
        assert_eq!(
            m.view(&PEER, relayed).expect("the relayed path").state,
            State::Validated,
            "EN44 ({who}): Validated at {validated} ms"
        );
        let end = format!("{who}'s relayed path at the end");
        assert_eq!(seen.get(&end).text(), "Validated", "EN44 ({who})");
    }
}
