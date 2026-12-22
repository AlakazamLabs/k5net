//! The rules of `spec/k5p-paths-v1.md` (draft 16) that an audit of the spec, rule by rule
//! against the tests, found with no test of their own: each test names its section and
//! line, and says what it would catch. `mutate-paths.sh`, beside this crate's manifest,
//! breaks the rules one way each and runs these.

mod common;

use std::cell::Cell;

use common::*;
use k5net_path::addr::{Addr, Prefix};
use k5net_path::wire::{self, Probe, Report, ReportRecord};
use k5net_path::*;

/// When to answer a request: after how many milliseconds, seeing which address; `None`
/// for never.
type Answer<'a> = &'a dyn Fn(&Req) -> Option<(u64, Addr)>;

/// A machine whose peer answers its requests after a delay of the test's choosing, with
/// every action kept with the instant it was made.
struct Live {
    pending: Vec<(u64, Req, Addr)>,
    log: Vec<(u64, Action)>,
}

impl Live {
    fn new() -> Live {
        Live {
            pending: Vec::new(),
            log: Vec::new(),
        }
    }

    fn take(&mut self, now: u64, acts: Vec<Action>, answer: Answer<'_>) {
        for a in acts {
            if let Some(r) = requests(std::slice::from_ref(&a)).first()
                && let Some((d, observed)) = answer(r)
            {
                self.pending.push((now + d, *r, observed));
            }
            self.log.push((now, a));
        }
    }

    /// An event now, its actions kept.
    fn ev(&mut self, m: &mut M, i: Input<'_>, answer: Answer<'_>) {
        let acts = m.ev(i);
        self.take(m.now, acts, answer);
    }

    /// An IP packet from the peer on session `S`, through no path (traffic, §6, that marks
    /// no path alive).
    fn traffic(&mut self, m: &mut M, answer: Answer<'_>) {
        let acts = m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
        self.take(m.now, acts, answer);
    }

    /// Runs to `until`: every deadline at its instant, every answer at its instant.
    fn run(&mut self, m: &mut M, until: u64, answer: Answer<'_>) {
        loop {
            let next = [
                m.pm.next_deadline(m.now),
                self.pending.iter().map(|p| p.0).min(),
                Some(until),
            ]
            .into_iter()
            .flatten()
            .min()
            .expect("until")
            .max(m.now);
            let acts = m.run(next);
            self.take(m.now, acts, answer);
            while let Some(i) = self.pending.iter().position(|p| p.0 <= m.now) {
                let (_, r, observed) = self.pending.remove(i);
                let acts = m.answer(&r, observed);
                self.take(m.now, acts, answer);
            }
            if m.now >= until {
                break;
            }
        }
    }

    /// Runs to `until` with traffic: an IP packet every 10 seconds.
    fn run_traffic(&mut self, m: &mut M, until: u64, answer: Answer<'_>) {
        while m.now < until {
            self.traffic(m, answer);
            let step = (m.now + 10_000).min(until);
            self.run(m, step, answer);
        }
    }

    /// Steps 1 ms at a time (with traffic) until `cond` holds; the instant it first does.
    fn until(
        &mut self,
        m: &mut M,
        limit: u64,
        answer: Answer<'_>,
        cond: impl Fn(&M) -> bool,
    ) -> u64 {
        let end = m.now + limit;
        while !cond(m) {
            assert!(m.now < end, "not within {limit} ms");
            if m.now.is_multiple_of(5_000) {
                self.traffic(m, answer);
            }
            let t = m.now + 1;
            self.run(m, t, answer);
        }
        m.now
    }

    /// The requests sent on `via` in `[from, to)`: (instant, plaintext length).
    fn sent_on(&self, via: Via, from: u64, to: u64) -> Vec<(u64, usize)> {
        self.log
            .iter()
            .filter(|(t, _)| *t >= from && *t < to)
            .filter_map(|(t, a)| match a {
                Action::SendProbe {
                    via: v,
                    probe: Probe::Request { len, .. },
                    ..
                } if *v == via => Some((*t, *len)),
                _ => None,
            })
            .collect()
    }
}

fn a4(d: u8) -> Addr {
    Addr::v4([198, 18, 0, d], 5000)
}

fn state(m: &M, via: Via) -> Option<State> {
    m.view(&PEER, via).map(|v| v.state)
}

fn primary(m: &mut M) -> Via {
    let mut out = Vec::new();
    m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut out)
        .expect("a route")
        .primary
        .via
}

/// §1 L48 to L54 and §5 L144, L145: the ranks are host 1, reflexive 2, relayed 3, and
/// the best path is the lowest rank whatever its round-trip time; it moves to a better
/// rank once that path has been Validated for 1 second, and not a millisecond before.
/// Bites: a rank given wrong, a choice by round-trip time before rank, or a better rank
/// taken at once or later than 1 second.
#[test]
fn s1_s5_ranks_and_a_better_rank_after_one_second() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    let mut l = Live::new();
    let relay = Via::Relayed(RelayId(5));
    let x = Addr::v4([198, 18, 0, 3], 40_000);
    let host_on = Cell::new(false);
    let ans = |r: &Req| {
        if r.via == relay {
            Some((5, Addr::ZERO))
        } else if r.via == direct(x) {
            Some((5, me()))
        } else if r.via == direct(them()) && host_on.get() {
            Some((50, me()))
        } else {
            None
        }
    };
    l.ev(
        &mut m,
        Input::RelayUp {
            peer: PEER,
            relay: RelayId(5),
            hub: HUB,
            lane: 0,
            size: 1422,
        },
        &ans,
    );
    l.run_traffic(&mut m, 2_000, &ans);
    assert_eq!(state(&m, relay), Some(State::Validated));
    assert_eq!(primary(&mut m), relay);
    let acts = m.cand(PEER, S, 1, &[reflexive(0, x), host(0, them())]);
    l.take(m.now, acts, &ans);
    let tx = l.until(&mut m, 2_000, &ans, |m| {
        state(m, direct(x)) == Some(State::Validated)
    });
    assert_eq!(primary(&mut m), relay, "Validated for 0 ms");
    l.run(&mut m, tx + 999, &ans);
    assert_eq!(primary(&mut m), relay, "Validated for 999 ms");
    l.run(&mut m, tx + 1_000, &ans);
    assert_eq!(primary(&mut m), direct(x), "Validated for 1 second: rank 2");
    host_on.set(true);
    let th = l.until(&mut m, 5_000, &ans, |m| {
        state(m, direct(them())) == Some(State::Validated)
    });
    l.run(&mut m, th + 999, &ans);
    assert_eq!(primary(&mut m), direct(x));
    l.run(&mut m, th + 1_000, &ans);
    assert_eq!(
        primary(&mut m),
        direct(them()),
        "rank 1, though its round-trip time is ten times the other's"
    );
    let rank = |via| m.view(&PEER, via).expect("the path").rank;
    assert_eq!(
        (rank(direct(them())), rank(direct(x)), rank(relay)),
        (1, 2, 3)
    );
    let v = m.view(&PEER, direct(them())).unwrap();
    let w = m.view(&PEER, direct(x)).unwrap();
    assert!(v.srtt_ms > w.srtt_ms, "{v:?} {w:?}");
}

/// One hysteresis case of §5 L145: path A (round trip `sa` ms) in use, path B (`sb` ms)
/// of the same rank Validated later. Asserts that B is not taken within 3 seconds of
/// being better, and returns whether it is taken at 3 seconds (else at 10, it is not).
fn hysteresis(sa: u64, sb: u64) -> bool {
    let mut m = M::new(Config {
        max_size: 1232,
        ..Config::default()
    });
    m.ev(Input::Locals(&[local(1, 0, me())]));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    let mut l = Live::new();
    let b = a4(4);
    let b_on = Cell::new(false);
    let ans = |r: &Req| {
        if r.via == direct(them()) {
            Some((sa, me()))
        } else if r.via == direct(b) && b_on.get() {
            Some((sb, me()))
        } else {
            None
        }
    };
    l.traffic(&mut m, &ans);
    let acts = m.cand(PEER, S, 1, &[host(0, them()), host(0, b)]);
    l.take(m.now, acts, &ans);
    l.run_traffic(&mut m, 1_000, &ans);
    assert_eq!(primary(&mut m), direct(them()));
    b_on.set(true);
    let tb = l.until(&mut m, 10_000, &ans, |m| {
        state(m, direct(b)) == Some(State::Validated)
    });
    assert_eq!(primary(&mut m), direct(them()));
    l.run(&mut m, tb + 2_999, &ans);
    assert_eq!(primary(&mut m), direct(them()), "{sa} {sb}: before 3 s");
    l.run(&mut m, tb + 3_000, &ans);
    if primary(&mut m) == direct(b) {
        return true;
    }
    l.run_traffic(&mut m, tb + 10_000, &ans);
    assert_eq!(primary(&mut m), direct(them()), "{sa} {sb}");
    false
}

/// §5 L145: a machine leaves a path for one of the same rank only if the other's
/// smoothed round-trip time has been lower by at least 20 % AND at least 2 ms, for 3
/// seconds. Bites: either bound dropped, either made strict, or the 3 seconds changed.
#[test]
fn s5_hysteresis_within_a_rank() {
    assert!(hysteresis(50, 10), "80 % and 40 ms lower");
    assert!(hysteresis(10, 8), "20 % and 2 ms lower, exactly");
    assert!(!hysteresis(5, 4), "20 % lower, but 1 ms");
    assert!(!hysteresis(50, 41), "9 ms lower, but 18 %");
    assert!(!hysteresis(10, 9), "10 % and 1 ms lower");
}

/// The Suspect and fail timing of §4 L126 and L129 on a path answered after `delay` ms,
/// whose answers then stop: Suspect `rto` after its first unanswered smallest request;
/// a request every `max(rto / 2, 50 ms)` while Suspect; Probing `max(3 rto, 1 s)` after
/// it went Suspect; then the probing schedule from its 1-second gap (requests 1 s and
/// 3 s later).
fn suspect_timing(delay: u64) {
    let mut m = M::new(Config {
        max_size: 1232,
        ..Config::default()
    });
    m.ev(Input::Locals(&[local(1, 0, me())]));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    let on = Cell::new(true);
    let ans = |r: &Req| (r.via == direct(them()) && on.get()).then_some((delay, me()));
    let mut l = Live::new();
    l.traffic(&mut m, &ans);
    let acts = m.cand(PEER, S, 1, &[host(0, them())]);
    l.take(m.now, acts, &ans);
    l.run_traffic(&mut m, 20_000, &ans);
    assert_eq!(primary(&mut m), direct(them()));
    // Stop just after a 5-second measurement (a request at the path's size) has been
    // answered, so that none falls in what follows.
    let path = direct(them());
    let mut seen = l.log.len();
    let from = m.now;
    loop {
        // A manager that never measures at the path's size must fail here, not keep
        // this loop going: a measurement comes every 5 seconds (§6).
        assert!(
            m.now < from + 30_000,
            "no measurement request at the path's size in 30 s"
        );
        let t = m.now + 1;
        l.run(&mut m, t, &ans);
        let big = l.log[seen..].iter().any(|(_, a)| {
            matches!(a, Action::SendProbe { via, probe: Probe::Request { len, .. }, .. }
                if *via == path && *len > wire::PROBE_MIN)
        });
        seen = l.log.len();
        if big {
            break;
        }
    }
    while !l.pending.is_empty() {
        assert!(
            m.now < from + 40_000,
            "answers still owed 40 s on: {}",
            l.pending.len()
        );
        let t = m.now + 1;
        l.run(&mut m, t, &ans);
    }
    on.set(false);
    let cut = m.now;
    let rto = m.view(&PEER, path).unwrap().rto_ms;
    l.traffic(&mut m, &ans);
    let ts = l.until(&mut m, 10_000, &ans, |m| {
        state(m, path) == Some(State::Suspect)
    });
    let tp = l.until(&mut m, 10_000, &ans, |m| {
        state(m, path) == Some(State::Probing)
    });
    l.run(&mut m, tp + 3_500, &ans);
    let small: Vec<u64> = l
        .sent_on(path, cut, m.now)
        .into_iter()
        .filter(|(_, len)| *len == wire::PROBE_MIN)
        .map(|(t, _)| t)
        .collect();
    let r0 = small[0];
    assert_eq!(ts, r0 + rto, "Suspect rto ({rto} ms) after {r0}: {small:?}");
    assert_eq!(tp - ts, (3 * rto).max(1_000), "rto {rto}");
    let gap = (rto / 2).max(50);
    let mut want: Vec<u64> = vec![r0];
    let mut t = ts;
    while t < tp {
        want.push(t);
        t += gap;
    }
    want.push(tp + 1_000);
    want.push(tp + 3_000);
    assert_eq!(small, want, "rto {rto}, gap {gap}");
}

/// §4 L126, L129: with `rto` at its floor of 25 ms (so the gap is the 50 ms floor and the
/// time Suspect is the 1-second floor), and with an `rto` of over 400 ms (rto / 2, and 3 rto).
/// Bites: the gap or the time in Suspect changed, either floor dropped, or the schedule
/// restarted elsewhere than at its 1-second gap.
#[test]
fn s4_a_suspect_paths_requests_and_when_it_fails() {
    suspect_timing(5);
    suspect_timing(400);
}

/// §4 L116: a path with no measurement yet has an `rto` of 500 ms. Bites: another
/// starting value.
#[test]
fn s4_rto_before_any_measurement() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.cand(PEER, S, 1, &[host(0, them())]);
    let v = m.view(&PEER, direct(them())).unwrap();
    assert_eq!((v.state, v.srtt_ms, v.rto_ms), (State::Probing, None, 500));
}

/// §6 L162: while a session has traffic every Validated path is probed every 5 seconds,
/// and the path in use once a second if nothing has authenticated on it in that second;
/// the path in use is probed at once when the peer's list changes. Bites: other periods,
/// the one-second probe made while packets arrive on the path, or no probe on a list's
/// change (and one on the path not in use).
#[test]
fn s6_measurement_and_the_path_in_use() {
    let mut m = M::new(Config {
        max_size: 1232,
        ..Config::default()
    });
    m.ev(Input::Locals(&[local(1, 0, me())]));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    let b = a4(4);
    let ans = |r: &Req| (r.peer == PEER).then_some((1, me()));
    let mut l = Live::new();
    l.traffic(&mut m, &ans);
    let acts = m.cand(PEER, S, 1, &[host(0, them()), host(0, b)]);
    l.take(m.now, acts, &ans);
    l.run_traffic(&mut m, 20_000, &ans);
    let a = primary(&mut m);
    let other = if a == direct(them()) {
        direct(b)
    } else {
        direct(them())
    };
    l.run_traffic(&mut m, 45_000, &ans);
    let gaps =
        |v: Vec<(u64, usize)>| -> Vec<u64> { v.windows(2).map(|w| w[1].0 - w[0].0).collect() };
    let g = gaps(l.sent_on(other, 20_000, 45_000));
    assert!(g.len() >= 4 && g.iter().all(|x| *x == 5_000), "{g:?}");
    let g = gaps(l.sent_on(a, 20_000, 45_000));
    assert!(
        g.len() >= 20 && g.iter().all(|x| (995..=1_001).contains(x)),
        "the path in use, once a second (sooner when the 5-second one falls first): {g:?}"
    );
    // Packets authenticate on the path in use every 200 ms: only the 5-second probe.
    let from = m.now;
    while m.now < from + 21_000 {
        let acts = m.ip_in(PEER, S, a);
        l.take(m.now, acts, &ans);
        let t = m.now + 200;
        l.run(&mut m, t, &ans);
    }
    let g = gaps(l.sent_on(a, from + 1_000, m.now));
    assert!(
        g.len() >= 3 && g.iter().all(|x| *x == 5_000),
        "nothing more while packets arrive on it: {g:?}"
    );
    // The list changes, between two of the other path's 5-second probes.
    let last_other = l.sent_on(other, 0, m.now).last().unwrap().0;
    let t = last_other + 2_500;
    l.run(&mut m, t, &ans);
    let before = l.log.len();
    let acts = m.cand(PEER, S, 2, &[host(0, them()), host(0, b), host(0, a4(5))]);
    l.take(m.now, acts, &ans);
    let now = m.now;
    let at_once: Vec<Via> = l.log[before..]
        .iter()
        .filter_map(|(t, a)| match a {
            Action::SendProbe {
                via,
                probe: Probe::Request { .. },
                ..
            } if *t == now => Some(*via),
            _ => None,
        })
        .collect();
    assert!(
        at_once.contains(&a),
        "the path in use, at once: {at_once:?}"
    );
    assert!(!at_once.contains(&other), "{at_once:?}");
}

/// §6 L165 to L166: a path needs keepalives if it is relayed, or direct and the
/// `observed` address of its last response is not an interface address. A machine's
/// path to a hub that sees it at its own interface address gets none; one that sees it
/// at another address gets one every 25 seconds. Bites: keepalives on every path, or on
/// none, or another interval.
#[test]
fn s6_keepalives_only_where_a_nat_may_be() {
    let hub_at = Addr::v4([198, 18, 0, 9], 7000);
    let natted = Addr::v4([198, 18, 0, 50], 6000);
    for (observed, want) in [(natted, true), (me(), false)] {
        let mut m = M::member();
        m.peer(HUB, true, &[hub_at]);
        m.up(HUB, 0x20, SessionKind::Normal, 1);
        let ans = move |r: &Req| (r.peer == HUB).then_some((1, observed));
        let mut l = Live::new();
        l.run(&mut m, 5_000, &ans);
        assert_eq!(
            m.pm.paths(&HUB, m.now).first().map(|v| (v.via, v.state)),
            Some((direct(hub_at), State::Validated))
        );
        l.run(&mut m, 130_000, &ans);
        let got: Vec<u64> = l
            .sent_on(direct(hub_at), 30_000, 130_000)
            .into_iter()
            .map(|x| x.0)
            .collect();
        if want {
            assert_eq!(got.len(), 4, "{got:?}");
            assert!(got.windows(2).all(|w| w[1] - w[0] == 25_000), "{got:?}");
        } else {
            assert!(
                got.is_empty(),
                "an interface address: no keepalive: {got:?}"
            );
        }
    }
}

/// A source of randomness that gives zeros for every 4-byte draw (a tag) and counts for
/// every other (a token).
struct ZeroTags(u64);

impl Random for ZeroTags {
    fn fill(&mut self, out: &mut [u8]) {
        if out.len() == 4 {
            out.fill(0);
        } else {
            self.0 += 1;
            let b = self.0.to_le_bytes();
            for (i, c) in out.iter_mut().enumerate() {
                *c = b[i % 8];
            }
        }
    }
}

/// §7.2 L222: a tag is never zero and unique among the paths to the peer, even from a
/// source that draws zeros; and a request goes at once when a path is given its tag,
/// carrying it. Bites: a zero tag, two paths with one tag, or a tag the peer learns only
/// at the next measurement.
#[test]
fn s7_2_tags_never_zero_unique_and_sent_at_once() {
    let mut pm = PathManager::new(Config::default());
    let mut rng = ZeroTags(0);
    let mut out = Vec::new();
    let mut now = 0;
    pm.handle(Input::Locals(&[local(1, 0, me())]), now, &mut rng, &mut out);
    let peer_up = Input::PeerUp {
        peer: PEER,
        hub: false,
        roster: &[],
        hint: None,
    };
    pm.handle(peer_up, now, &mut rng, &mut out);
    let up = Input::SessionUp {
        peer: PEER,
        session: S,
        kind: SessionKind::Normal,
        lanes: 1,
    };
    pm.handle(up, now, &mut rng, &mut out);
    let ip = Input::Packet {
        peer: PEER,
        session: S,
        lane: 0,
        via: Via::Relayed(RelayId(99)),
        len: 132,
        what: Carried::Ip,
    };
    pm.handle(ip, now, &mut rng, &mut out);
    let b = a4(4);
    let body = wire::Cand {
        generation: 1,
        records: vec![host(0, them()), host(0, b)],
    }
    .to_bytes()
    .unwrap();
    let cand = Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_CAND,
        body: &body,
    };
    pm.handle(cand, now, &mut rng, &mut out);
    let mut answered = 0;
    let mut tags = Vec::new();
    let began = now;
    while answered < 2 {
        // A manager that never probes the two candidates must fail here, not keep this
        // loop going: the first request of a new path goes at once (§3).
        assert!(
            now < began + 10_000,
            "{answered} of the 2 new paths asked for an answer in 10 s"
        );
        let reqs = requests(&out);
        out.clear();
        for r in reqs {
            if !(r.via == direct(them()) || r.via == direct(b)) || r.tag != [0; 4] {
                continue;
            }
            let pt = Probe::Response {
                token: r.token,
                tag: r.tag,
                observed: me(),
                req_len: 80,
            }
            .to_vec();
            let mut acts = Vec::new();
            let resp = Input::Probe {
                peer: PEER,
                session: S,
                lane: 0,
                via: r.via,
                len: 80,
                plaintext: &pt,
            };
            pm.handle(resp, now, &mut rng, &mut acts);
            let v = pm
                .paths(&PEER, now)
                .into_iter()
                .find(|v| v.via == r.via)
                .unwrap();
            let tag = v.tag.expect("a Validated path has a tag");
            assert_ne!(tag, [0; 4]);
            let sent: Vec<Req> = requests(&acts)
                .into_iter()
                .filter(|x| x.via == r.via)
                .collect();
            assert!(
                sent.iter().any(|x| x.tag == tag),
                "a request with the tag at once: {sent:?}"
            );
            tags.push(tag);
            answered += 1;
            out.extend(acts);
        }
        now += 10;
        pm.tick(now, &mut rng, &mut out);
    }
    assert_eq!(tags.len(), 2);
    assert_ne!(tags[0], tags[1], "unique: {tags:?}");
}

/// The `REPORT` bodies among some actions, with their instants.
fn reports(log: &[(u64, Action)]) -> Vec<(u64, Report)> {
    log.iter()
        .filter_map(|(t, a)| match a {
            Action::SendControl { ctype, body, .. } if *ctype == wire::CTYPE_REPORT => {
                Some((*t, Report::parse(body).expect("a report")))
            }
            _ => None,
        })
        .collect()
}

/// §7.3 L226 and L250: while a normal session has traffic a `REPORT` goes twice a
/// second; it names the up to 16 tags that received the most bytes in the last second,
/// and tags that received nothing go by which was named in a request most recently.
/// Twenty tags are named, the busiest last-named: the report carries the 16 busiest; with
/// nothing received, the 16 named last. Bites: another period, the order by naming
/// alone, or by bytes ever.
#[test]
fn s7_3_reports_twice_a_second_and_their_sixteen() {
    for busy in [true, false] {
        let mut m = M::member();
        m.up(PEER, S, SessionKind::Normal, 1);
        let mut l = Live::new();
        let none = |_: &Req| None;
        let from = |i: u8| Via::Direct {
            local: L0,
            remote: Addr::v4([198, 18, 1, i], 6000),
        };
        // Tag i + 1 is named at 10 × (20 − i) ms: the busiest are named first.
        for i in (0..20u8).rev() {
            let t = m.now + 10;
            l.run(&mut m, t, &none);
            let pt = Probe::Request {
                token: [i; 8],
                tag: [i + 1, 0, 0, 0],
                len: 48,
            }
            .to_vec();
            l.ev(
                &mut m,
                Input::Probe {
                    peer: PEER,
                    session: S,
                    lane: 0,
                    via: from(i),
                    len: 80,
                    plaintext: &pt,
                },
                &none,
            );
        }
        // Busy: tag i + 1 receives i + 1 IP packets of 100 bytes. Not busy: nothing
        // arrives on any tag's path (the traffic comes by no path).
        let t0 = m.now;
        if busy {
            for i in 0..20u8 {
                for _ in 0..=i {
                    l.ev(
                        &mut m,
                        Input::Packet {
                            peer: PEER,
                            session: S,
                            lane: 0,
                            via: from(i),
                            len: 100,
                            what: Carried::Ip,
                        },
                        &none,
                    );
                }
            }
        } else {
            l.traffic(&mut m, &none);
        }
        l.run(&mut m, t0 + 10_000, &none);
        let reps = reports(&l.log);
        let in_10s: Vec<u64> = reps.iter().map(|r| r.0).filter(|t| *t >= t0).collect();
        assert!(
            in_10s.len() >= 20 && in_10s.windows(2).all(|w| w[1] - w[0] == 500),
            "twice a second: {in_10s:?}"
        );
        let (_, rep) = reps
            .iter()
            .find(|(t, _)| *t >= t0 + 500 && *t < t0 + 1_000)
            .expect("a report half a second on");
        let mut got: Vec<u8> = rep.records.iter().map(|r| r.tag[0]).collect();
        got.sort_unstable();
        let want: Vec<u8> = if busy {
            (5..=20).collect()
        } else {
            (1..=16).collect()
        };
        assert_eq!(got, want, "busy {busy}");
    }
}

/// A machine with two host paths, A at `them()` (10 ms) in use and B (40 ms), both
/// Validated with their tags known to the peer; returns it and A's tag.
fn two_paths() -> (M, Live, [u8; 4]) {
    let mut m = M::new(Config {
        max_size: 1232,
        ..Config::default()
    });
    m.ev(Input::Locals(&[local(1, 0, me())]));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    let mut l = Live::new();
    l.traffic(&mut m, &loss_ans);
    let acts = m.cand(PEER, S, 1, &[host(0, them()), host(0, a4(4))]);
    l.take(m.now, acts, &loss_ans);
    l.run_traffic(&mut m, 10_000, &loss_ans);
    assert_eq!(primary(&mut m), direct(them()));
    let tag = m.view(&PEER, direct(them())).unwrap().tag.unwrap();
    (m, l, tag)
}

fn loss_ans(r: &Req) -> Option<(u64, Addr)> {
    if r.via == direct(them()) {
        Some((10, me()))
    } else if r.via == direct(a4(4)) {
        Some((40, me()))
    } else {
        None
    }
}

fn report_for(m: &mut M, l: &mut Live, tag: [u8; 4], rx: u64) {
    let body = Report {
        records: vec![ReportRecord {
            tag,
            rx_packets: rx,
            rx_bytes: rx * 100,
            rx_rate: 0,
        }],
        lanes: Vec::new(),
    }
    .to_bytes()
    .unwrap();
    let acts = m.ev(Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_REPORT,
        body: &body,
    });
    l.take(m.now, acts, &loss_ans);
}

/// Reports `rx0` for A, sends `sent` IP packets, and `window` ms after the first report
/// reports `rx0 + rx`.
fn loss_case(sent: u64, rx: u64, window: u64) -> (M, Live) {
    let (mut m, mut l, tag) = two_paths();
    let t0 = m.now;
    report_for(&mut m, &mut l, tag, 1_000);
    let t = t0 + 1;
    l.run(&mut m, t, &loss_ans);
    for _ in 0..sent {
        assert_eq!(primary(&mut m), direct(them()));
    }
    l.run(&mut m, t0 + window, &loss_ans);
    report_for(&mut m, &mut l, tag, 1_000 + rx);
    (m, l)
}

/// §5 L146: reports over 3 seconds that account for fewer than half of at least 20
/// packets sent rank the path below every other Validated path for 60 seconds. Exactly
/// half is not fewer; 19 sent is not 20; 2,999 ms is not 3 seconds. Bites: any of the
/// three bounds moved, or the 60 seconds changed.
#[test]
fn s5_a_path_that_loses_most_is_ranked_last_for_a_minute() {
    for (sent, rx, window, demoted) in [
        (20, 9, 3_000, true),
        (20, 10, 3_000, false),
        (19, 0, 3_000, false),
        (20, 9, 2_999, false),
    ] {
        let (mut m, _) = loss_case(sent, rx, window);
        let v = m.view(&PEER, direct(them())).unwrap();
        assert_eq!(
            v.demoted, demoted,
            "{sent} sent, {rx} reported, {window} ms"
        );
        if demoted {
            assert_eq!(primary(&mut m), direct(a4(4)), "ranked below B at once");
            let t = m.now;
            m.now = t + 59_999;
            assert!(m.view(&PEER, direct(them())).unwrap().demoted);
            m.now = t + 60_000;
            assert!(!m.view(&PEER, direct(them())).unwrap().demoted);
        }
    }
}

/// §7.3 L251: a path whose loss over 5 seconds is above 2 %, with at least 20 packets
/// sent, is treated as 50 ms slower. A (10 ms) at 3 % loss is 60 ms against B's 40, and
/// B is taken after §5's 3 seconds; at 2 % it is not. Bites: the 2 % made inclusive, the
/// penalty dropped or changed below 31 ms.
#[test]
fn s7_3_two_per_cent_loss_is_fifty_ms_slower() {
    for (rx, slow) in [(97, true), (98, false)] {
        let (mut m, mut l) = loss_case(100, rx, 5_000);
        assert!(!m.view(&PEER, direct(them())).unwrap().demoted);
        let t = m.now;
        assert_eq!(primary(&mut m), direct(them()));
        l.run(&mut m, t + 2_999, &loss_ans);
        assert_eq!(primary(&mut m), direct(them()));
        l.run(&mut m, t + 3_000, &loss_ans);
        let got = primary(&mut m);
        assert_eq!(got == direct(a4(4)), slow, "{rx} of 100 reported");
    }
}

/// §8 L263 and L271: a size is tried 3 times, 1 second apart; with none answered it is
/// not tried again on the path for 10 minutes, and probing upward stops there. 1408 not
/// confirmed on a direct path sets K5P's `small_path` mark for the address, and its
/// confirmation clears it; the next size is tried as soon as one is confirmed. All the
/// while the path stays Validated (§4 L135: only a smallest request makes a path
/// Suspect). Bites: another number of tries or gap, another block, probing past the
/// failed size, the mark missed or not cleared, or a larger request making it Suspect.
#[test]
fn s8_a_size_tried_three_times_then_not_for_ten_minutes() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    let big_on = Cell::new(false);
    let ans = |r: &Req| {
        (r.via == direct(them()) && (r.len + 32 <= 1232 || big_on.get())).then_some((1, me()))
    };
    let mut l = Live::new();
    l.traffic(&mut m, &ans);
    let acts = m.cand(PEER, S, 1, &[host(0, them())]);
    l.take(m.now, acts, &ans);
    let path = direct(them());
    let mut t = 0;
    while t < 700_000 {
        t += 1_000;
        l.run_traffic(&mut m, t, &ans);
        assert_eq!(state(&m, path), Some(State::Validated), "at {t}");
    }
    let tries: Vec<u64> = l
        .sent_on(path, 0, m.now)
        .into_iter()
        .filter(|(_, len)| *len + 32 == 1408)
        .map(|(t, _)| t)
        .collect();
    assert_eq!(tries.len(), 6, "{tries:?}");
    let t1 = tries[0];
    let first = [t1, t1 + 1_000, t1 + 2_000];
    assert_eq!(&tries[..3], &first[..]);
    let marks: Vec<(u64, bool)> = l
        .log
        .iter()
        .filter_map(|(t, a)| match a {
            Action::SmallPath { addr, small, .. } if *addr == them() => Some((*t, *small)),
            _ => None,
        })
        .collect();
    assert_eq!(
        marks,
        vec![(t1 + 3_000, true)],
        "set once, when the third fails"
    );
    let t2 = tries[3];
    // Not before 10 minutes; then at the path's next tick (its probes are a second apart).
    let unblocked = t1 + 3_000 + 600_000;
    assert!(
        (unblocked..unblocked + 1_100).contains(&t2),
        "not before 10 minutes: {t2} {unblocked}"
    );
    assert_eq!(&tries[3..], &[t2, t2 + 1_000, t2 + 2_000]);
    assert!(
        l.sent_on(path, 0, m.now)
            .iter()
            .all(|(_, len)| *len + 32 <= 1408),
        "probing upward stops at the size that failed"
    );
    // Now 1408 passes: the mark is cleared, and 1440 is tried at once.
    big_on.set(true);
    let from = m.now;
    l.run_traffic(&mut m, from + 700_000, &ans);
    let confirmed = l
        .sent_on(path, from, m.now)
        .into_iter()
        .find(|(_, len)| *len + 32 == 1408)
        .expect("tried again")
        .0
        + 1;
    assert!(l.log.iter().any(|(t, a)| *t == confirmed
        && matches!(a, Action::SmallPath { addr, small: false, .. } if *addr == them())));
    assert!(
        l.sent_on(path, confirmed, confirmed + 1)
            .iter()
            .any(|(_, len)| *len + 32 == 1440),
        "the next size at once"
    );
    assert_eq!(m.view(&PEER, path).unwrap().size, 1472);
}

/// §4 L131 and L136: when `admit(peer)` becomes no, every path of the peer is erased and
/// nothing may be sent; when it is yes again the roster's and the relayed paths come
/// back, and a candidate's path only with a list. Bites: a path kept through a no, or
/// the roster's or relayed paths not brought back.
#[test]
fn s4_admit_no_erases_and_yes_brings_back_what_the_roster_and_hubs_give() {
    let hub_at = Addr::v4([198, 18, 0, 9], 7000);
    let mut m = M::member();
    m.peer(HUB, true, &[hub_at]);
    m.up(HUB, 0x20, SessionKind::Normal, 1);
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1422,
    });
    let ans = |r: &Req| {
        Some((
            1,
            if r.via == Via::Relayed(RelayId(5)) {
                Addr::ZERO
            } else {
                me()
            },
        ))
    };
    let mut l = Live::new();
    l.traffic(&mut m, &ans);
    let acts = m.cand(PEER, S, 1, &[host(0, them())]);
    l.take(m.now, acts, &ans);
    l.run_traffic(&mut m, 5_000, &ans);
    assert_eq!(m.pm.paths(&PEER, m.now).len(), 2);
    assert_eq!(m.pm.paths(&HUB, m.now).len(), 1);
    for p in [PEER, HUB] {
        m.ev(Input::Admit {
            peer: p,
            yes: false,
        });
        assert!(m.pm.paths(&p, m.now).is_empty(), "every path erased");
    }
    let mut out = Vec::new();
    assert!(
        m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut out)
            .is_err()
    );
    l.run_traffic(&mut m, 20_000, &ans);
    assert!(m.pm.paths(&PEER, m.now).is_empty());
    for p in [PEER, HUB] {
        m.ev(Input::Admit { peer: p, yes: true });
    }
    let vias = |m: &M, p: &PeerId| -> Vec<Via> {
        m.pm.paths(p, m.now).into_iter().map(|v| v.via).collect()
    };
    assert_eq!(vias(&m, &PEER), vec![Via::Relayed(RelayId(5))]);
    assert_eq!(vias(&m, &HUB), vec![direct(hub_at)]);
    let acts = m.cand(PEER, S, 2, &[host(0, them())]);
    l.take(m.now, acts, &ans);
    assert!(vias(&m, &PEER).contains(&direct(them())), "with a list");
}

/// §1 L42: the pair table's state carries over a new handshake while a normal session
/// with the peer exists, and is erased with the last one, except the hint. Bites: a
/// table erased with each session, or kept after the last, or the hint erased with it.
#[test]
fn s1_the_pair_table_outlives_a_handshake_and_goes_with_the_last_session() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    let ans = |r: &Req| (r.via == direct(them())).then_some((7, me()));
    let mut l = Live::new();
    l.traffic(&mut m, &ans);
    let acts = m.cand(PEER, S, 1, &[host(0, them())]);
    l.take(m.now, acts, &ans);
    l.run_traffic(&mut m, 5_000, &ans);
    let v = m.view(&PEER, direct(them())).unwrap();
    assert_eq!(v.state, State::Validated);
    assert!(m.pm.hint(&PEER, m.now).is_some());
    const S2: u32 = 0x11;
    l.ev(
        &mut m,
        Input::SessionUp {
            peer: PEER,
            session: S2,
            kind: SessionKind::Normal,
            lanes: 1,
        },
        &ans,
    );
    l.ev(
        &mut m,
        Input::SessionDown {
            peer: PEER,
            session: S,
        },
        &ans,
    );
    let w = m
        .view(&PEER, direct(them()))
        .expect("kept over the handshake");
    assert_eq!(
        (w.id, w.state, w.tag, w.srtt_ms),
        (v.id, v.state, v.tag, v.srtt_ms)
    );
    let from = l.log.len();
    let t = m.now + 6_000;
    l.run(&mut m, t, &ans);
    let sessions: Vec<u32> = requests(
        &l.log[from..]
            .iter()
            .map(|(_, a)| a.clone())
            .collect::<Vec<_>>(),
    )
    .into_iter()
    .filter(|r| r.via == direct(them()))
    .map(|r| r.session)
    .collect();
    assert!(
        !sessions.is_empty() && sessions.iter().all(|s| *s == S2),
        "sealed under the new session: {sessions:?}"
    );
    let acts = m.ev(Input::SessionDown {
        peer: PEER,
        session: S2,
    });
    assert!(
        m.view(&PEER, direct(them())).is_none(),
        "erased with the last"
    );
    assert!(
        !acts.iter().any(|a| matches!(a, Action::EraseHint { .. })),
        "{acts:?}"
    );
    assert_eq!(m.pm.hint(&PEER, m.now).map(|h| h.0.addr), Some(them()));
}

/// §7.1 L195: host candidates are the interface addresses with each lane's port, less
/// loopback, link-local (IPv4 and IPv6), the tunnel's own addresses, and the addresses of
/// other tunnels and point-to-point interfaces; and only lanes the session has. Bites:
/// any of those listed.
#[test]
fn s7_1_what_a_machine_lists_as_host_candidates() {
    let mut m = M::new(Config {
        tunnel: vec![Prefix::v4([100, 96, 0, 0], 12)],
        ..Config::default()
    });
    let v6 = Addr::v6([0x20, 0x01, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 5000);
    let mut ll6 = [0u8; 16];
    ll6[0] = 0xfe;
    ll6[1] = 0x80;
    ll6[15] = 1;
    let kinded = |id: u16, addr: Addr, kind: IfaceKind| Local {
        kind,
        ..local(id, 0, addr)
    };
    let locals = [
        local(1, 0, me()),
        local(2, 0, Addr::v4([127, 0, 0, 1], 5000)),
        local(3, 0, Addr::v4([169, 254, 1, 1], 5000)),
        local(4, 0, Addr::v4([100, 100, 0, 1], 5000)),
        kinded(5, Addr::v4([198, 18, 5, 1], 5000), IfaceKind::Tunnel),
        kinded(6, Addr::v4([198, 18, 6, 1], 5000), IfaceKind::PointToPoint),
        kinded(7, Addr::v4([127, 0, 0, 2], 5000), IfaceKind::Loopback),
        local(8, 0, Addr::v6(ll6, 5000)),
        local(9, 0, v6),
        local(10, 1, Addr::v4([198, 18, 0, 21], 5001)),
    ];
    m.ev(Input::Locals(&locals));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    assert_eq!(
        m.pm.wanted_list(&PEER, Table::Pair),
        Some(vec![host(0, me()), host(0, v6)])
    );
}

/// §7.1 L210: a `CAND` on a normal session that is not the newest is acknowledged and
/// otherwise ignored, whatever its `gen`. Bites: a list taken from an older session.
#[test]
fn s7_1_a_cand_on_an_older_session_is_acknowledged_and_ignored() {
    let mut m = M::member();
    const S2: u32 = 0x11;
    m.up(PEER, S, SessionKind::Normal, 1);
    m.up(PEER, S2, SessionKind::Normal, 1);
    m.cand(PEER, S2, 1, &[host(0, them())]);
    let c = m.pm.counters().cand_stale;
    let acts = m.cand(PEER, S, 9, &[host(0, a4(4))]);
    let acks: Vec<_> = controls(&acts)
        .into_iter()
        .filter(|c| c.1 == wire::CTYPE_CAND_ACK)
        .collect();
    assert_eq!(
        acks,
        vec![(S, wire::CTYPE_CAND_ACK, wire::cand_ack(9).to_vec())]
    );
    assert_eq!(m.pm.counters().cand_stale, c + 1);
    assert_eq!(
        m.pm.list_in_force(&PEER, Table::Pair),
        Some(vec![host(0, them())])
    );
    assert!(m.view(&PEER, direct(a4(4))).is_none());
}

/// §7.1 L216: paths are made host candidates first, 20 ms apart. A list that gives a
/// reflexive record first: its path is made after the two host ones, 40 ms after the
/// first. Bites: the list's order, or no stagger, or another.
#[test]
fn s7_1_paths_are_made_host_first_twenty_ms_apart() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    let none = |_: &Req| None;
    let mut l = Live::new();
    l.traffic(&mut m, &none);
    let x = Addr::v4([198, 18, 0, 3], 40_000);
    let t0 = m.now;
    let acts = m.cand(
        PEER,
        S,
        1,
        &[reflexive(0, x), host(0, them()), host(0, a4(4))],
    );
    l.take(m.now, acts, &none);
    l.run(&mut m, t0 + 100, &none);
    let first = |via| l.sent_on(via, t0, t0 + 100).first().map(|x| x.0);
    assert_eq!(
        (
            first(direct(them())),
            first(direct(a4(4))),
            first(direct(x))
        ),
        (Some(t0), Some(t0 + 20), Some(t0 + 40))
    );
}

/// §2 L87 to L89: a request's padding is not read (non-zero padding is answered); a
/// response that fails the address check leaves its request outstanding, so the right
/// response to it, within its 3 seconds, validates. Bites: padding checked, or a failed
/// response retiring its request.
#[test]
fn s2_padding_unread_and_a_failed_check_leaves_the_request() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let acts = m.cand(PEER, S, 1, &[host(0, them())]);
    let r = requests(&acts)[0];
    let c = m.pm.counters();
    m.now += 5;
    m.answer(&r, Addr::v4([198, 18, 9, 9], 5000));
    assert_eq!(m.pm.counters().response_address, c.response_address + 1);
    assert_eq!(state(&m, direct(them())), Some(State::Probing));
    m.now += 5;
    m.answer(&r, me());
    assert_eq!(state(&m, direct(them())), Some(State::Validated));
    let mut pt = Probe::Request {
        token: [5; 8],
        tag: [0; 4],
        len: 64,
    }
    .to_vec();
    for b in &mut pt[16..] {
        *b = 0xAA;
    }
    let acts = m.ev(Input::Probe {
        peer: PEER,
        session: S,
        lane: 0,
        via: direct(them()),
        len: 96,
        plaintext: &pt,
    });
    assert_eq!(responses(&acts), vec![(direct(them()), them(), 96)]);
}

/// §3 L104: probing runs only while the session has traffic, or has a control frame
/// waiting and no Validated path; and it stops when the path's candidate leaves the list.
/// A quiet session whose own list waits (no path yet) probes both candidates; once one
/// answers and the list has gone, the other is probed no more until traffic starts; a
/// list without it erases it, and nothing more goes there. Bites: probing on a quiet
/// session, a waiting frame that starts nothing, or a withdrawn Probing path still
/// probed.
#[test]
fn s3_probing_waits_for_traffic_or_a_waiting_frame() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    let b = direct(a4(4));
    // The first address answers after 700 ms: until then the list waits.
    let ans = |r: &Req| (r.via == direct(them())).then_some((700, me()));
    let mut l = Live::new();
    let acts = m.cand(PEER, S, 1, &[host(0, them()), host(0, a4(4))]);
    l.take(m.now, acts, &ans);
    l.run(&mut m, 1_000, &ans);
    assert_eq!(state(&m, direct(them())), Some(State::Validated));
    assert!(
        !l.sent_on(b, 0, 1_000).is_empty(),
        "the list waited: probing ran"
    );
    l.run(&mut m, 120_000, &ans);
    assert_eq!(state(&m, b), Some(State::Probing));
    assert!(
        l.sent_on(b, 1_000, 120_000).is_empty(),
        "no traffic, nothing waits"
    );
    l.traffic(&mut m, &ans);
    l.run(&mut m, 125_000, &ans);
    assert!(!l.sent_on(b, 120_000, 125_000).is_empty(), "traffic");
    // Something authenticates from its address while it is Probing (so it is not merely
    // a kept path silent for 30 seconds), and then the list drops it.
    l.ev(
        &mut m,
        Input::Packet {
            peer: PEER,
            session: S,
            lane: 0,
            via: b,
            len: 80,
            what: Carried::Control,
        },
        &ans,
    );
    assert_eq!(state(&m, b), Some(State::Probing));
    let acts = m.cand(PEER, S, 2, &[host(0, them())]);
    let t = m.now;
    l.take(t, acts, &ans);
    assert!(m.view(&PEER, b).is_none(), "erased");
    l.run_traffic(&mut m, 200_000, &ans);
    assert!(l.sent_on(b, t, 200_000).is_empty());
}

/// §3 L106: paths to a hub's roster address are outside the budget per IP: twelve hubs
/// at one IP address are each probed as one alone is, more than the 64 the budget would
/// allow. Bites: roster paths counted in the budget.
#[test]
fn s3_a_hubs_roster_paths_are_outside_the_budget() {
    let count = |hubs: u16| -> usize {
        let mut m = M::member();
        let none = |_: &Req| None;
        let mut l = Live::new();
        for i in 0..hubs {
            let mut id = HUB;
            id[0] = 0x80 + i as u8;
            m.peer(id, true, &[Addr::v4([198, 18, 0, 9], 7000 + i)]);
            let acts = m.up(id, 0x100 + u32::from(i), SessionKind::Normal, 1);
            l.take(m.now, acts, &none);
        }
        l.run(&mut m, 59_999, &none);
        requests(&l.log.iter().map(|(_, a)| a.clone()).collect::<Vec<_>>())
            .iter()
            .filter(|r| matches!(r.via, Via::Direct { remote, .. } if remote.ip == Addr::v4([198, 18, 0, 9], 0).ip))
            .count()
    };
    let one = count(1);
    let twelve = count(12);
    assert_eq!(twelve, 12 * one, "one alone: {one}");
    assert!(twelve > 64, "{twelve}");
}

/// §9 L277: when a local address appears, a path is made from it to every record of
/// each peer's list in force and to each hub's roster address; when one goes, every
/// path from it is erased. Bites: records or roster paths missed, or a path kept from a
/// gone address.
#[test]
fn s9_a_new_address_makes_paths_to_every_record_and_hub() {
    let hub_at = Addr::v4([198, 18, 0, 9], 7000);
    let mut m = M::member();
    m.peer(HUB, true, &[hub_at]);
    m.up(HUB, 0x20, SessionKind::Normal, 1);
    m.up(PEER, S, SessionKind::Normal, 1);
    m.cand(PEER, S, 1, &[host(0, them()), host(0, a4(4))]);
    let l1 = local(2, 0, a4(11));
    m.ev(Input::Locals(&[local(1, 0, me()), l1]));
    let from = |p: &PeerId, l: LocalId| -> Vec<Addr> {
        m.pm.paths(p, m.now)
            .into_iter()
            .filter_map(|v| match v.via {
                Via::Direct { local, remote } if local == l => Some(remote),
                _ => None,
            })
            .collect()
    };
    let mut got = from(&PEER, LocalId(2));
    got.sort();
    let mut want = vec![them(), a4(4)];
    want.sort();
    assert_eq!(got, want);
    assert_eq!(from(&HUB, LocalId(2)), vec![hub_at]);
    m.ev(Input::Locals(&[l1]));
    let from = |p: &PeerId| -> Vec<LocalId> {
        m.pm.paths(p, m.now)
            .into_iter()
            .filter_map(|v| match v.via {
                Via::Direct { local, .. } => Some(local),
                _ => None,
            })
            .collect()
    };
    assert!(from(&PEER).iter().all(|l| *l == LocalId(2)));
    assert!(from(&HUB).iter().all(|l| *l == LocalId(2)));
    assert!(!from(&PEER).is_empty());
}

/// §9 L281: the hint is written when its path becomes Validated, and again when it stops
/// being so; its age counts from that last moment. Whether "stops being Validated" is the
/// step to Suspect or to Probing is left open: this asserts only a second write between
/// the two. Bites: a hint whose age runs from its first validation.
#[test]
fn s9_the_hint_is_written_when_validated_and_when_that_ends() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    let on = Cell::new(true);
    let ans = |r: &Req| (r.via == direct(them()) && on.get()).then_some((3, me()));
    let mut l = Live::new();
    l.traffic(&mut m, &ans);
    let acts = m.cand(PEER, S, 1, &[host(0, them())]);
    l.take(m.now, acts, &ans);
    let tv = l.until(&mut m, 5_000, &ans, |m| {
        state(m, direct(them())) == Some(State::Validated)
    });
    let writes = |l: &Live| -> Vec<u64> {
        l.log
            .iter()
            .filter(|(_, a)| {
                matches!(a, Action::WriteHint { hint, .. } if hint.addr == them()
                    && hint.kind == wire::CandKind::Host)
            })
            .map(|(t, _)| *t)
            .collect()
    };
    assert_eq!(writes(&l), vec![tv]);
    l.run_traffic(&mut m, tv + 20_000, &ans);
    on.set(false);
    let ts = l.until(&mut m, 20_000, &ans, |m| {
        state(m, direct(them())) == Some(State::Suspect)
    });
    let tp = l.until(&mut m, 20_000, &ans, |m| {
        state(m, direct(them())) == Some(State::Probing)
    });
    let w = writes(&l);
    assert_eq!(w.len(), 2, "{w:?}");
    assert_eq!(w[0], tv);
    assert!((ts..=tp).contains(&w[1]), "{w:?} {ts} {tp}");
    l.run(&mut m, tp + 7_000, &ans);
    assert_eq!(
        m.pm.hint(&PEER, m.now).map(|h| h.1),
        Some(m.now - w[1]),
        "its age from the last write"
    );
}

/// §7.1 L203: a machine sends its `CAND` once the session is Established, and again
/// whenever its list changes, at most once every 5 seconds. Its address changes 1 second
/// after the first list and again 6 seconds after: the second list goes at 5 seconds, not
/// at 1, and the third at 10. Bites: a changed list sent at once, or the 5 seconds
/// changed.
#[test]
fn s7_1_a_changed_list_goes_at_most_once_every_five_seconds() {
    let mut m = M::member();
    let relay = Via::Relayed(RelayId(5));
    let ans = |r: &Req| (r.via == relay).then_some((1, Addr::ZERO));
    let mut l = Live::new();
    l.ev(
        &mut m,
        Input::RelayUp {
            peer: PEER,
            relay: RelayId(5),
            hub: HUB,
            lane: 0,
            size: 1422,
        },
        &ans,
    );
    l.ev(
        &mut m,
        Input::SessionUp {
            peer: PEER,
            session: S,
            kind: SessionKind::Normal,
            lanes: 1,
        },
        &ans,
    );
    l.run(&mut m, 2_000, &ans);
    let lists = |l: &Live| -> Vec<(u64, u32)> {
        l.log
            .iter()
            .filter_map(|(t, a)| match a {
                Action::SendControl { ctype, body, .. } if *ctype == wire::CTYPE_CAND => {
                    Some((*t, wire::Cand::parse(body).expect("a list").generation))
                }
                _ => None,
            })
            .collect()
    };
    let first = lists(&l);
    let ta = first.first().expect("a list once Established").0;
    assert_eq!(first[0].1, 1);
    l.run(&mut m, ta + 1_000, &ans);
    l.ev(
        &mut m,
        Input::Locals(&[local(1, 0, me()), local(2, 0, a4(11))]),
        &ans,
    );
    l.run(&mut m, ta + 6_000, &ans);
    l.ev(&mut m, Input::Locals(&[local(1, 0, me())]), &ans);
    l.run(&mut m, ta + 12_000, &ans);
    let news: Vec<(u64, u32)> = {
        let mut seen = std::collections::BTreeSet::new();
        lists(&l)
            .into_iter()
            .filter(|(_, g)| seen.insert(*g))
            .collect()
    };
    assert_eq!(
        news,
        vec![(ta, 1), (ta + 5_000, 2), (ta + 10_000, 3)],
        "{:?}",
        lists(&l)
    );
}

/// §7.1 L214 and L215: a record is skipped if its address is unspecified, loopback,
/// broadcast, in `0.0.0.0/8` or in `240.0.0.0/4`; a private record off the receiver's
/// own prefixes is skipped, unless a reflexive record in the same list has the
/// receiver's hub-reported IP address (the peer says the two are behind one NAT). Bites:
/// any of those ranges taken, or the same-NAT condition ignored either way.
#[test]
fn s7_1_reserved_records_and_the_same_nat_claim() {
    let hub_at = Addr::v4([198, 18, 0, 9], 7000);
    let public = Addr::v4([198, 19, 0, 1], 6000);
    let mut m = M::member();
    m.peer(HUB, true, &[hub_at]);
    m.up(HUB, 0x20, SessionKind::Normal, 1);
    let ans = move |r: &Req| (r.peer == HUB).then_some((1, public));
    let mut l = Live::new();
    l.run(&mut m, 2_000, &ans);
    assert_eq!(m.pm.hub_reported(L0), Some(public), "one hub's report");
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let c = m.pm.counters().records_skipped;
    let bad = [
        host(0, Addr::v4([0, 0, 0, 0], 5000)),
        host(0, Addr::v6([0; 16], 5000)),
        host(0, Addr::v4([127, 0, 0, 1], 5000)),
        host(0, Addr::v4([255, 255, 255, 255], 5000)),
        host(0, Addr::v4([0, 1, 2, 3], 5000)),
        host(0, Addr::v4([240, 0, 0, 1], 5000)),
        host(0, Addr::v4([10, 1, 2, 3], 5000)),
    ];
    m.cand(PEER, S, 1, &bad);
    assert_eq!(m.pm.counters().records_skipped, c + 7);
    assert!(m.pm.paths(&PEER, m.now).is_empty());
    // The same private record beside a reflexive one at the receiver's own public IP.
    m.now += 5_000;
    let same_nat = Addr {
        port: 6001,
        ..public
    };
    let private = Addr::v4([10, 1, 2, 3], 5000);
    m.cand(PEER, S, 2, &[reflexive(0, same_nat), host(0, private)]);
    assert!(m.view(&PEER, direct(private)).is_some(), "the peer's word");
    assert!(m.view(&PEER, direct(same_nat)).is_some());
}

/// §1 L45: a hub answers probes, takes lists and validates, and sends no candidate list
/// of its own and no reports. A hub with a member's normal session, its path Validated:
/// in a minute it sends that member `CAND_ACK`s and nothing else of this file's frames.
/// Bites: a hub that lists or reports.
#[test]
fn s1_a_hub_sends_no_list_and_no_report() {
    let mut m = M::new(Config {
        hub: true,
        ..Config::default()
    });
    m.ev(Input::Locals(&[local(1, 0, me())]));
    m.peer(PEER, false, &[]);
    let ans = |r: &Req| (r.peer == PEER).then_some((1, me()));
    let mut l = Live::new();
    l.ev(
        &mut m,
        Input::SessionUp {
            peer: PEER,
            session: S,
            kind: SessionKind::Normal,
            lanes: 1,
        },
        &ans,
    );
    let acts = m.cand(PEER, S, 1, &[host(0, them())]);
    l.take(m.now, acts, &ans);
    for _ in 0..60 {
        let t = m.now + 1_000;
        l.run(&mut m, t, &ans);
        let pt = Probe::Request {
            token: [(t / 1_000) as u8; 8],
            tag: [7, 0, 0, 0],
            len: 48,
        }
        .to_vec();
        l.ev(
            &mut m,
            Input::Probe {
                peer: PEER,
                session: S,
                lane: 0,
                via: direct(them()),
                len: 80,
                plaintext: &pt,
            },
            &ans,
        );
    }
    assert_eq!(state(&m, direct(them())), Some(State::Validated));
    let kinds: Vec<u8> = l
        .log
        .iter()
        .filter_map(|(_, a)| match a {
            Action::SendControl { ctype, .. } => Some(*ctype),
            _ => None,
        })
        .collect();
    assert!(
        !kinds.is_empty() && kinds.iter().all(|k| *k == wire::CTYPE_CAND_ACK),
        "{kinds:?}"
    );
}

/// §6 L170: an IP packet handed over for the peer counts as sent even when no path can
/// carry it, and so starts the probing. A quiet pair whose only Validated path is relayed
/// with the relayed lease out: the listed address gets nothing for a minute; one packet
/// handed over (refused: nothing may carry it) and its probing starts. Bites: a refused
/// packet that makes no traffic.
#[test]
fn s6_a_packet_handed_over_with_no_path_starts_the_probing() {
    let mut m = M::member();
    let relay = Via::Relayed(RelayId(5));
    let ans = |r: &Req| (r.via == relay).then_some((1, Addr::ZERO));
    let mut l = Live::new();
    l.ev(
        &mut m,
        Input::Lease {
            peer: PEER,
            direct: true,
            relayed: false,
        },
        &ans,
    );
    l.ev(
        &mut m,
        Input::RelayUp {
            peer: PEER,
            relay: RelayId(5),
            hub: HUB,
            lane: 0,
            size: 1422,
        },
        &ans,
    );
    l.ev(
        &mut m,
        Input::SessionUp {
            peer: PEER,
            session: S,
            kind: SessionKind::Normal,
            lanes: 1,
        },
        &ans,
    );
    l.run(&mut m, 2_000, &ans);
    assert_eq!(state(&m, relay), Some(State::Validated));
    let acts = m.cand(PEER, S, 1, &[host(0, them())]);
    l.take(m.now, acts, &ans);
    l.run(&mut m, 62_000, &ans);
    assert!(l.sent_on(direct(them()), 2_000, 62_000).is_empty(), "quiet");
    let mut out = Vec::new();
    assert_eq!(
        m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut out),
        Err(Refused::NotValidated)
    );
    l.take(m.now, out, &ans);
    l.run(&mut m, 63_000, &ans);
    assert!(!l.sent_on(direct(them()), 62_000, 63_000).is_empty());
}

/// §5 L148: a lane above the newest session's `lanes_agreed` is not used or probed. A
/// pair of two lanes with a path on each; the next session agrees one lane: lane 1's path
/// gets no request for a minute of traffic. Bites: a lane above the count probed.
#[test]
fn s5_a_lane_above_lanes_agreed_is_not_probed() {
    let mut m = M::new(Config::default());
    let l1 = Addr::v4([198, 18, 0, 1], 5001);
    let them1 = Addr::v4([198, 18, 0, 2], 5001);
    m.ev(Input::Locals(&[local(1, 0, me()), local(2, 1, l1)]));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 2);
    let none = |_: &Req| None;
    let mut l = Live::new();
    l.traffic(&mut m, &none);
    let acts = m.cand(PEER, S, 1, &[host(0, them()), host(1, them1)]);
    l.take(m.now, acts, &none);
    let lane1 = Via::Direct {
        local: LocalId(2),
        remote: them1,
    };
    l.run_traffic(&mut m, 2_000, &none);
    assert!(!l.sent_on(lane1, 0, 2_000).is_empty(), "two lanes: probed");
    const S2: u32 = 0x11;
    l.ev(
        &mut m,
        Input::SessionUp {
            peer: PEER,
            session: S2,
            kind: SessionKind::Normal,
            lanes: 1,
        },
        &none,
    );
    l.ev(
        &mut m,
        Input::SessionDown {
            peer: PEER,
            session: S,
        },
        &none,
    );
    let t = m.now;
    l.run_traffic(&mut m, t + 60_000, &none);
    assert!(
        l.sent_on(lane1, t, m.now).is_empty(),
        "lane 1 above the count"
    );
    assert!(
        !l.sent_on(direct(them()), t, m.now).is_empty(),
        "lane 0 still"
    );
}

/// §6 L173: a control-only session with a hub (a machine whose lease is out) is kept open
/// as a normal one is: its path to the hub, in that session's limited table, gets a
/// keepalive every 25 seconds. Bites: a hub session kept open only when it is normal.
#[test]
fn s6_a_control_only_session_with_a_hub_is_kept_open() {
    let hub_at = Addr::v4([198, 18, 0, 9], 7000);
    let natted = Addr::v4([198, 18, 0, 50], 6000);
    let mut m = M::member();
    m.peer(HUB, true, &[hub_at]);
    m.up(HUB, 0x20, SessionKind::ControlOnly, 1);
    let ans = move |r: &Req| (r.peer == HUB).then_some((1, natted));
    let mut l = Live::new();
    l.run(&mut m, 5_000, &ans);
    // (The pair table has its roster path too, in Probing: no normal session seals for it.)
    let v = m.pm.paths(&HUB, m.now);
    assert_eq!(
        v.iter()
            .filter(|v| v.table != Table::Pair)
            .map(|v| (v.table, v.via, v.state))
            .collect::<Vec<_>>(),
        vec![(Table::Limited(0x20), direct(hub_at), State::Validated)]
    );
    l.run(&mut m, 130_000, &ans);
    let got: Vec<u64> = l
        .sent_on(direct(hub_at), 5_000, 130_000)
        .into_iter()
        .map(|x| x.0)
        .collect();
    assert!(
        got.len() >= 4 && got.windows(2).all(|w| w[1] - w[0] == 25_000),
        "{got:?}"
    );
}

/// §4 L123: a relayed path is erased when it is closed, from the pair table and from each
/// limited table it is in. Bites: a closed relayed path kept (and probed) in either.
#[test]
fn s4_a_closed_relayed_path_is_erased_from_every_table() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.up(PEER, 0x30, SessionKind::Restricted, 1);
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1422,
    });
    let relayed = |m: &M| -> Vec<Table> {
        m.pm.paths(&PEER, m.now)
            .into_iter()
            .filter(|v| v.via == Via::Relayed(RelayId(5)))
            .map(|v| v.table)
            .collect()
    };
    assert_eq!(relayed(&m), vec![Table::Pair, Table::Limited(0x30)]);
    m.ev(Input::RelayDown {
        peer: PEER,
        relay: RelayId(5),
    });
    assert!(relayed(&m).is_empty());
    let acts = m.run(60_000);
    assert!(
        requests(&acts)
            .iter()
            .all(|r| r.via != Via::Relayed(RelayId(5)))
    );
}

/// §4 L135: only a request of the smallest size can make a path Suspect. A hub's path to
/// a member (a hub probes sizes upward on it, §6; nothing else is sent on it, and nothing
/// arrives on it to keep it alive): its 1408-byte requests go unanswered, its smallest
/// are answered, and it stays Validated throughout. Bites: a larger request that goes
/// unanswered making the path Suspect.
#[test]
fn s4_an_unanswered_size_probe_makes_no_path_suspect() {
    let mut m = M::new(Config {
        hub: true,
        ..Config::default()
    });
    m.ev(Input::Locals(&[local(1, 0, me())]));
    m.peer(PEER, false, &[]);
    let ans = |r: &Req| (r.peer == PEER && r.len + 32 <= 1232).then_some((1, me()));
    let mut l = Live::new();
    l.ev(
        &mut m,
        Input::SessionUp {
            peer: PEER,
            session: S,
            kind: SessionKind::Normal,
            lanes: 1,
        },
        &ans,
    );
    let acts = m.cand(PEER, S, 1, &[host(0, them())]);
    l.take(m.now, acts, &ans);
    let path = direct(them());
    // Stepped by hand: `Live::until` would hand the hub an IP packet, and with traffic
    // its path would be measured too, which keeps it alive.
    while state(&m, path) != Some(State::Validated) {
        assert!(m.now < 5_000, "validated");
        let t = m.now + 1;
        l.run(&mut m, t, &ans);
    }
    let from = m.now;
    // Every millisecond: a Suspect spell lasts as long as its request's answer takes.
    while m.now < from + 10_000 {
        let t = m.now + 1;
        l.run(&mut m, t, &ans);
        assert_eq!(state(&m, path), Some(State::Validated), "at {}", m.now);
    }
    let big = l
        .sent_on(path, from, m.now)
        .iter()
        .filter(|(_, len)| *len + 32 == 1408)
        .count();
    assert_eq!(big, 3, "three unanswered tries of 1408");
    let small = l
        .sent_on(path, from, m.now)
        .iter()
        .filter(|(_, len)| *len == wire::PROBE_MIN)
        .count();
    assert_eq!(small, 0, "nothing else to keep it alive");
}
