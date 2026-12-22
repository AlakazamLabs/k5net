//! `spec/k5p-paths-v1.md` §11: the negative vectors, each named by its id, on one path
//! manager driven by hand. The ones that need several machines, NATs or an attacker are
//! in `tests/world.rs`.

mod common;

use common::*;
use k5net_path::addr::{Addr, Prefix};
use k5net_path::timing::BUDGET_REQUESTS;
use k5net_path::wire::{self, LaneRecord, Probe, Record, Report, ReportRecord};
use k5net_path::*;

fn pub4(c: u8, d: u8, port: u16) -> Addr {
    Addr::v4([198, 18, c, d], port)
}

/// A member with a Validated direct path to PEER at `them()` and traffic.
fn validated() -> M {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.cand(PEER, S, 1, &[host(0, them())]);
    m.validate(PEER, S, them());
    assert_eq!(
        m.view(&PEER, direct(them())).unwrap().state,
        State::Validated
    );
    m
}

#[test]
fn pn1_an_unmatched_or_stale_response_validates_nothing() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let acts = m.cand(PEER, S, 1, &[host(0, them())]);
    let first = requests(&acts)[0];
    let c0 = m.pm.counters().response_unmatched;
    let mut bogus = first;
    bogus.token = [0xAB; 8];
    m.answer(&bogus, me());
    assert_eq!(m.pm.counters().response_unmatched, c0 + 1);
    assert_eq!(m.view(&PEER, direct(them())).unwrap().state, State::Probing);
    // The real token, 4 seconds old.
    m.run(4_000);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.answer(&first, me());
    assert_eq!(m.pm.counters().response_unmatched, c0 + 2);
    assert_eq!(m.view(&PEER, direct(them())).unwrap().state, State::Probing);
}

#[test]
fn pn2_malformed_probes_are_dropped_and_counted() {
    let mut m = validated();
    let mut kind3 = Probe::Request {
        token: [1; 8],
        tag: [0; 4],
        len: 48,
    }
    .to_vec();
    kind3[0] = 3;
    let mut reserved = kind3.clone();
    reserved[0] = 1;
    reserved[2] = 1;
    let short = vec![1u8; 32];
    let c0 = m.pm.counters().probe_malformed;
    for pt in [&kind3, &reserved, &short] {
        let acts = m.ev(Input::Probe {
            peer: PEER,
            session: S,
            lane: 0,
            via: direct(them()),
            len: pt.len() + 32,
            plaintext: pt,
        });
        assert!(responses(&acts).is_empty(), "no answer");
    }
    assert_eq!(m.pm.counters().probe_malformed, c0 + 3);
}

#[test]
fn pn3_packets_from_an_unlisted_address_create_nothing() {
    let mut m = validated();
    let x = pub4(7, 7, 9999);
    let mut answered = 0;
    let mut sent_to_x = 0;
    for i in 0..1_000u32 {
        m.now += 10;
        if i % 10 == 0 {
            // The peer's own packets keep its path alive meanwhile.
            m.ip_in(PEER, S, direct(them()));
        }
        let acts = m.ip_in(PEER, S, direct(x));
        sent_to_x += requests(&acts)
            .iter()
            .filter(|r| r.via == direct(x))
            .count();
        if i % 10 == 0 {
            let pt = Probe::Request {
                token: [i as u8; 8],
                tag: [0; 4],
                len: 48,
            }
            .to_vec();
            let acts = m.ev(Input::Probe {
                peer: PEER,
                session: S,
                lane: 0,
                via: direct(x),
                len: 80,
                plaintext: &pt,
            });
            let r = responses(&acts);
            assert_eq!(r.len(), 1, "each request answered");
            assert_eq!(r[0].0, direct(x));
            assert_eq!(r[0].1, x, "observed is where it came from");
            answered += 1;
        }
        // Data keeps going to the listed, validated path.
        let route =
            m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut Vec::new())
                .expect("a route");
        assert_eq!(route.primary.via, direct(them()));
    }
    assert_eq!(answered, 100);
    let acts = m.run(m.now + 120_000);
    sent_to_x += requests(&acts)
        .iter()
        .filter(|r| r.via == direct(x))
        .count();
    assert_eq!(sent_to_x, 0, "no request is ever sent to it");
    assert!(m.view(&PEER, direct(x)).is_none(), "no path to it");
}

#[test]
fn pn4_a_copied_conf_from_a_forged_address_proves_nothing() {
    // The responder: K5P's ACK goes where K5P says. The path manager is told only that
    // a session exists; there is no event that carries the CONF's source at all.
    let mut m = M::member();
    let acts = m.up(PEER, S, SessionKind::Normal, 1);
    assert!(requests(&acts).is_empty());
    assert!(m.pm.paths(&PEER, m.now).is_empty(), "no path to anything");
    assert_eq!(m.pm.hint(&PEER, m.now), None, "the hint is unchanged");
    let mut out = Vec::new();
    assert_eq!(
        m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut out),
        Err(Refused::NotValidated)
    );
    let acts = m.run(60_000);
    assert!(
        requests(&acts).is_empty() && out.is_empty(),
        "nothing sent anywhere"
    );
}

#[test]
fn pn6_a_bad_cand_is_refused_stale_or_skipped() {
    let mut m = M::new(Config {
        tunnel: vec![Prefix::v4([100, 96, 0, 0], 12)],
        ..Config::default()
    });
    m.ev(Input::Locals(&[local(1, 0, me())]));
    m.peer(PEER, false, &[]);
    let hub_addr = Addr::v4([198, 19, 0, 9], 7000);
    m.peer(HUB, true, &[hub_addr]);
    m.up(PEER, S, SessionKind::Normal, 2);
    // 33 records: refused.
    let mut body = wire::Cand {
        generation: 1,
        records: vec![host(0, them()); 32],
    }
    .to_bytes()
    .unwrap();
    body[4] = 33;
    body.extend([0u8; 20]);
    let c = m.pm.counters();
    let acts = m.ev(Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_CAND,
        body: &body,
    });
    assert_eq!(m.pm.counters().cand_refused, c.cand_refused + 1);
    assert!(controls(&acts).is_empty(), "not acknowledged");
    // The bad records: each skipped.
    let mut fe80 = [0u8; 16];
    fe80[0] = 0xfe;
    fe80[1] = 0x80;
    fe80[15] = 1;
    let bad = [
        host(9, them()),
        host(0, Addr { port: 0, ..them() }),
        host(0, Addr::v4([224, 0, 0, 5], 5000)),
        host(0, Addr::v4([169, 254, 169, 254], 80)),
        host(0, Addr::v6(fe80, 5000)),
        host(0, Addr::v4([100, 100, 1, 1], 5000)),
        host(0, me()),
        host(
            0,
            Addr {
                port: 9,
                ..hub_addr
            },
        ),
    ];
    let acts = m.cand(PEER, S, 2, &bad);
    let acks = controls(&acts);
    assert_eq!(acks, vec![(S, wire::CTYPE_CAND_ACK, vec![2, 0, 0, 0])]);
    assert_eq!(m.pm.counters().records_skipped, c.records_skipped + 8);
    assert!(m.pm.paths(&PEER, m.now).is_empty());
    // A generation already accepted: acknowledged and ignored.
    let acts = m.cand(PEER, S, 2, &[host(0, them())]);
    assert_eq!(
        controls(&acts),
        vec![(S, wire::CTYPE_CAND_ACK, vec![2, 0, 0, 0])]
    );
    assert_eq!(m.pm.counters().cand_stale, c.cand_stale + 1);
    assert!(m.pm.paths(&PEER, m.now).is_empty());
}

#[test]
fn pn7_a_private_address_off_the_receivers_lan_is_skipped() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let c = m.pm.counters().records_skipped;
    let acts = m.cand(PEER, S, 1, &[host(0, Addr::v4([192, 168, 1, 1], 53))]);
    assert_eq!(m.pm.counters().records_skipped, c + 1);
    let mut all = acts;
    all.extend(m.run(120_000));
    assert!(requests(&all).is_empty(), "nothing is sent to it");
    // On the receiver's own LAN it is a host candidate like any other.
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[local(
        1,
        0,
        Addr::v4([192, 168, 1, 5], 5000),
    )]));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let acts = m.cand(PEER, S, 1, &[host(0, Addr::v4([192, 168, 1, 1], 53))]);
    assert_eq!(requests(&acts).len(), 1);
}

/// PN8: three peers name 32 ports of a victim's IP, renewed every 5 seconds for 10
/// minutes; a fourth names one real address at that IP.
#[test]
fn pn8_the_budget_per_ip_is_shared_out_by_peer() {
    let victim = [198, 18, 66, 6];
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[local(1, 0, me())]));
    let peers: Vec<PeerId> = (0..4u8).map(|k| [0x40 + k; 16]).collect();
    for (k, p) in peers.iter().enumerate() {
        m.peer(*p, false, &[]);
        m.up(*p, 0x100 + k as u32, SessionKind::Normal, 8);
    }
    let mut sent: Vec<u64> = Vec::new();
    let mut fourth_at = None;
    let mut fourth_valid = None;
    let mut fourth_reqs = 0;
    let fourth_addr = Addr::v4(victim, 5555);
    let mut generation = 1;
    let mut t = 0u64;
    while t < 600_000 {
        let mut acts = Vec::new();
        for (k, p) in peers.iter().enumerate() {
            acts.extend(m.ip_in(*p, 0x100 + k as u32, Via::Relayed(RelayId(99))));
        }
        if t.is_multiple_of(5_000) {
            for (k, p) in peers.iter().take(3).enumerate() {
                let records: Vec<Record> = (0..32u16)
                    .map(|i| {
                        host(
                            (i % 8) as u8,
                            Addr::v4(victim, 1000 + generation as u16 * 32 + i),
                        )
                    })
                    .collect();
                acts.extend(m.cand(*p, 0x100 + k as u32, generation, &records));
            }
            generation += 1;
        }
        if t == 137_000 {
            acts.extend(m.cand(peers[3], 0x103, 1, &[host(0, fourth_addr)]));
            fourth_at = Some(m.now);
        }
        acts.extend(m.run(t + 100));
        for r in requests(&acts) {
            let Via::Direct { remote, .. } = r.via else {
                continue;
            };
            assert_eq!(remote.ip[12..], victim, "nothing else is probed");
            // The fourth peer's path, once Validated, is measured and sized like any
            // other: those requests are outside the budget (§3).
            if r.peer != peers[3] || fourth_valid.is_none() {
                assert_eq!(r.len, 48, "only the smallest");
                sent.push(m.now);
            }
            if remote == fourth_addr && r.peer == peers[3] && fourth_valid.is_none() {
                // Only the third request is answered: its first three go at once, from
                // the 8 kept for newcomers (paths d7 §3).
                fourth_reqs += 1;
                if fourth_reqs < 3 {
                    continue;
                }
                m.now += 20;
                m.answer(&r, me());
                if m.view(&peers[3], direct(fourth_addr)).unwrap().state == State::Validated {
                    fourth_valid = Some(m.now);
                }
            }
        }
        for a in &acts {
            assert!(
                matches!(
                    a,
                    Action::SendProbe { .. }
                        | Action::SendControl { .. }
                        | Action::WriteHint { .. }
                        | Action::Delivery { .. }
                        | Action::LaneRecord { .. }
                ),
                "{a:?}"
            );
        }
        t += 100;
        m.now = m.now.max(t);
    }
    // Requests to the IP in any 60 seconds (counted to the 100 ms step).
    for (i, s) in sent.iter().enumerate() {
        let n = sent[i..].iter().take_while(|x| **x < s + 60_000).count();
        assert!(n <= BUDGET_REQUESTS, "{n} requests in 60 s from {s}");
    }
    let (a, v) = (
        fourth_at.unwrap(),
        fourth_valid.expect("the fourth peer's path validated"),
    );
    assert!(v - a < 1_000, "validated {} ms after its list", v - a);
}

#[test]
fn pn9_lists_are_acted_on_once_every_five_seconds() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    let mut changes = Vec::new();
    let mut last = None;
    for k in 0..100u32 {
        m.now = k as u64 * 10;
        m.cand(
            PEER,
            S,
            k + 1,
            &[host(0, pub4(9, (k % 200) as u8 + 1, 5000))],
        );
        let l = m.pm.list_in_force(&PEER, Table::Pair);
        if l != last {
            changes.push(m.now);
            last = l;
        }
    }
    for t in (1_000..=12_000).step_by(100) {
        m.run(t);
        let l = m.pm.list_in_force(&PEER, Table::Pair);
        if l != last {
            changes.push(m.now);
            last = l;
        }
    }
    assert_eq!(
        changes,
        vec![0, 5_000],
        "the first at once, the latest 5 s later"
    );
    assert_eq!(last.unwrap()[0].addr, pub4(9, 100, 5000), "the latest one");
}

#[test]
fn pn10_a_report_with_an_unknown_tag_or_17_records() {
    let mut m = validated();
    let rec = ReportRecord {
        tag: [0xEE; 4],
        rx_packets: 5,
        rx_bytes: 500,
        rx_rate: 0,
    };
    let c = m.pm.counters();
    let body = Report {
        records: vec![rec],
        lanes: Vec::new(),
    }
    .to_bytes()
    .unwrap();
    m.ev(Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_REPORT,
        body: &body,
    });
    assert_eq!(m.pm.counters().report_unknown_tag, c.report_unknown_tag + 1);
    let mut body = Report {
        lanes: Vec::new(),
        records: vec![rec; 16],
    }
    .to_bytes()
    .unwrap();
    body[0] = 17;
    body.extend([0u8; 24]);
    m.ev(Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_REPORT,
        body: &body,
    });
    assert_eq!(m.pm.counters().report_refused, c.report_refused + 1);
}

fn pair_state(m: &M, peer: &PeerId) -> String {
    let pair: Vec<_> =
        m.pm.paths(peer, m.now)
            .into_iter()
            .filter(|v| v.table == Table::Pair)
            .map(|v| (v.id, v.via, v.state, v.tag))
            .collect();
    format!(
        "{pair:?} {:?} {:?} {:?}",
        m.pm.advertised(peer, Table::Pair),
        m.pm.wanted_list(peer, Table::Pair),
        m.pm.hint(peer, 0).map(|h| h.0)
    )
}

#[test]
fn pn11_a_restricted_session_made_with_only_the_x25519_key() {
    // At a hub, which takes lists on limited sessions: the paths go in that session's
    // table only, at most 4, lane 0.
    let mut h = M::new(Config {
        hub: true,
        ..Config::default()
    });
    h.ev(Input::Locals(&[local(1, 0, me())]));
    h.peer(PEER, false, &[]);
    h.up(PEER, S, SessionKind::Normal, 1);
    h.cand(PEER, S, 1, &[host(0, them())]);
    h.validate(PEER, S, them());
    let before = pair_state(&h, &PEER);
    let r = 0x77;
    h.up(PEER, r, SessionKind::Restricted, 1);
    let xs: Vec<Record> = (0..4).map(|k| host(0, pub4(8, k + 1, 6000))).collect();
    h.cand(PEER, r, 1, &xs);
    for _ in 0..30 {
        let acts = h.run(h.now + 100);
        for q in requests(&acts).into_iter().filter(|q| q.session == r) {
            h.answer(&q, me());
        }
    }
    let limited: Vec<_> =
        h.pm.paths(&PEER, h.now)
            .into_iter()
            .filter(|v| v.table == Table::Limited(r))
            .collect();
    assert_eq!(limited.len(), 4);
    assert!(
        limited
            .iter()
            .all(|v| v.lane == 0 && v.state == State::Validated)
    );
    assert_eq!(
        pair_state(&h, &PEER),
        before,
        "the pair table, lists and hint unchanged"
    );
    // At a member, a list on a restricted session with another member is dropped
    // (PN32), and nothing of the pair changes either.
    let mut m = validated();
    let before = pair_state(&m, &PEER);
    m.up(PEER, r, SessionKind::Restricted, 1);
    let c = m.pm.counters().cand_dropped;
    m.cand(PEER, r, 1, &xs);
    assert_eq!(m.pm.counters().cand_dropped, c + 1);
    assert_eq!(pair_state(&m, &PEER), before);
}

#[test]
fn pn12_reports_and_big_lists_on_a_limited_session() {
    let mut h = M::new(Config {
        hub: true,
        ..Config::default()
    });
    h.ev(Input::Locals(&[local(1, 0, me())]));
    h.peer(PEER, false, &[]);
    h.up(PEER, S, SessionKind::Join, 1);
    let c = h.pm.counters();
    let body = Report {
        lanes: Vec::new(),
        records: vec![ReportRecord {
            tag: [1; 4],
            rx_packets: 1,
            rx_bytes: 1,
            rx_rate: 1,
        }],
    }
    .to_bytes()
    .unwrap();
    h.ev(Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_REPORT,
        body: &body,
    });
    assert_eq!(h.pm.counters().report_refused, c.report_refused + 1);
    let five: Vec<Record> = (0..5).map(|k| host(0, pub4(8, k + 1, 6000))).collect();
    h.cand(PEER, S, 1, &five);
    h.cand(PEER, S, 1, &[host(1, them())]);
    assert_eq!(h.pm.counters().cand_refused, c.cand_refused + 2);
    assert!(h.pm.paths(&PEER, h.now).is_empty());
}

#[test]
fn pn13_the_senders_own_check_refuses_ip_on_a_probing_path() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.cand(PEER, S, 1, &[host(0, them())]);
    let id = m.view(&PEER, direct(them())).unwrap().id;
    let c = m.pm.counters().send_refused;
    assert_eq!(
        m.pm.send_on(&PEER, id, Sending::Ip(132), m.now),
        Err(Refused::NotValidated)
    );
    assert_eq!(
        m.pm.send_on(&PEER, id, Sending::Control, m.now),
        Err(Refused::NotValidated)
    );
    assert_eq!(m.pm.counters().send_refused, c + 2);
}

#[test]
fn pn14_a_1400_byte_inner_packet_on_a_1408_path() {
    let mut m = M::new(Config {
        max_size: 1408,
        ..Config::default()
    });
    m.ev(Input::Locals(&[local(1, 0, me())]));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.cand(PEER, S, 1, &[host(0, them())]);
    m.validate(PEER, S, them());
    // The size is raised by a 1408-byte request answered with that `req_len`.
    let mut size = 0;
    for _ in 0..50 {
        let mut out = Vec::new();
        let _ = m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut out);
        out.extend(m.run(m.now + 100));
        for r in requests(&out) {
            assert_eq!(r.df, Df::Set);
            m.now += 5;
            m.answer(&r, me());
        }
        size = m.view(&PEER, direct(them())).unwrap().size;
        if size == 1408 {
            break;
        }
    }
    assert_eq!(size, 1408);
    assert_eq!(m.pm.inner_max(&PEER, 0), Some(1376));
    // An inner IPv6 packet of 1400 bytes makes a K5P packet of 1432: it doesn't fit,
    // and "packet too big" is owed with 1376 (the data loop sends it).
    let mut out = Vec::new();
    assert_eq!(
        m.pm.send_data(&PEER, 0, 1400 + 32, m.now, &mut m.rng, &mut out),
        Err(Refused::TooBig)
    );
    let r =
        m.pm.send_data(&PEER, 0, 1376 + 32, m.now, &mut m.rng, &mut out)
            .unwrap();
    assert_eq!(r.primary.inner_max(), 1376);
    assert_eq!(r.primary.df(1408), Df::Set);
}

#[test]
fn pn15_old_and_removed_hints() {
    let hint = Hint {
        addr: them(),
        kind: wire::CandKind::Host,
    };
    let day = 24 * 3_600_000u64;
    for (age, relay, used) in [
        (31 * day, false, false),
        (5 * day, true, false),
        (5 * day, false, true),
        (60_000, true, true),
    ] {
        let mut m = M::new(Config::default());
        m.ev(Input::Locals(&[local(1, 0, me())]));
        m.ev(Input::PeerUp {
            peer: PEER,
            hub: false,
            roster: &[],
            hint: Some((hint, age)),
        });
        if relay {
            m.ev(Input::RelayUp {
                peer: PEER,
                relay: RelayId(5),
                hub: HUB,
                lane: 0,
                size: 1422,
            });
        }
        let t = m.pm.init_targets(&PEER, m.now);
        assert_eq!(!t.direct.is_empty(), used, "age {age} relay {relay}");
        if used {
            assert_eq!(t.direct, vec![(L0, them())]);
        }
    }
    let mut m = M::member();
    m.ev(Input::PeerUp {
        peer: PEER,
        hub: false,
        roster: &[],
        hint: Some((hint, 1_000)),
    });
    let acts = m.ev(Input::PeerGone { peer: PEER });
    assert_eq!(acts.first(), Some(&Action::EraseHint { peer: PEER }));
    assert_eq!(m.pm.hint(&PEER, m.now), None);
}

#[test]
fn pn16_no_hub_no_hint_no_handshake() {
    let mut m = M::member();
    let t = m.pm.init_targets(&PEER, m.now);
    assert_eq!(
        t,
        InitTargets::default(),
        "no handshake is attempted to any address"
    );
    // A hub returns: the grant gives a relayed path, and the INIT goes there.
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1422,
    });
    let t = m.pm.init_targets(&PEER, m.now);
    assert_eq!(t.relayed, Some(RelayId(5)));
    assert!(t.direct.is_empty());
}

#[test]
fn pn17_an_observed_address_that_is_not_the_machines() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let acts = m.cand(PEER, S, 1, &[host(0, them())]);
    let r = requests(&acts)[0];
    let c = m.pm.counters().response_address;
    m.answer(&r, pub4(13, 13, 1313));
    assert_eq!(m.pm.counters().response_address, c + 1);
    assert_eq!(m.view(&PEER, direct(them())).unwrap().state, State::Probing);
    // The same request answered rightly still validates (it stayed unanswered).
    m.answer(&r, me());
    assert_eq!(
        m.view(&PEER, direct(them())).unwrap().state,
        State::Validated
    );
}

/// A member behind a NAT (its interface address is private), with hubs at 198.19.0.n.
fn behind_nat(hubs: &[u8]) -> M {
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[local(
        1,
        0,
        Addr::v4([192, 168, 7, 2], 5000),
    )]));
    for (k, h) in hubs.iter().enumerate() {
        let mut id = [0u8; 16];
        id[0] = *h;
        m.peer(id, true, &[Addr::v4([198, 19, 0, *h], 7000)]);
        m.up(id, 0x50 + k as u32, SessionKind::Normal, 1);
    }
    m
}

/// Answers every hub request with what `observed` says for that hub.
fn hubs_answer(m: &mut M, until: u64, observed: impl Fn(u8, u64) -> Addr) {
    while m.now < until {
        let acts = m.run(m.now + 100);
        for r in requests(&acts) {
            if r.peer[0] < 0x10 {
                m.now += 5;
                m.answer(&r, observed(r.peer[0], m.now));
            }
        }
    }
}

#[test]
fn pn18_a_hub_that_keeps_changing_its_port() {
    let public = Addr::v4([198, 18, 50, 50], 40000);
    let mut m = behind_nat(&[1, 2]);
    // Hub 1 (the smaller id) changes the port every 5 seconds; hub 2 is truthful.
    hubs_answer(&mut m, 30_000, |h, t| {
        if h == 1 {
            Addr {
                port: 41000 + (t / 5_000) as u16,
                ..public
            }
        } else {
            public
        }
    });
    let reported = m.pm.hub_reported(L0).expect("the IPs agree");
    assert_eq!(reported.ip, public.ip);
    assert_ne!(reported.port, public.port, "the smaller-id hub's value");
    // Whatever is listed, a peer that probes it does so under the budget: a peer whose
    // list changes every 5 seconds to the next port at that IP.
    let mut times = Vec::new();
    let mut p = M::member();
    p.up(PEER, S, SessionKind::Normal, 1);
    for k in 0..120u64 {
        let mut acts = p.ip_in(PEER, S, Via::Relayed(RelayId(99)));
        acts.extend(p.cand(
            PEER,
            S,
            k as u32 + 1,
            &[reflexive(
                0,
                Addr {
                    port: 41000 + k as u16,
                    ..public
                },
            )],
        ));
        times.extend(requests(&acts).iter().map(|_| p.now));
        let end = p.now + 5_000;
        while p.now < end {
            let a = p.run(p.now + 50);
            times.extend(requests(&a).iter().map(|_| p.now));
        }
    }
    for (i, s) in times.iter().enumerate() {
        let n = times[i..].iter().take_while(|x| **x < s + 60_000).count();
        assert!(n <= BUDGET_REQUESTS, "{n} in 60 s");
    }
}

#[test]
fn pn19_a_new_session_starts_its_gens_again() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.cand(PEER, S, 7, &[host(0, pub4(9, 1, 1))]);
    m.up(PEER, S + 1, SessionKind::Normal, 1);
    m.cand(PEER, S + 1, 1, &[host(0, pub4(9, 2, 2))]);
    let l = m.pm.list_in_force(&PEER, Table::Pair).unwrap();
    assert_eq!(
        l,
        vec![host(0, pub4(9, 2, 2))],
        "accepted; it replaces the list"
    );
    // And a late one on the old session is acknowledged and ignored.
    let c = m.pm.counters().cand_stale;
    m.cand(PEER, S, 8, &[host(0, pub4(9, 3, 3))]);
    assert_eq!(m.pm.counters().cand_stale, c + 1);
}

#[test]
fn pn20_outer_icmp_changes_no_size() {
    let mut m = validated();
    let before = m.view(&PEER, direct(them())).unwrap();
    let c = m.pm.counters().icmp_ignored;
    m.ev(Input::OuterIcmp {
        local: L0,
        remote: them(),
        mtu: 576,
    });
    assert_eq!(m.view(&PEER, direct(them())).unwrap().size, before.size);
    assert_eq!(m.pm.counters().icmp_ignored, c + 1);
}

#[test]
fn pn21_every_probe_carries_dont_fragment() {
    // A path that can't carry 1440 whole doesn't confirm it: nothing answers it here.
    let mut m = validated();
    let mut acts = Vec::new();
    for _ in 0..100 {
        let _ = m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut acts);
        acts.extend(m.run_live(m.now + 100, |r| (r.len + 32 <= 1408).then(me)));
    }
    let reqs = requests(&acts);
    for r in &reqs {
        assert_eq!(r.df, Df::Set, "{} bytes", r.len + 32);
    }
    let big = reqs.iter().filter(|r| r.len + 32 == 1440).count();
    assert_eq!(big, 3, "1440 was tried 3 times, then not for 10 minutes");
    assert_eq!(m.view(&PEER, direct(them())).unwrap().size, 1408);
}

#[test]
fn pn26_a_hub_whose_observed_ip_differs_from_the_hub_reported_one() {
    let public = Addr::v4([198, 18, 50, 50], 40000);
    let mut m = behind_nat(&[1, 2, 3]);
    hubs_answer(&mut m, 2_000, |_, _| public);
    assert_eq!(m.pm.hub_reported(L0), Some(public));
    let c = m.pm.counters().response_address;
    hubs_answer(&mut m, 40_000, |h, _| {
        if h == 3 {
            Addr::v4([198, 18, 51, 51], 1)
        } else {
            public
        }
    });
    assert!(m.pm.counters().response_address > c, "dropped, counted");
    assert_eq!(
        m.pm.hub_reported(L0),
        Some(public),
        "two honest hubs still agree"
    );
}

#[test]
fn pn27_data_follows_the_leases() {
    let mut m = validated();
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1422,
    });
    let live = |r: &Req| {
        Some(if matches!(r.via, Via::Relayed(_)) {
            Addr::ZERO
        } else {
            me()
        })
    };
    m.run_live(m.now + 3_000, live);
    let mut out = Vec::new();
    let r =
        m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut out)
            .unwrap();
    assert_eq!(r.primary.via, direct(them()));
    m.ev(Input::Lease {
        peer: PEER,
        direct: false,
        relayed: true,
    });
    let r =
        m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut out)
            .unwrap();
    assert_eq!(
        r.primary.via,
        Via::Relayed(RelayId(5)),
        "data moves to the relayed path"
    );
    let id = m.view(&PEER, direct(them())).unwrap().id;
    assert_eq!(
        m.pm.send_on(&PEER, id, Sending::Ip(132), m.now),
        Err(Refused::NoLease)
    );
    assert!(
        m.pm.send_on(&PEER, id, Sending::Control, m.now).is_ok(),
        "control frames still go"
    );
    // Meanwhile the direct path is only probed.
    let acts = m.run_live(m.now + 2_000, live);
    assert!(requests(&acts).iter().any(|q| q.via == direct(them())));
    m.ev(Input::Lease {
        peer: PEER,
        direct: true,
        relayed: true,
    });
    m.run_live(m.now + 1_500, live);
    let r =
        m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut out)
            .unwrap();
    assert_eq!(r.primary.via, direct(them()), "and returns");
}

trait Relay {
    fn validate_relay(&mut self);
}

impl Relay for M {
    fn validate_relay(&mut self) {
        for _ in 0..100 {
            let acts = self.run(self.now + 100);
            if let Some(r) = requests(&acts)
                .into_iter()
                .find(|r| matches!(r.via, Via::Relayed(_)))
            {
                self.now += 10;
                self.answer(&r, Addr::ZERO);
                return;
            }
        }
        panic!("the relayed path was not probed");
    }
}

#[test]
fn pn28_lanes_without_a_path_of_their_own() {
    let mut m = M::member();
    m.peer(HUB, true, &[Addr::v4([198, 19, 0, 9], 7000)]);
    m.up(HUB, 0x60, SessionKind::Normal, 2);
    m.up(PEER, S, SessionKind::Normal, 4);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1422,
    });
    m.validate_relay();
    let mut out = Vec::new();
    for (lane, socket) in [(0, 0), (1, 1), (2, 0), (3, 0)] {
        let r =
            m.pm.send_data(&PEER, lane, 132, m.now, &mut m.rng, &mut out)
                .unwrap();
        assert_eq!(r.primary.via, Via::Relayed(RelayId(5)), "lane {lane}");
        assert_eq!(r.primary.socket_lane, socket, "lane {lane}");
    }
    assert_eq!(
        m.pm.send_data(&PEER, 4, 132, m.now, &mut m.rng, &mut out),
        Err(Refused::Lane)
    );
}

#[test]
fn pn29_thirty_two_direct_paths_then_a_relayed_grant() {
    // Two lane-0 addresses and 32 records: 64 paths could be made, 32 are.
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[
        local(1, 0, me()),
        local(2, 0, pub4(0, 3, 5000)),
    ]));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    let records: Vec<Record> = (0..32u8).map(|k| host(0, pub4(20, k + 1, 5000))).collect();
    m.cand(PEER, S, 1, &records);
    let direct_paths = |m: &M| {
        m.pm.paths(&PEER, m.now)
            .iter()
            .filter(|p| matches!(p.via, Via::Direct { .. }))
            .count()
    };
    assert_eq!(direct_paths(&m), 32, "the 33rd direct path is not made");
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1422,
    });
    let v = m.pm.paths(&PEER, m.now);
    assert!(
        v.iter().any(|p| p.via == Via::Relayed(RelayId(5))),
        "the relayed path is made"
    );
    assert_eq!(v.len(), 33);
    assert_eq!(direct_paths(&m), 32);
}

#[test]
fn pn30_records_at_a_hubs_ip_are_skipped() {
    let hub_addr = Addr::v4([198, 19, 0, 9], 7000);
    let mut m = M::member();
    m.peer(HUB, true, &[hub_addr]);
    m.up(HUB, 0x60, SessionKind::Normal, 1);
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let c = m.pm.counters().records_skipped;
    let eight: Vec<Record> = (0..8u16)
        .map(|k| {
            host(
                0,
                Addr {
                    port: 8000 + k,
                    ..hub_addr
                },
            )
        })
        .collect();
    m.cand(PEER, S, 1, &eight);
    assert_eq!(m.pm.counters().records_skipped, c + 8);
    assert!(m.pm.paths(&PEER, m.now).is_empty());
    let acts = m.run(m.now + 2_000);
    let to_hub: Vec<_> = requests(&acts)
        .into_iter()
        .filter(|r| r.via == direct(hub_addr))
        .collect();
    assert!(
        !to_hub.is_empty(),
        "the machine's own path to that hub is probed as before"
    );
    assert!(to_hub.iter().all(|r| r.peer == HUB));
}

#[test]
fn pn31_lists_naming_a_victim_at_a_hub() {
    let victim = [198, 18, 77, 7];
    let mut h = M::new(Config {
        hub: true,
        ..Config::default()
    });
    h.ev(Input::Locals(&[local(1, 0, me())]));
    let joiner: PeerId = [0x31; 16];
    let member: PeerId = [0x32; 16];
    let honest: PeerId = [0x33; 16];
    for p in [joiner, member, honest] {
        h.peer(p, false, &[]);
    }
    h.up(joiner, 1, SessionKind::Join, 1);
    h.up(member, 2, SessionKind::Restricted, 1);
    h.up(honest, 3, SessionKind::Join, 1);
    let four: Vec<Record> = (0..4u16)
        .map(|k| reflexive(0, Addr::v4(victim, 3000 + k)))
        .collect();
    h.cand(joiner, 1, 1, &four);
    h.cand(member, 2, 1, &four);
    let real = pub4(5, 5, 5555);
    h.cand(honest, 3, 1, &[reflexive(0, real)]);
    let mut to_victim = Vec::new();
    let mut honest_ok = false;
    while h.now < 180_000 {
        let acts = h.run(h.now + 50);
        for a in &acts {
            if let Action::SendProbe {
                via: Via::Direct { remote, .. },
                probe,
                peer,
                ..
            } = a
                && remote.ip[12..] == victim
            {
                assert!(matches!(probe, Probe::Request { len: 48, .. }));
                to_victim.push((h.now, *peer));
            }
            if let Action::SendControl { peer, .. } = a {
                assert_eq!(*peer, honest, "nothing else is sent to those sessions");
            }
        }
        for r in requests(&acts).into_iter().filter(|r| r.peer == honest) {
            h.now += 10;
            // What the joiner saw the request come from: the hub's own address.
            h.answer(&r, me());
            honest_ok = true;
        }
    }
    for (i, (s, _)) in to_victim.iter().enumerate() {
        let n = to_victim[i..]
            .iter()
            .take_while(|(x, _)| *x < s + 60_000)
            .count();
        assert!(n <= BUDGET_REQUESTS);
    }
    // Each peer at most the schedule: 8 a minute for each of its 4 paths.
    for p in [joiner, member] {
        let n = to_victim
            .iter()
            .filter(|(t, q)| *q == p && *t < 60_000)
            .count();
        assert!(n <= 4 * 8, "{n}");
        assert!(
            h.pm.paths(&p, h.now)
                .iter()
                .all(|v| v.state == State::Probing),
            "no path is validated"
        );
    }
    assert!(honest_ok);
    assert!(
        h.pm.paths(&honest, h.now)
            .iter()
            .any(|v| v.state == State::Validated),
        "the other join completes"
    );
}

#[test]
fn pn32_two_members_on_a_restricted_session_exchange_no_lists() {
    let mut m = M::member();
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1422,
    });
    m.up(PEER, S, SessionKind::Restricted, 1);
    let c = m.pm.counters().cand_dropped;
    m.cand(PEER, S, 1, &[host(0, them())]);
    assert_eq!(m.pm.counters().cand_dropped, c + 1);
    let v: Vec<_> =
        m.pm.paths(&PEER, m.now)
            .into_iter()
            .filter(|v| v.table == Table::Limited(S))
            .collect();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].via, Via::Relayed(RelayId(5)));
    // And this machine sends no list on it either.
    let acts = m.run(m.now + 10_000);
    assert!(controls(&acts).iter().all(|(s, _, _)| *s != S));
}

/// PN33: a request that authenticates from one of the machine's own interface addresses
/// is not answered, and is counted; one from a hub's IP address on a session with a peer
/// that is not that hub is answered with 80 bytes like any other (d7 §2: a member behind
/// the same NAT as a hub sends from the hub's IP).
#[test]
fn pn33_a_request_from_an_own_address_is_refused_and_one_from_a_hubs_ip_answered() {
    let hub_addr = Addr::v4([198, 19, 0, 9], 7000);
    let mut m = validated();
    m.peer(HUB, true, &[hub_addr]);
    m.up(HUB, 0x60, SessionKind::Normal, 1);
    let pt = Probe::Request {
        token: [7; 8],
        tag: [0; 4],
        len: 48,
    }
    .to_vec();
    let c = m.pm.counters();
    for (peer, session) in [(PEER, S), (HUB, 0x60)] {
        let acts = m.ev(Input::Probe {
            peer,
            session,
            lane: 0,
            via: direct(me()),
            len: 80,
            plaintext: &pt,
        });
        assert!(
            responses(&acts).is_empty(),
            "from the machine's own address"
        );
    }
    assert_eq!(m.pm.counters().request_refused, c.request_refused + 2);
    // From the hub's IP address: on the peer's session and on the hub's own, answered.
    for (peer, session) in [(PEER, S), (HUB, 0x60)] {
        let acts = m.ev(Input::Probe {
            peer,
            session,
            lane: 0,
            via: direct(hub_addr),
            len: 80,
            plaintext: &pt,
        });
        let r = responses(&acts);
        assert_eq!(r.len(), 1, "answered once");
        assert_eq!(r[0].0, direct(hub_addr), "to where the request came from");
    }
    assert_eq!(m.pm.counters().request_refused, c.request_refused + 2);
    assert_eq!(m.pm.counters().requests_answered, c.requests_answered + 2);
}

/// Runs to `until` answering every hub request with what `observed` says for that hub,
/// and returns every action.
fn hubs_answer_acts(m: &mut M, until: u64, observed: impl Fn(u8, u64) -> Addr) -> Vec<Action> {
    let mut all = Vec::new();
    while m.now < until {
        let acts = m.run(m.now + 100);
        for r in requests(&acts) {
            if r.peer[0] < 0x10 {
                m.now += 5;
                all.extend(m.answer(&r, observed(r.peer[0], m.now)));
            }
        }
        all.extend(acts);
    }
    all
}

/// Runs until a request to `remote` for PEER on S goes, and answers it with `observed`.
fn validate_seeing(m: &mut M, remote: Addr, observed: Addr) {
    for _ in 0..200 {
        let acts = m.run(m.now + 100);
        if let Some(r) = requests(&acts)
            .into_iter()
            .find(|r| r.peer == PEER && r.via == direct(remote) && r.session == S)
        {
            m.now += 10;
            m.answer(&r, observed);
            return;
        }
    }
    panic!("no request to {remote:?}");
}

/// PN34: a record equal, address and port, to the receiver's own hub-reported address is
/// skipped; so is one equal to an address the peer observed for the receiver (which the
/// receiver lists to it); one at the same IP with another port is taken (d7 §7.1).
#[test]
fn pn34_records_equal_to_a_candidate_the_receiver_lists_are_skipped() {
    let public = Addr::v4([198, 18, 50, 50], 40000);
    let mut m = behind_nat(&[1, 2]);
    hubs_answer(&mut m, 2_000, |_, _| public);
    assert_eq!(m.pm.hub_reported(L0), Some(public));
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.cand(PEER, S, 1, &[host(0, them())]);
    // The peer sees the machine at the public IP from another port (its NAT gives an
    // address per destination): that is a reflexive candidate for the peer only.
    let observed = Addr {
        port: 40001,
        ..public
    };
    validate_seeing(&mut m, them(), observed);
    assert_eq!(
        m.view(&PEER, direct(them())).unwrap().state,
        State::Validated
    );
    assert!(
        m.pm.wanted_list(&PEER, Table::Pair)
            .unwrap()
            .contains(&reflexive(0, observed)),
        "the observed address is listed to the peer"
    );
    m.run(m.now + 5_000);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let other = Addr {
        port: 40002,
        ..public
    };
    let skipped = m.pm.counters().records_skipped;
    m.cand(
        PEER,
        S,
        2,
        &[
            host(0, them()),
            reflexive(0, public),
            reflexive(0, observed),
            reflexive(0, other),
        ],
    );
    assert_eq!(m.pm.counters().records_skipped, skipped + 2);
    assert_eq!(
        m.pm.list_in_force(&PEER, Table::Pair).unwrap(),
        vec![host(0, them()), reflexive(0, other)],
        "the hub-reported and the observed address skipped; the other port taken"
    );
    assert!(m.view(&PEER, direct(other)).is_some(), "a path to it");
    assert!(m.view(&PEER, direct(public)).is_none());
    assert!(m.view(&PEER, direct(observed)).is_none());
}

/// PN35: three hubs, and the NAT changes its public IP. After one hub reports the new
/// address its response is dropped and the hub-reported address is unchanged; after a
/// second, the hub-reported address is the new one, responses carrying it pass, and the
/// list is rebuilt and sent.
#[test]
fn pn35_a_nat_that_changes_its_public_address() {
    let old = Addr::v4([198, 18, 50, 50], 40000);
    let new = Addr::v4([198, 18, 60, 60], 40000);
    let mut m = behind_nat(&[1, 2, 3]);
    hubs_answer(&mut m, 2_000, |_, _| old);
    assert_eq!(m.pm.hub_reported(L0), Some(old));
    let c = m.pm.counters();
    hubs_answer(&mut m, 40_000, |h, _| if h == 1 { new } else { old });
    assert!(
        m.pm.counters().response_address > c.response_address,
        "the first hub's response is dropped and counted"
    );
    assert_eq!(
        m.pm.hub_reported(L0),
        Some(old),
        "one hub alone moves nothing"
    );
    let c = m.pm.counters();
    let acts = hubs_answer_acts(&mut m, 80_000, |h, _| if h <= 2 { new } else { old });
    assert_eq!(m.pm.hub_reported(L0), Some(new), "two hubs move it");
    assert!(
        m.pm.counters().response_accepted > c.response_accepted,
        "responses carrying the new address pass"
    );
    let lists: Vec<Vec<Record>> = controls(&acts)
        .into_iter()
        .filter(|(_, t, _)| *t == wire::CTYPE_CAND)
        .map(|(_, _, b)| wire::Cand::parse(&b).unwrap().records)
        .collect();
    assert!(
        lists.iter().any(|l| l.contains(&reflexive(0, new))),
        "the list is rebuilt with the new address and sent: {lists:?}"
    );
}

/// PN36: a `CAND` whose four sendings (at 0, 1, 3 and 7 seconds) are all lost, on a
/// session with traffic, is sent again 60 seconds after the last, and every 60 seconds
/// until acknowledged.
#[test]
fn pn36_an_unacknowledged_cand_is_resent_every_minute() {
    let mut m = validated();
    let cands = |acts: &[Action]| -> Vec<u32> {
        controls(acts)
            .into_iter()
            .filter(|(s, t, _)| *s == S && *t == wire::CTYPE_CAND)
            .map(|(_, _, b)| wire::Cand::parse(&b).unwrap().generation)
            .collect()
    };
    let mut sent: Vec<(u64, u32)> = Vec::new();
    let start = m.now;
    while m.now < start + 200_000 {
        let mut acts = Vec::new();
        if (m.now - start).is_multiple_of(5_000) {
            acts.extend(m.ip_in(PEER, S, direct(them())));
        }
        let t = m.now + 100;
        acts.extend(m.run_live(t, |_| Some(me())));
        sent.extend(cands(&acts).into_iter().map(|g| (m.now, g)));
    }
    println!("CAND sent at {sent:?}");
    assert!(sent.len() >= 6, "{sent:?}");
    let g = sent[0].1;
    assert!(sent.iter().all(|(_, x)| *x == g), "one list throughout");
    // The first sending went in `validated()`, when the path did; these are its resends,
    // at 1, 3 and 7 seconds after it (gaps of 2 and 4 seconds from the first resend, to
    // the 100 ms step), then 60 seconds after the last, and on.
    let t: Vec<u64> = sent.iter().map(|(t, _)| t - sent[0].0).collect();
    for (k, want) in [0u64, 2_000, 6_000].into_iter().enumerate() {
        assert!(
            t[k].abs_diff(want) <= 100,
            "resend {k} at {} ms: {t:?}",
            t[k]
        );
    }
    for w in t[2..].windows(2) {
        assert!(
            (w[1] - w[0]).abs_diff(60_000) <= 100,
            "a gap of {} ms: {t:?}",
            w[1] - w[0]
        );
    }
    // A `CAND_ACK` with that `gen` stops it.
    m.ev(Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_CAND_ACK,
        body: &wire::cand_ack(g),
    });
    let mut more = Vec::new();
    let until = m.now + 130_000;
    while m.now < until {
        let mut acts = m.ip_in(PEER, S, direct(them()));
        let t = m.now + 5_000;
        acts.extend(m.run_live(t, |_| Some(me())));
        more.extend(cands(&acts));
    }
    assert!(more.is_empty(), "sent after its acknowledgement: {more:?}");
}

/// The RESP-address path (d7 §1 cause 3): rank 2 until a list names its address on its
/// lane, then as that record says; once a list has arrived without it, it is a candidate
/// that's gone (erased if Probing; kept until it fails if Validated).
#[test]
fn the_resp_address_path_follows_the_list() {
    let resp_path = |m: &mut M| {
        let hint = Hint {
            addr: them(),
            kind: wire::CandKind::Host,
        };
        m.ev(Input::PeerUp {
            peer: PEER,
            hub: false,
            roster: &[],
            hint: Some((hint, 1_000)),
        });
        let t = m.pm.init_targets(&PEER, m.now);
        assert_eq!(t.direct, vec![(L0, them())], "the INIT goes to the hint");
        m.up(PEER, S, SessionKind::Normal, 1);
        m.ev(Input::RespFrom {
            peer: PEER,
            session: S,
            local: L0,
            from: them(),
        });
        m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
        let v = m
            .view(&PEER, direct(them()))
            .expect("the RESP-address path");
        assert_eq!((v.cause, v.rank), (Cause::Resp, 2));
        assert_eq!(
            m.pm.rank(&PEER, v.id),
            Some(2),
            "rank() agrees with the view"
        );
    };
    // Named as a host candidate: rank 1, a candidate's path.
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[local(1, 0, me())]));
    resp_path(&mut m);
    m.cand(PEER, S, 1, &[host(0, them())]);
    let v = m.view(&PEER, direct(them())).unwrap();
    assert_eq!((v.cause, v.rank), (Cause::Candidate(host(0, them())), 1));
    assert_eq!(m.pm.rank(&PEER, v.id), Some(1));
    assert_eq!(m.pm.rank(&PEER, PathId(u32::MAX)), None, "no such path");
    // A list without it, while it is Probing: erased.
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[local(1, 0, me())]));
    resp_path(&mut m);
    m.cand(PEER, S, 1, &[host(0, pub4(9, 9, 9))]);
    assert!(m.view(&PEER, direct(them())).is_none(), "erased");
    // A list without it, once it is Validated: kept until it fails, then erased.
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[local(1, 0, me())]));
    resp_path(&mut m);
    m.validate(PEER, S, them());
    m.cand(PEER, S, 1, &[host(0, pub4(9, 9, 9))]);
    assert_eq!(
        m.view(&PEER, direct(them())).unwrap().state,
        State::Validated,
        "kept while it holds"
    );
    // It stops answering: Suspect, then gone rather than back to Probing.
    let mut gone = false;
    for _ in 0..200 {
        m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
        let _ =
            m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut Vec::new());
        m.run(m.now + 100);
        if m.view(&PEER, direct(them())).is_none() {
            gone = true;
            break;
        }
    }
    assert!(gone, "an orphan that fails is erased");
}

/// `Action::Delivery` carries a report's record for a path the far side knows by its tag,
/// for the sender's pacing; and `PathManager::packet` records a packet without running
/// what is due.
#[test]
fn reports_feed_the_pacer_and_a_packet_runs_nothing() {
    let mut m = validated();
    let mut acts = Vec::new();
    for _ in 0..20 {
        let _ = m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut acts);
        acts.extend(m.run_live(m.now + 100, |_| Some(me())));
    }
    let v = m.view(&PEER, direct(them())).unwrap();
    let tag = v.tag.expect("a tag");
    let body = Report {
        lanes: Vec::new(),
        records: vec![ReportRecord {
            tag,
            rx_packets: 17,
            rx_bytes: 17 * 132,
            rx_rate: 4_000,
        }],
    }
    .to_bytes()
    .unwrap();
    let acts = m.ev(Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_REPORT,
        body: &body,
    });
    let d: Vec<&Action> = acts
        .iter()
        .filter(|a| matches!(a, Action::Delivery { .. }))
        .collect();
    assert_eq!(d.len(), 1, "{acts:?}");
    let Action::Delivery {
        peer,
        path,
        rx_packets,
        rx_rate,
        srtt_us,
    } = d[0]
    else {
        unreachable!()
    };
    assert_eq!(
        (*peer, *path, *rx_packets, *rx_rate),
        (PEER, v.id, 17, 4_000)
    );
    assert!(srtt_us.is_some());
    // An older report that arrives late counts fewer packets for the same tag: it is
    // stale, and the pacer is not fed a count that went backwards (paths d8). One with
    // the same count, or more, is fed.
    for (rx, fed) in [(12u64, false), (17, true), (16, false), (30, true)] {
        let stale0 = m.pm.counters().report_stale;
        let body = Report {
            lanes: Vec::new(),
            records: vec![ReportRecord {
                tag,
                rx_packets: rx,
                rx_bytes: rx * 132,
                rx_rate: 4_000,
            }],
        }
        .to_bytes()
        .unwrap();
        let acts = m.ev(Input::Control {
            peer: PEER,
            session: S,
            ctype: wire::CTYPE_REPORT,
            body: &body,
        });
        let fed_with: Vec<u64> = acts
            .iter()
            .filter_map(|a| match a {
                Action::Delivery { rx_packets, .. } => Some(*rx_packets),
                _ => None,
            })
            .collect();
        if fed {
            assert_eq!(fed_with, vec![rx], "rx_packets {rx}");
            assert_eq!(m.pm.counters().report_stale, stale0);
        } else {
            assert!(fed_with.is_empty(), "rx_packets {rx}: {acts:?}");
            assert_eq!(m.pm.counters().report_stale, stale0 + 1);
        }
    }
    // A packet: no tick, so nothing due is run, and it says when traffic begins.
    let mut fresh = M::member();
    fresh.up(PEER, S, SessionKind::Normal, 1);
    let began = fresh
        .pm
        .packet(PEER, S, 0, direct(them()), 132, Carried::Ip, 0);
    assert!(began, "traffic began");
    assert!(fresh.pm.traffic(&PEER, 0));
    assert!(
        !fresh
            .pm
            .packet(PEER, S, 0, direct(them()), 132, Carried::Ip, 10)
    );
}

/// The liveness finding of the paths monitor (config G, seed 18, shortened to 10 lines):
/// a list that changes while the table has no usable path. `M::run` asserts after every
/// tick that the next deadline is later than the one acted on; before the fix, tick left
/// one behind at 6.6 s, and the data loop would have run it again at once, without end.
#[test]
fn the_monitors_liveness_walk_config_g_seed_18() {
    let hub_addr = Addr::v4([198, 18, 7, 7], 7);
    let cand = Addr::v4([198, 18, 1, 1], 1);
    let mut m = M::new(Config::default());
    m.peer(HUB, true, &[hub_addr]); // HUB hub 198.18.7.7:7
    m.peer(PEER, false, &[]); // PEERUP p1
    m.up(HUB, 0x20, SessionKind::Normal, 1); // SESSUP hub h0 normal
    m.up(PEER, S, SessionKind::Normal, 1); // SESSUP p1 n0 normal
    m.ev(Input::Locals(&[local(1, 0, Addr::v4([198, 18, 0, 2], 5))])); // LOCALS
    let acts = m.cand(PEER, S, 1, &[host(0, cand)]); // CAND p1 n0 1 198.18.1.1:1
    let r = requests(&acts)
        .into_iter()
        .find(|r| r.peer == PEER && r.via == direct(cand))
        .expect("a request to the candidate");
    m.answer(&r, Addr::v4([198, 18, 0, 2], 5)); // RESP p1 n0 198.18.1.1:1 … 198.18.0.2:5
    m.ev(Input::Locals(&[local(2, 0, Addr::v4([198, 18, 0, 1], 5))])); // LOCALS
    m.run(1_667_600); // T 1667600
}

/// Routes a control frame of `session` to `peer`, with the actions it asks for.
fn control_route(m: &mut M, peer: PeerId, session: u32) -> (Result<Route, Refused>, Vec<Action>) {
    let mut acts = Vec::new();
    let r = m.pm.send_control(
        &peer,
        session,
        Sending::Control,
        m.now,
        &mut m.rng,
        &mut acts,
    );
    (r, acts)
}

/// PN37 (§7.3, d9): the highest `rx_packets` is kept with the normal session it was seen
/// on. A peer that restarted counts again from a few on its next normal session; that is
/// taken, and a late report from the older session is stale.
#[test]
fn pn37_the_report_highest_is_kept_per_normal_session() {
    let mut m = validated();
    for _ in 0..20 {
        let _ =
            m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut Vec::new());
        m.run_live(m.now + 100, |_| Some(me()));
    }
    let tag = m.view(&PEER, direct(them())).unwrap().tag.expect("a tag");
    let report = |m: &mut M, session: u32, rx: u64| -> Option<u64> {
        let body = Report {
            lanes: Vec::new(),
            records: vec![ReportRecord {
                tag,
                rx_packets: rx,
                rx_bytes: rx * 132,
                rx_rate: 4_000,
            }],
        }
        .to_bytes()
        .unwrap();
        let acts = m.ev(Input::Control {
            peer: PEER,
            session,
            ctype: wire::CTYPE_REPORT,
            body: &body,
        });
        let fed: Vec<u64> = acts
            .iter()
            .filter_map(|a| match a {
                Action::Delivery { rx_packets, .. } => Some(*rx_packets),
                _ => None,
            })
            .collect();
        assert!(fed.len() <= 1, "{fed:?}");
        fed.first().copied()
    };
    assert_eq!(report(&mut m, S, 5_000), Some(5_000));
    // The peer restarts; the next normal session (the pair table carries over).
    const S2: u32 = 0x11;
    m.up(PEER, S2, SessionKind::Normal, 1);
    let c = m.pm.counters();
    // Its reports for that tag begin at 10: taken, the highest is 10 on the new session.
    assert_eq!(report(&mut m, S2, 10), Some(10), "the 10 is taken");
    assert_eq!(m.pm.counters().report_restarts, c.report_restarts + 1);
    assert_eq!(m.pm.counters().report_stale, c.report_stale);
    // A report with 4,000 arrives late on the older session: stale, though above 10.
    assert_eq!(report(&mut m, S, 4_000), None, "the 4,000 is stale");
    assert_eq!(m.pm.counters().report_stale, c.report_stale + 1);
    // On the new session, more is taken and less is stale.
    assert_eq!(report(&mut m, S2, 12), Some(12));
    assert_eq!(report(&mut m, S2, 11), None);
    assert_eq!(m.pm.counters().report_stale, c.report_stale + 2);
    assert_eq!(m.pm.counters().report_restarts, c.report_restarts + 1);
}

/// A member with two Validated direct paths to PEER (`them()`, a host candidate, so the
/// best; then `other`, a reflexive one), all answered until the session's traffic has
/// ended (§6: no more measurement).
fn two_paths_gone_quiet(other: Addr) -> M {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.cand(PEER, S, 1, &[host(0, them()), reflexive(0, other)]);
    m.run_live(70_000, |_| Some(me()));
    for a in [them(), other] {
        assert_eq!(m.view(&PEER, direct(a)).unwrap().state, State::Validated);
    }
    assert!(!m.pm.traffic(&PEER, m.now));
    m
}

/// PN38 (§4, §6, d9), pair table: a control frame is due on a Validated direct path on
/// which nothing has authenticated for 30 seconds. A smallest request goes with it, the
/// path is Suspect and the frame is duplicated on the next-best Validated path; with no
/// answer the path goes to Probing after `max(3 × rto, 1 second)` and no further control
/// frame goes there.
#[test]
fn pn38_a_control_frame_on_a_silent_path_in_the_pair_table() {
    let other = pub4(3, 3, 5000);
    let mut m = two_paths_gone_quiet(other);
    let quiet = m.run(m.now + 31_000);
    assert!(
        requests(&quiet).is_empty(),
        "nothing is due on a quiet pair"
    );
    // Something authenticates on the other path only (an empty packet: no traffic).
    m.ev(Input::Packet {
        peer: PEER,
        session: S,
        lane: 0,
        via: direct(other),
        len: 48,
        what: Carried::Empty,
    });
    let (r, acts) = control_route(&mut m, PEER, S);
    let route = r.expect("a route");
    assert_eq!(
        route.primary.via,
        direct(them()),
        "the best path, silent 30 s"
    );
    assert_eq!(
        route.duplicate.map(|d| d.via),
        Some(direct(other)),
        "duplicated as for data"
    );
    let reqs = requests(&acts);
    assert_eq!(reqs.len(), 1, "{acts:?}");
    assert_eq!(reqs[0].via, direct(them()));
    assert_eq!(reqs[0].session, S);
    assert_eq!(reqs[0].len, wire::PROBE_MIN, "a smallest request");
    assert_eq!(m.view(&PEER, direct(them())).unwrap().state, State::Suspect);
    // No answer: Probing after max(3 × rto, 1 s), and control frames go elsewhere.
    m.run(m.now + 1_000);
    assert_eq!(m.view(&PEER, direct(them())).unwrap().state, State::Probing);
    let (r, _) = control_route(&mut m, PEER, S);
    let route = r.expect("the other path");
    assert_eq!(route.primary.via, direct(other));
    assert!(route.duplicate.is_none());
}

/// PN38, limited table: the same at a hub, on a member's restricted session.
#[test]
fn pn38_a_control_frame_on_a_silent_path_in_a_limited_table() {
    let mut h = M::new(Config {
        hub: true,
        ..Config::default()
    });
    h.ev(Input::Locals(&[local(1, 0, me())]));
    h.peer(PEER, false, &[]);
    h.up(PEER, S, SessionKind::Restricted, 1);
    h.cand(PEER, S, 1, &[host(0, them())]);
    h.run_live(2_000, |_| Some(me()));
    assert_eq!(
        h.view(&PEER, direct(them())).unwrap().state,
        State::Validated
    );
    let quiet = h.run(h.now + 31_000);
    assert!(requests(&quiet).is_empty(), "nothing is due: {quiet:?}");
    let (r, acts) = control_route(&mut h, PEER, S);
    let route = r.expect("a route");
    assert_eq!(route.primary.via, direct(them()));
    assert!(route.duplicate.is_none(), "no other path");
    let reqs = requests(&acts);
    assert_eq!(reqs.len(), 1, "{acts:?}");
    assert_eq!((reqs[0].via, reqs[0].session), (direct(them()), S));
    assert_eq!(reqs[0].len, wire::PROBE_MIN);
    assert_eq!(h.view(&PEER, direct(them())).unwrap().state, State::Suspect);
    h.run(h.now + 1_000);
    assert_eq!(h.view(&PEER, direct(them())).unwrap().state, State::Probing);
    let (r, _) = control_route(&mut h, PEER, S);
    assert_eq!(
        r,
        Err(Refused::NotValidated),
        "no further control frame goes there"
    );
}

/// PN39 (§7.1, d9): at a hub, on a limited session, a list with more than 4 records or a
/// record on a lane other than 0 is dropped whole: no `CAND_ACK`, no path, no probe, and
/// its `gen` is not taken, so a correct list with the same `gen` is.
#[test]
fn pn39_an_oversized_or_wrong_lane_limited_list_is_dropped_whole() {
    let mut h = M::new(Config {
        hub: true,
        ..Config::default()
    });
    h.ev(Input::Locals(&[local(1, 0, me())]));
    h.peer(PEER, false, &[]);
    h.up(PEER, S, SessionKind::Restricted, 1);
    let acks = |acts: &[Action]| -> Vec<u32> {
        controls(acts)
            .into_iter()
            .filter(|(s, t, _)| *s == S && *t == wire::CTYPE_CAND_ACK)
            .map(|(_, _, b)| wire::parse_cand_ack(&b).unwrap())
            .collect()
    };
    let c = h.pm.counters();
    let five: Vec<Record> = (1..=5).map(|k| host(0, pub4(8, k, 6000))).collect();
    let acts = h.cand(PEER, S, 1, &five);
    assert!(acks(&acts).is_empty(), "not acknowledged");
    assert!(requests(&acts).is_empty(), "no probe");
    assert!(h.pm.paths(&PEER, h.now).is_empty(), "no path");
    assert!(h.pm.list_in_force(&PEER, Table::Limited(S)).is_none());
    assert_eq!(h.pm.counters().cand_refused, c.cand_refused + 1);
    // The same gen, 4 records: acknowledged and applied.
    let acts = h.cand(PEER, S, 1, &five[..4]);
    assert_eq!(acks(&acts), vec![1]);
    assert_eq!(h.pm.paths(&PEER, h.now).len(), 4);
    assert_eq!(
        h.pm.list_in_force(&PEER, Table::Limited(S))
            .map(|l| l.len()),
        Some(4)
    );
    // One with a record on lane 1: dropped whole, the list in force as it was.
    h.now += 6_000;
    let mut lane1 = five[..2].to_vec();
    lane1.push(host(1, pub4(8, 9, 6000)));
    let acts = h.cand(PEER, S, 2, &lane1);
    assert!(acks(&acts).is_empty());
    assert_eq!(h.pm.counters().cand_refused, c.cand_refused + 2);
    assert_eq!(
        h.pm.list_in_force(&PEER, Table::Limited(S))
            .map(|l| l.len()),
        Some(4)
    );
    assert_eq!(h.pm.paths(&PEER, h.now).len(), 4);
}

/// PN40 (§4, §7.1, d9): a Validated path whose record leaves the list is kept while
/// packets authenticate on it, and erased 30 seconds after the last one; nothing (no
/// request, IP packet or control frame) goes to its address after that, and it never
/// takes the 30-second row (no request is made for it).
#[test]
fn pn40_a_kept_path_lives_on_what_it_hears() {
    let elsewhere = pub4(9, 9, 9);
    let mut m = two_paths_gone_quiet(elsewhere);
    // A list with a higher gen no longer names `them()`.
    m.cand(PEER, S, 2, &[reflexive(0, elsewhere)]);
    assert!(
        m.pm.list_in_force(&PEER, Table::Pair)
            .is_some_and(|l| !l.iter().any(|r| r.addr == them()))
    );
    // Packets keep authenticating on it (empty ones: no IP traffic, so no measurement).
    let heard = |m: &mut M, a: Addr| {
        m.ev(Input::Packet {
            peer: PEER,
            session: S,
            lane: 0,
            via: direct(a),
            len: 48,
            what: Carried::Empty,
        });
    };
    let mut last = 0;
    for _ in 0..8 {
        heard(&mut m, them());
        last = m.now;
        let acts = m.run(m.now + 5_000);
        assert!(requests(&acts).is_empty());
        assert_eq!(
            m.view(&PEER, direct(them())).unwrap().state,
            State::Validated,
            "kept while it hears"
        );
        let (r, _) = control_route(&mut m, PEER, S);
        assert_eq!(r.unwrap().primary.via, direct(them()), "and in use");
    }
    // They stop. The other path still hears, so frames have somewhere to go.
    let erased0 = m.pm.counters().kept_erased;
    let mut sent_there = Vec::new();
    while m.now < last + 30_000 {
        heard(&mut m, elsewhere);
        let acts = m.run((m.now + 1_000).min(last + 29_999));
        sent_there.extend(
            requests(&acts)
                .into_iter()
                .filter(|r| r.via == direct(them())),
        );
        if m.now >= last + 29_999 {
            break;
        }
    }
    assert!(
        m.view(&PEER, direct(them())).is_some(),
        "still kept at 29.999 s"
    );
    // At 30 s, before the tick: it is gone for sending already, and no request is made
    // for it (a kept path never takes the 30-second row).
    m.now = last + 30_000;
    let (r, acts) = control_route(&mut m, PEER, S);
    assert_eq!(r.unwrap().primary.via, direct(elsewhere));
    assert!(requests(&acts).is_empty(), "{acts:?}");
    let mut acts = m.run(m.now);
    assert!(m.view(&PEER, direct(them())).is_none(), "erased at 30 s");
    assert_eq!(m.pm.counters().kept_erased, erased0 + 1);
    // Nothing more goes there: no request, no IP packet, no control frame.
    for _ in 0..60 {
        heard(&mut m, elsewhere);
        m.ip_in(PEER, S, direct(elsewhere));
        if let Ok(route) = m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut acts) {
            assert_ne!(route.primary.via, direct(them()));
            assert!(route.duplicate.is_none_or(|d| d.via != direct(them())));
        }
        let (r, more) = control_route(&mut m, PEER, S);
        acts.extend(more);
        if let Ok(route) = r {
            assert_ne!(route.primary.via, direct(them()));
        }
        acts.extend(m.run_live(m.now + 1_000, |r| (r.via != direct(them())).then(me)));
    }
    sent_there.extend(
        requests(&acts)
            .into_iter()
            .filter(|r| r.via == direct(them())),
    );
    assert!(
        sent_there.is_empty(),
        "requests to the withdrawn address: {sent_there:?}"
    );
}

/// A report's `rx_rate` is the bytes of the four whole 250 ms epochs before the
/// current one (§7.3: "over the last second"), never a part of the current one. 1000-byte
/// packets every 10 ms are 100,000 bytes a second, whatever the moment of the report.
#[test]
fn q_tr_12_rx_rate_counts_the_four_whole_quarters_before_now() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    let tag = [7, 7, 7, 7];
    let req = Probe::Request {
        token: [1; 8],
        tag,
        len: wire::PROBE_MIN,
    }
    .to_vec();
    m.ev(Input::Probe {
        peer: PEER,
        session: S,
        lane: 0,
        via: direct(them()),
        len: 80,
        plaintext: &req,
    });
    let mut rates = Vec::new();
    for k in 0..400u64 {
        m.now = k * 10;
        let acts = m.ev(Input::Packet {
            peer: PEER,
            session: S,
            lane: 0,
            via: direct(them()),
            len: 1000,
            what: Carried::Ip,
        });
        for (_, ctype, body) in controls(&acts) {
            if ctype != wire::CTYPE_REPORT {
                continue;
            }
            let r = Report::parse(&body).expect("a report");
            let rec = r.records.iter().find(|x| x.tag == tag).expect("the tag");
            rates.push((m.now, rec.rx_rate));
        }
    }
    let late: Vec<(u64, u32)> = rates.into_iter().filter(|(t, _)| *t >= 1_250).collect();
    assert!(late.len() >= 4, "{late:?}");
    for (t, rate) in &late {
        assert_eq!(*rate, 100_000, "at {t} ms: {late:?}");
    }
}

/// PN43 (§2, d11): a request stops being outstanding when a response to it is accepted.
/// A second response with the same token, seeing another address, matches nothing: from a
/// hub (its report and the hub-reported address stay) and from a member (the path and the
/// list advertised to it stay).
#[test]
fn pn43_a_second_response_to_an_answered_request_matches_nothing() {
    let public = Addr::v4([198, 18, 50, 50], 40000);
    let moved = Addr::v4([198, 18, 51, 51], 41000);
    // From a hub: the machine's only hub, so its one report is taken (§7.1).
    let mut m = behind_nat(&[1]);
    let hub_req = 'found: {
        for _ in 0..100 {
            let acts = m.run(m.now + 100);
            if let Some(r) = requests(&acts).into_iter().find(|r| r.peer[0] == 1) {
                break 'found r;
            }
        }
        panic!("no request to the hub");
    };
    m.now += 10;
    m.answer(&hub_req, public);
    assert_eq!(m.pm.hub_reported(L0), Some(public), "the first is taken");
    let c = m.pm.counters();
    m.now += 10;
    m.answer(&hub_req, moved);
    assert_eq!(
        m.pm.counters().response_unmatched,
        c.response_unmatched + 1,
        "dropped and counted"
    );
    assert_eq!(m.pm.counters().response_accepted, c.response_accepted);
    assert_eq!(
        m.pm.hub_reported(L0),
        Some(public),
        "the report is unchanged"
    );

    // From a member.
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.cand(PEER, S, 1, &[host(0, them())]);
    let req = 'found: {
        for _ in 0..100 {
            let acts = m.run(m.now + 100);
            if let Some(r) = requests(&acts)
                .into_iter()
                .find(|r| r.peer == PEER && r.via == direct(them()))
            {
                break 'found r;
            }
        }
        panic!("no request to the peer");
    };
    m.now += 10;
    m.answer(&req, me());
    assert_eq!(
        m.view(&PEER, direct(them())).unwrap().state,
        State::Validated
    );
    // An authentic packet marks its path alive (§4), the second response too; nothing
    // else may change.
    let look = |m: &M| {
        let paths: Vec<PathView> =
            m.pm.paths(&PEER, m.now)
                .into_iter()
                .map(|v| PathView {
                    alive_at: None,
                    ..v
                })
                .collect();
        (
            paths,
            m.pm.advertised(&PEER, Table::Pair),
            m.pm.wanted_list(&PEER, Table::Pair),
        )
    };
    let before = look(&m);
    let c = m.pm.counters();
    m.now += 10;
    m.answer(&req, moved);
    assert_eq!(
        m.pm.counters().response_unmatched,
        c.response_unmatched + 1,
        "dropped and counted"
    );
    assert_eq!(m.pm.counters().response_accepted, c.response_accepted);
    assert_eq!(m.pm.counters().response_address, c.response_address);
    assert_eq!(look(&m), before, "nothing changes");
}

/// PN44 (§1, d11): at a hub, a limited table with 4 listed addresses; a relayed path for
/// that member is then granted. It is in the table and is probed; the 4 direct paths stay;
/// a fifth listed address still gets no path (the 4, Validated and heard from, are kept).
#[test]
fn pn44_a_relayed_grant_fits_beside_four_direct_paths() {
    let mut h = M::new(Config {
        hub: true,
        ..Config::default()
    });
    h.ev(Input::Locals(&[local(1, 0, me())]));
    h.peer(PEER, false, &[]);
    h.up(PEER, S, SessionKind::Restricted, 1);
    let four: Vec<Record> = (1..=4u8).map(|k| host(0, pub4(20, k, 5000))).collect();
    h.cand(PEER, S, 1, &four);
    let direct_paths = |h: &M| {
        h.pm.paths(&PEER, h.now)
            .iter()
            .filter(|p| matches!(p.via, Via::Direct { .. }) && p.table == Table::Limited(S))
            .count()
    };
    assert_eq!(direct_paths(&h), 4);
    let relayed = Via::Relayed(RelayId(5));
    let limited_relayed = |h: &M| {
        h.pm.paths(&PEER, h.now)
            .iter()
            .any(|p| p.via == relayed && p.table == Table::Limited(S))
    };
    h.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1232,
    });
    assert!(
        limited_relayed(&h),
        "the relayed path is in the limited table: {:?}",
        h.pm.paths(&PEER, h.now)
    );
    assert_eq!(direct_paths(&h), 4, "the 4 direct paths stay");
    let acts = h.run_live(h.now + 2_000, |_| Some(me()));
    assert!(
        requests(&acts)
            .iter()
            .any(|r| r.via == relayed && r.session == S),
        "the relayed path is probed"
    );
    for k in 1..=4u8 {
        assert_eq!(
            h.view(&PEER, direct(pub4(20, k, 5000))).unwrap().state,
            State::Validated
        );
    }
    // A list naming a fifth address: the 4 are kept (Validated, heard from), and the
    // fifth gets no path.
    h.now += 5_000;
    let fifth = pub4(20, 9, 5000);
    h.cand(PEER, S, 2, &[host(0, fifth)]);
    let acts = h.run_live(h.now + 6_000, |_| Some(me()));
    assert_eq!(direct_paths(&h), 4, "{:?}", h.pm.paths(&PEER, h.now));
    assert!(
        h.view(&PEER, direct(fifth)).is_none(),
        "no fifth direct path"
    );
    assert!(limited_relayed(&h));
    assert!(
        !requests(&acts).iter().any(|r| r.via == direct(fifth)),
        "nothing is sent to the fifth"
    );
}

/// Three Validated direct paths to PEER (`them()`, a host candidate, the best; then two
/// reflexive ones), with the session's traffic ended and every path then silent for 31
/// seconds.
fn three_paths_gone_silent() -> (M, [Addr; 2]) {
    let others = [pub4(3, 3, 5000), pub4(4, 4, 5000)];
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.cand(
        PEER,
        S,
        1,
        &[
            host(0, them()),
            reflexive(0, others[0]),
            reflexive(0, others[1]),
        ],
    );
    m.run_live(70_000, |_| Some(me()));
    for a in [them(), others[0], others[1]] {
        assert_eq!(m.view(&PEER, direct(a)).unwrap().state, State::Validated);
    }
    assert!(!m.pm.traffic(&PEER, m.now));
    let quiet = m.run(m.now + 31_000);
    assert!(
        requests(&quiet).is_empty(),
        "nothing is due on a quiet pair"
    );
    (m, others)
}

/// PN45's check of one route: the path in use and the copy's path each get a smallest
/// request and are Suspect; the third path gets nothing and stays Validated.
fn pn45_check(m: &M, route: &Route, acts: &[Action], others: [Addr; 2]) {
    assert_eq!(route.primary.via, direct(them()), "the best path");
    let copy = route.duplicate.expect("a copy").via;
    assert!(
        others.iter().any(|a| direct(*a) == copy),
        "the copy goes on a next-best path: {copy:?}"
    );
    let third = others
        .iter()
        .map(|a| direct(*a))
        .find(|v| *v != copy)
        .expect("a third path");
    let reqs = requests(acts);
    assert_eq!(reqs.len(), 2, "{acts:?}");
    for via in [direct(them()), copy] {
        let r: Vec<&Req> = reqs.iter().filter(|r| r.via == via).collect();
        assert_eq!(r.len(), 1, "one request on {via:?}: {acts:?}");
        assert_eq!((r[0].session, r[0].len), (S, wire::PROBE_MIN));
        assert_eq!(m.view(&PEER, via).unwrap().state, State::Suspect);
    }
    assert!(
        !reqs.iter().any(|r| r.via == third),
        "nothing on a third path"
    );
    assert_eq!(m.view(&PEER, third).unwrap().state, State::Validated);
}

/// PN45 (§5, d11; d15's wording), a control frame: due on a path silent for 30 seconds
/// while the next-best path has been silent as long. Each of the two gets a request with
/// its copy; no copy and no packet goes on a third path (its own measurement request, §6,
/// is not one: on this quiet pair none is due, so nothing at all goes there).
#[test]
fn pn45_a_control_frame_and_its_copy_on_two_silent_paths() {
    let (mut m, others) = three_paths_gone_silent();
    let (r, acts) = control_route(&mut m, PEER, S);
    let route = r.expect("a route");
    pn45_check(&m, &route, &acts, others);
}

/// PN45 (§5, d11), an IP packet: the same.
#[test]
fn pn45_an_ip_packet_and_its_copy_on_two_silent_paths() {
    let (mut m, others) = three_paths_gone_silent();
    let mut acts = Vec::new();
    let route =
        m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut acts)
            .expect("a route");
    pn45_check(&m, &route, &acts, others);
}

/// Three Validated direct paths to PEER as in [`three_paths_gone_silent`], but the best
/// one's round trip is about 400 ms (each of its requests answered 380 or 420 ms late,
/// in turn), so its `rto` is near 480 ms and, made Suspect, it goes to Probing after
/// `3 × rto`, about 1.4 s; the two reflexive ones, answered at once, after 1 second
/// (`max(3 × rto, 1 second)`, §4). One IP packet goes out during the traffic, so the best
/// path is the path in use. Then the traffic ends and every path is silent 31 s.
fn three_paths_gone_silent_the_best_slow() -> (M, [Addr; 2]) {
    type Late = Vec<(u64, Req)>;
    let others = [pub4(3, 3, 5000), pub4(4, 4, 5000)];
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let first = m.cand(
        PEER,
        S,
        1,
        &[
            host(0, them()),
            reflexive(0, others[0]),
            reflexive(0, others[1]),
        ],
    );
    let slow = direct(them());
    let mut late: Vec<(u64, Req)> = Vec::new();
    let mut turn = 0u64;
    let mut sent = false;
    let mut asked = requests(&first);
    // A manager that answers every answer with another request at the same instant must
    // fail here, not keep this loop going: in 70 seconds three paths ask for a few
    // hundred answers.
    let mut answers = 0u32;
    loop {
        // Every request asked: the best path's waits, the others are answered at once
        // (and what an answer leads to, in turn).
        while let Some(r) = asked.pop() {
            answers += 1;
            assert!(
                answers < 20_000,
                "20,000 requests asked in {} ms: the manager asks without end",
                m.now
            );
            if r.via == slow {
                turn += 1;
                late.push((m.now + if turn.is_multiple_of(2) { 380 } else { 420 }, r));
            } else {
                asked.extend(requests(&m.answer(&r, me())));
            }
        }
        let (due, wait): (Late, Late) = late.drain(..).partition(|(t, _)| *t <= m.now);
        late = wait;
        for (_, r) in due {
            asked.extend(requests(&m.answer(&r, me())));
        }
        if !asked.is_empty() {
            continue;
        }
        if m.now >= 70_000 {
            break;
        }
        // One IP packet out at 5 s, inside the traffic: the best path becomes the path in
        // use, as with any traffic (a control frame prefers the path in use, §5).
        if m.now >= 5_000 && !sent {
            sent = true;
            let mut acts = Vec::new();
            let r = m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut acts);
            assert_eq!(r.expect("a route").primary.via, slow);
            asked.extend(requests(&acts));
            continue;
        }
        let next = late.iter().map(|(t, _)| *t).min().unwrap_or(u64::MAX);
        let t = (m.now + 50).min(next).min(70_000);
        asked = requests(&m.run(t));
    }
    for a in [them(), others[0], others[1]] {
        assert_eq!(m.view(&PEER, direct(a)).unwrap().state, State::Validated);
    }
    let rto = |a| m.view(&PEER, direct(a)).unwrap().rto_ms;
    assert!(rto(them()) > 400, "the best path's rto: {}", rto(them()));
    assert!(rto(others[0]) < 300 && rto(others[1]) < 300);
    assert!(!m.pm.traffic(&PEER, m.now));
    let quiet = m.run(m.now + 31_000);
    assert!(
        requests(&quiet).is_empty(),
        "nothing is due on a quiet pair"
    );
    (m, others)
}

/// PN49's walk: one packet (an IP packet, or a control frame) every 10 ms from when the
/// paths have gone silent, until the path in use goes to Probing. Nothing on the first
/// two paths is answered. With `third_alive`, every request on the third path is answered
/// (IP packets restart the traffic, so every Validated path gets its measurement request,
/// §6: a third path that answered none would be Suspect by its own request, not
/// Validated, long before the second goes to Probing); its copies then need no request.
/// Without it (control frames: no traffic, no measurement) the third stays silent, and
/// its first copy takes one request. Checks every route and the requests each one asked
/// for.
fn pn49_walk(third_alive: bool, route: impl Fn(&mut M) -> (Route, Vec<Action>)) {
    let (mut m, others) = three_paths_gone_silent_the_best_slow();
    let best = direct(them());
    let (r0, acts) = route(&mut m);
    assert_eq!(r0.primary.via, best);
    let copy = r0.duplicate.expect("a copy").via;
    let third = others
        .iter()
        .map(|a| direct(*a))
        .find(|v| *v != copy)
        .expect("a third path");
    // The first packet: one smallest request on each of the two, with it (§4, §5).
    let reqs = requests(&acts);
    assert_eq!(reqs.len(), 2, "{acts:?}");
    for via in [best, copy] {
        assert_eq!(reqs.iter().filter(|r| r.via == via).count(), 1, "{acts:?}");
        assert_eq!(m.view(&PEER, via).unwrap().state, State::Suspect);
    }
    assert!(reqs.iter().all(|r| r.len == wire::PROBE_MIN));
    let (mut on_copy, mut on_third, mut third_reqs) = (1, 0, 0);
    let mut copy_gone_at = None;
    for _ in 0..1_000 {
        let ticked = m.run(m.now + 10);
        if third_alive {
            for r in requests(&ticked).iter().filter(|r| r.via == third) {
                let _ = m.answer(r, me());
            }
        }
        if m.view(&PEER, best).unwrap().state != State::Suspect {
            break;
        }
        let copy_state = m.view(&PEER, copy).unwrap().state;
        let (r, acts) = route(&mut m);
        assert_eq!(r.primary.via, best, "at {}", m.now);
        let dup = r.duplicate.map(|d| d.via);
        let reqs = requests(&acts);
        if copy_state != State::Probing {
            // The copy's path stays the copy's path while it is Suspect: no walk down
            // the list (d14).
            assert_eq!(dup, Some(copy), "at {}: {copy_state:?}", m.now);
            assert!(
                reqs.is_empty(),
                "at {}: a request with a later packet: {acts:?}",
                m.now
            );
            on_copy += 1;
        } else {
            // The copy's path went to Probing: the next-best Validated one takes its place,
            // with one request (it too has been silent 30 seconds), and keeps it.
            copy_gone_at.get_or_insert(m.now);
            assert_eq!(dup, Some(third), "at {}", m.now);
            third_reqs += reqs.iter().filter(|r| r.via == third).count();
            assert!(reqs.iter().all(|r| r.via == third), "{acts:?}");
            if third_alive {
                for r in &reqs {
                    let _ = m.answer(r, me());
                }
            }
            on_third += 1;
        }
    }
    println!(
        "PN49: {on_copy} packets on the best path and the copy's path, then (the copy's path \
         in Probing from {copy_gone_at:?}) {on_third} on the best and the third; requests \
         with the third's copies: {third_reqs}"
    );
    assert!(on_copy >= 90, "{on_copy}");
    assert!(
        on_third >= 10,
        "the best path outlived the copy's path: {on_third}"
    );
    if third_alive {
        assert_eq!(third_reqs, 0, "a third path that answers is not silent");
        assert_eq!(m.view(&PEER, third).unwrap().state, State::Validated);
    } else {
        assert_eq!(third_reqs, 1);
        assert_eq!(m.view(&PEER, third).unwrap().state, State::Suspect);
    }
}

/// PN49 (§5, d14; d15's wording), IP packets: three Validated paths, all silent for 30
/// seconds; the path in use and the second get no answer; the third answers its own
/// measurement request. Every packet goes on the first and the second path only, each of
/// the two having had one request with its first packet; when the second goes to
/// Probing, the third becomes the copy's path.
#[test]
fn pn49_the_copys_path_is_chosen_once_for_ip_packets() {
    pn49_walk(true, |m| {
        let mut acts = Vec::new();
        let r =
            m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut acts)
                .expect("a route");
        (r, acts)
    });
}

/// PN49 (§5, d14; d15's wording), control frames: the same, except that with no
/// traffic no measurement is due, so the third is silent too, and its first copy takes
/// one request.
#[test]
fn pn49_the_copys_path_is_chosen_once_for_control_frames() {
    pn49_walk(false, |m| {
        let (r, acts) = control_route(m, PEER, S);
        (r.expect("a route"), acts)
    });
}

/// Two Validated direct paths to PEER: `them()`, a host candidate (the best), answered
/// at once, so its `rto` is short; and a reflexive one whose requests are answered 380 or
/// 420 ms late, in turn, so its `rto` is near 480 ms and, made Suspect, it goes to Probing
/// after about 1.4 s against the best's 1 second (`max(3 × rto, 1 second)`, §4). One IP
/// packet during the traffic makes the best the path in use. Then the traffic ends and
/// both are silent 31 s.
fn two_paths_gone_silent_the_second_slow() -> (M, Addr) {
    type Late = Vec<(u64, Req)>;
    let other = pub4(3, 3, 5000);
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let first = m.cand(PEER, S, 1, &[host(0, them()), reflexive(0, other)]);
    let slow = direct(other);
    let mut late: Late = Vec::new();
    let mut turn = 0u64;
    let mut sent = false;
    let mut asked = requests(&first);
    // A manager that answers every answer with another request at the same instant must
    // fail here, not keep this loop going: in 70 seconds three paths ask for a few
    // hundred answers.
    let mut answers = 0u32;
    loop {
        while let Some(r) = asked.pop() {
            answers += 1;
            assert!(
                answers < 20_000,
                "20,000 requests asked in {} ms: the manager asks without end",
                m.now
            );
            if r.via == slow {
                turn += 1;
                late.push((m.now + if turn.is_multiple_of(2) { 380 } else { 420 }, r));
            } else {
                asked.extend(requests(&m.answer(&r, me())));
            }
        }
        let (due, wait): (Late, Late) = late.drain(..).partition(|(t, _)| *t <= m.now);
        late = wait;
        for (_, r) in due {
            asked.extend(requests(&m.answer(&r, me())));
        }
        if !asked.is_empty() {
            continue;
        }
        if m.now >= 70_000 {
            break;
        }
        if m.now >= 5_000 && !sent {
            sent = true;
            let mut acts = Vec::new();
            let r = m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut acts);
            assert_eq!(r.expect("a route").primary.via, direct(them()));
            asked.extend(requests(&acts));
            continue;
        }
        let next = late.iter().map(|(t, _)| *t).min().unwrap_or(u64::MAX);
        let t = (m.now + 50).min(next).min(70_000);
        asked = requests(&m.run(t));
    }
    for a in [them(), other] {
        assert_eq!(m.view(&PEER, direct(a)).unwrap().state, State::Validated);
    }
    let rto = |a| m.view(&PEER, direct(a)).unwrap().rto_ms;
    assert!(rto(other) > 400, "the second path's rto: {}", rto(other));
    assert!(rto(them()) < 300, "the best path's rto: {}", rto(them()));
    assert!(!m.pm.traffic(&PEER, m.now));
    let quiet = m.run(m.now + 31_000);
    assert!(
        requests(&quiet).is_empty(),
        "nothing is due on a quiet pair"
    );
    (m, other)
}

/// PN50's walk: an IP packet every 10 ms from when the two paths have gone silent; no
/// request is answered, except, with `answer_second`, the second path's from when the
/// path in use has gone to Probing. Returns the packets that went on the best
/// path with the second's copy, then on the second alone, and whether sending stopped.
fn pn50_walk(answer_second: bool) -> (usize, usize, bool) {
    let (mut m, other) = two_paths_gone_silent_the_second_slow();
    let (best, second) = (direct(them()), direct(other));
    let (mut copied, mut alone) = (0, 0);
    let mut answered = false;
    for _ in 0..1_000 {
        let mut ticked = m.run(m.now + 10);
        let mut acts = Vec::new();
        let r = m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut acts);
        ticked.extend(acts);
        // Once the path in use is in Probing, the second answers (each of its requests,
        // as a live path would).
        if answer_second && m.view(&PEER, best).unwrap().state == State::Probing {
            for r in requests(&ticked).into_iter().filter(|r| r.via == second) {
                let _ = m.answer(&r, me());
                answered = true;
            }
        }
        let best_state = m.view(&PEER, best).unwrap().state;
        let second_state = m.view(&PEER, second).unwrap().state;
        match r {
            Ok(route) if route.primary.via == best => {
                assert_eq!(best_state, State::Suspect, "at {}", m.now);
                assert_eq!(route.duplicate.map(|d| d.via), Some(second), "at {}", m.now);
                copied += 1;
            }
            Ok(route) => {
                // §5's commit (d15): the path in use went to Probing, nothing is
                // Validated, and the copy's path is Suspect: sending goes on there alone.
                assert_eq!(route.primary.via, second, "at {}", m.now);
                assert_eq!(best_state, State::Probing, "at {}", m.now);
                assert!(route.duplicate.is_none(), "alone: {route:?}");
                if !answered {
                    assert_eq!(second_state, State::Suspect, "at {}", m.now);
                }
                alone += 1;
            }
            Err(e) => {
                assert_eq!(e, Refused::NotValidated);
                assert_eq!(
                    (best_state, second_state),
                    (State::Probing, State::Probing),
                    "sending stops only when no path is Validated or Suspect (at {})",
                    m.now
                );
                return (copied, alone, true);
            }
        }
    }
    (copied, alone, false)
}

/// PN50 (§5, d15): two Validated paths, both silent for 30 seconds, neither answers; the
/// path in use has the shorter `rto` and goes to Probing first. Packets go on the second
/// path alone until it goes to Probing; then sending stops.
#[test]
fn pn50_the_copys_path_carries_on_alone_until_it_goes_to_probing() {
    let (copied, alone, stopped) = pn50_walk(false);
    println!("PN50: {copied} packets with a copy, {alone} on the second alone, then stopped");
    assert!(copied >= 90, "{copied}");
    assert!(alone >= 20, "the second path carried on alone: {alone}");
    assert!(
        stopped,
        "sending stops once neither is Validated or Suspect"
    );
}

/// PN50 (§5, d15), the second answering in that time: it is Validated and carries on,
/// and no packet was dropped.
#[test]
fn pn50_the_copys_path_answers_and_carries_on() {
    let (copied, alone, stopped) = pn50_walk(true);
    println!("PN50: {copied} packets with a copy, then {alone} on the second, never stopped");
    assert!(copied >= 90, "{copied}");
    assert!(!stopped, "no packet was dropped");
    assert!(alone > 800, "{alone}");
}

/// Runs for `ms` in 10 ms steps, sending an IP packet and a control frame each step
/// (so both keep their paths in use, and the session its traffic); every request is
/// answered at once but those on `silent`, and those on a path of `late` that long late
/// (`held` keeps them from one call to the next). Returns the last routes and the
/// requests sent.
fn pn51_run(
    m: &mut M,
    ms: u64,
    silent: &[Via],
    late: &[(Via, u64)],
    held: &mut Vec<(u64, Req)>,
) -> ((Route, Route), Vec<Req>) {
    let until = m.now + ms;
    let mut last = None;
    let mut sent = Vec::new();
    while m.now < until || last.is_none() {
        // A clock that does not move, or a manager that answers every answer with
        // another request, must fail here, not keep these loops going.
        assert!(m.now < until + 1_000, "the step did not end by its time");
        let mut acts = m.run(m.now + 10);
        let mut a2 = Vec::new();
        let ip =
            m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut a2)
                .expect("an IP route");
        acts.extend(a2);
        let (ctl, a3) = control_route(m, PEER, S);
        acts.extend(a3);
        let mut asked = requests(&acts);
        while let Some(r) = asked.pop() {
            sent.push(r);
            assert!(
                sent.len() < 20_000,
                "20,000 requests asked in one run of {ms} ms: the manager asks without end"
            );
            if silent.contains(&r.via) {
                continue;
            }
            if let Some((_, ms)) = late.iter().find(|(v, _)| *v == r.via) {
                held.push((m.now + ms, r));
                continue;
            }
            let observed = if matches!(r.via, Via::Relayed(_)) {
                Addr::ZERO
            } else {
                me()
            };
            asked.extend(requests(&m.answer(&r, observed)));
        }
        let (due, wait): (Vec<_>, Vec<_>) = held.drain(..).partition(|(t, _)| *t <= m.now);
        *held = wait;
        for (_, r) in due {
            if !silent.contains(&r.via) {
                let observed = if matches!(r.via, Via::Relayed(_)) {
                    Addr::ZERO
                } else {
                    me()
                };
                let _ = m.answer(&r, observed);
            }
        }
        last = Some((ip, ctl.expect("a control route")));
    }
    (last.expect("one step at least"), sent)
}

/// PN51 (§5, d15): a peer whose direct-path lease is out and whose relayed-path lease
/// holds: IP packets use a relayed path and control frames a direct one (a direct path
/// whose lease is out still carries control frames). Both paths in use become Suspect:
/// each has its own copy's path, a relayed one for the IP packets and a direct one for
/// the control frames, and the control frames' choice does not move the IP packets'
/// copy. (Under draft 14's one copy's path for each lane, each control frame chose
/// again in the slot the IP packets kept theirs in, and the next IP packet chose again:
/// to a better relayed path Validated since.)
#[test]
fn pn51_ip_packets_and_control_frames_each_keep_their_copys_path() {
    let other = pub4(3, 3, 5000);
    let mut m = validated();
    m.cand(PEER, S, 2, &[host(0, them()), reflexive(0, other)]);
    for r in [5, 6] {
        m.ev(Input::RelayUp {
            peer: PEER,
            relay: RelayId(r),
            hub: HUB,
            lane: 0,
            size: 1422,
        });
    }
    let (r5, r6, r7) = (
        Via::Relayed(RelayId(5)),
        Via::Relayed(RelayId(6)),
        Via::Relayed(RelayId(7)),
    );
    let (d1, d2) = (direct(them()), direct(other));
    // Every path Validated. Some requests are answered late: relay 5's after 600 ms and
    // relay 6's after 700 (so relay 5 is the better), and the best direct path's after
    // 450 ms. Made Suspect, each stays so for about 3 × its `rto`, so the two paths in
    // use are Suspect together for a while.
    let late = [(r5, 600), (r6, 700), (d1, 450)];
    let mut held = Vec::new();
    pn51_run(&mut m, 20_000, &[], &late, &mut held);
    for v in [d1, d2, r5, r6] {
        assert_eq!(m.view(&PEER, v).unwrap().state, State::Validated, "{v:?}");
    }
    m.ev(Input::Lease {
        peer: PEER,
        direct: false,
        relayed: true,
    });
    let ((ip, ctl), _) = pn51_run(&mut m, 20, &[], &late, &mut held);
    assert_eq!(ip.primary.via, r5, "IP packets on the better relayed path");
    assert_eq!(
        ctl.primary.via, d1,
        "control frames on the best direct path"
    );
    // Wait for d1's measurement request (every 5 s): the next is 5 s later. Relay 5 stops
    // answering a second before that, d1 half a second before.
    loop {
        let (_, sent) = pn51_run(&mut m, 10, &[], &late, &mut held);
        if sent.iter().any(|r| r.via == d1) {
            break;
        }
        assert!(m.now < 60_000, "no measurement of d1");
    }
    pn51_run(&mut m, 4_000, &[], &late, &mut held);
    pn51_run(&mut m, 500, &[r5], &late, &mut held);
    let t = m.now - 4_500;
    let silent = [r5, d1];
    while [r5, d1]
        .iter()
        .any(|v| m.view(&PEER, *v).unwrap().state != State::Suspect)
    {
        assert!(m.now < t + 8_000, "{:?}", m.pm.paths(&PEER, m.now));
        pn51_run(&mut m, 10, &silent, &late, &mut held);
    }
    let ((ip, ctl), _) = pn51_run(&mut m, 10, &silent, &late, &mut held);
    assert_eq!(ip.primary.via, r5);
    assert_eq!(ctl.primary.via, d1);
    assert_eq!(
        ip.duplicate.map(|d| d.via),
        Some(r6),
        "the IP packets' copy"
    );
    assert_eq!(
        ctl.duplicate.map(|d| d.via),
        Some(d2),
        "the control frames' copy"
    );
    // A better relayed path is Validated meanwhile (answered at once), while both paths
    // in use are still Suspect.
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(7),
        hub: HUB,
        lane: 0,
        size: 1422,
    });
    let mut checked = 0;
    for _ in 0..60 {
        let ((ip, ctl), _) = pn51_run(&mut m, 10, &silent, &late, &mut held);
        if m.view(&PEER, r5).unwrap().state != State::Suspect
            || m.view(&PEER, d1).unwrap().state != State::Suspect
        {
            break;
        }
        if m.view(&PEER, r7)
            .is_some_and(|v| v.state == State::Validated)
        {
            checked += 1;
        }
        assert_eq!(
            ip.duplicate.map(|d| d.via),
            Some(r6),
            "at {}: the IP packets' copy stays (relay 7 {:?})",
            m.now,
            m.view(&PEER, r7).map(|v| v.state)
        );
        assert_eq!(ctl.duplicate.map(|d| d.via), Some(d2));
    }
    let (s6, s7) = (
        m.view(&PEER, r6).unwrap().srtt_ms,
        m.view(&PEER, r7).unwrap().srtt_ms,
    );
    println!("PN51: {checked} steps with relay 7 Validated (srtt {s7:?} ms against {s6:?})");
    assert!(
        checked >= 5,
        "relay 7 was Validated and could be chosen: {checked}"
    );
    assert!(s7 < s6, "and better");
}

/// §5 (d14): a path made Suspect only as the copy's path does not itself start
/// duplicating. The path in use recovers (its request is answered); the copy's path is
/// still Suspect, and nothing is copied anywhere, nor sent on the third path.
#[test]
fn a_path_suspect_only_as_the_copys_path_starts_no_copy() {
    let (mut m, others) = three_paths_gone_silent();
    let mut acts = Vec::new();
    let r0 =
        m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut acts)
            .expect("a route");
    let copy = r0.duplicate.expect("a copy").via;
    let best = requests(&acts)
        .into_iter()
        .find(|r| r.via == direct(them()))
        .expect("a request on the path in use");
    m.now += 20;
    let _ = m.answer(&best, me());
    assert_eq!(
        m.view(&PEER, direct(them())).unwrap().state,
        State::Validated
    );
    assert_eq!(m.view(&PEER, copy).unwrap().state, State::Suspect);
    for _ in 0..50 {
        let _ = m.run(m.now + 10);
        let mut acts = Vec::new();
        let r =
            m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut acts)
                .expect("a route");
        assert_eq!(r.primary.via, direct(them()));
        assert_eq!(r.duplicate, None, "at {}", m.now);
        assert!(requests(&acts).is_empty(), "{acts:?}");
    }
    assert!(others.iter().any(|a| direct(*a) == copy));
}

/// PN42 (d) (§7.3, d10): a lane record for a lane the report's session doesn't have is
/// ignored and counted; the record of a lane it has goes to the data loop, which judges it
/// against what it put on the wire (PN42 (a) to (c): k5-net's `tests/lane_records.rs`);
/// and the tag records of the same `REPORT` are still used. On a limited session the
/// whole `REPORT` is dropped.
#[test]
fn pn42d_a_lane_record_for_a_lane_the_session_does_not_have() {
    let mut m = validated();
    for _ in 0..20 {
        let _ =
            m.pm.send_data(&PEER, 0, 132, m.now, &mut m.rng, &mut Vec::new());
        m.run_live(m.now + 100, |_| Some(me()));
    }
    let tag = m.view(&PEER, direct(them())).unwrap().tag.expect("a tag");
    let lane = |lane| LaneRecord {
        lane,
        settled: 10,
        count: 11,
    };
    let body = Report {
        records: vec![ReportRecord {
            tag,
            rx_packets: 20,
            rx_bytes: 20 * 132,
            rx_rate: 4_000,
        }],
        lanes: vec![lane(0), lane(1), lane(7)],
    }
    .to_bytes()
    .unwrap();
    let c = m.pm.counters();
    let acts = m.ev(Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_REPORT,
        body: &body,
    });
    let lanes: Vec<&Action> = acts
        .iter()
        .filter(|a| matches!(a, Action::LaneRecord { .. }))
        .collect();
    assert_eq!(
        lanes,
        [&Action::LaneRecord {
            peer: PEER,
            session: S,
            lane: 0,
            settled: 10,
            count: 11
        }],
        "only the session's own lane"
    );
    assert_eq!(
        m.pm.counters().report_lane_unknown,
        c.report_lane_unknown + 2
    );
    assert_eq!(m.pm.counters().report_refused, c.report_refused);
    assert_eq!(
        acts.iter()
            .filter(|a| matches!(a, Action::Delivery { .. }))
            .count(),
        1,
        "the tag record is still used"
    );
}

/// PN46 (§7.1, d12): a kept path (its record was withdrawn) lives only on packets that
/// arrive from its own remote address. Packets stop arriving from there, while the
/// requests sent on it are still answered, from another address: those responses don't
/// count for it, and it is erased 30 seconds after the last packet from its own address;
/// nothing is sent there after.
#[test]
fn pn46_a_kept_path_lives_only_on_packets_from_its_own_address() {
    let elsewhere = pub4(9, 9, 9);
    let mut m = two_paths_gone_quiet(elsewhere);
    m.cand(PEER, S, 2, &[reflexive(0, elsewhere)]);
    // Traffic again (an IP packet from the other path every second), so both paths are
    // measured; one last packet from the kept path's own address.
    m.ip_in(PEER, S, direct(elsewhere));
    m.ev(Input::Packet {
        peer: PEER,
        session: S,
        lane: 0,
        via: direct(them()),
        len: 48,
        what: Carried::Empty,
    });
    let last = m.now;
    let erased0 = m.pm.counters().kept_erased;
    let mut from_elsewhere = 0;
    let mut after = Vec::new();
    while m.now < last + 40_000 {
        if m.now % 1_000 < 100 {
            m.ip_in(PEER, S, direct(elsewhere));
        }
        let acts = m.run(m.now + 100);
        let gone = m.view(&PEER, direct(them())).is_none();
        for r in requests(&acts) {
            if gone && r.via == direct(them()) {
                after.push(r);
            }
            // Every request is answered, from the other path's address.
            let pt = Probe::Response {
                token: r.token,
                tag: r.tag,
                observed: me(),
                req_len: (r.len + 32) as u16,
            }
            .to_vec();
            let c = m.pm.counters().response_accepted;
            m.ev(Input::Probe {
                peer: PEER,
                session: S,
                lane: 0,
                via: direct(elsewhere),
                len: 80,
                plaintext: &pt,
            });
            if r.via == direct(them()) && m.pm.counters().response_accepted > c {
                from_elsewhere += 1;
            }
        }
        if m.now < last + 29_900 {
            assert!(
                m.view(&PEER, direct(them())).is_some(),
                "kept until 30 s after the last packet from its address"
            );
        }
    }
    assert!(
        from_elsewhere > 0,
        "responses for the kept path's requests came from elsewhere and were accepted"
    );
    assert!(
        m.view(&PEER, direct(them())).is_none(),
        "erased though its requests were answered from elsewhere"
    );
    assert_eq!(m.pm.counters().kept_erased, erased0 + 1);
    assert!(after.is_empty(), "nothing sent there after: {after:?}");
}

/// PN47 (§7.1, d13): the hub-reported address is the IP reported by more hubs than any
/// other, by at least two; a tie for the most gives none. Four hubs, two reporting one IP
/// address and two another: none, and no reflexive candidate. A fifth hub reports the
/// first: three and two, the three's. A hub of the second side then reports the first too
/// (at its next keepalive, within 25 s): four and one, the four's. And with three hubs,
/// two and one: the two's; with two hubs that differ, one and one: none.
#[test]
fn pn47_the_hub_reported_address_is_the_pluralitys() {
    let one = Addr::v4([198, 18, 50, 50], 40000);
    let two = Addr::v4([198, 18, 60, 60], 40000);
    let reflexive = |m: &M| {
        m.pm.wanted_list(&PEER, Table::Pair)
            .unwrap_or_default()
            .into_iter()
            .filter(|r| r.kind == 2)
            .map(|r| r.addr)
            .collect::<Vec<_>>()
    };
    let mut m = behind_nat(&[1, 2, 3, 4]);
    m.peer(PEER, false, &[]);
    m.up(PEER, S, SessionKind::Normal, 1);
    hubs_answer(&mut m, 4_000, |h, _| if h <= 2 { one } else { two });
    assert_eq!(m.pm.hub_reported(L0), None, "two and two");
    assert_eq!(reflexive(&m), Vec::<Addr>::new(), "no reflexive candidate");
    // A fifth hub joins the first side.
    let mut id = [0u8; 16];
    id[0] = 5;
    m.peer(id, true, &[Addr::v4([198, 19, 0, 5], 7000)]);
    m.up(id, 0x55, SessionKind::Normal, 1);
    let until = m.now + 4_000;
    hubs_answer(
        &mut m,
        until,
        |h, _| if h == 3 || h == 4 { two } else { one },
    );
    assert_eq!(m.pm.hub_reported(L0), Some(one), "three and two");
    assert_eq!(reflexive(&m), vec![one]);
    // Hub 4 joins the first side as well.
    let until = m.now + 30_000;
    hubs_answer(&mut m, until, |h, _| if h == 3 { two } else { one });
    assert_eq!(m.pm.hub_reported(L0), Some(one), "four and one");
    assert_eq!(reflexive(&m), vec![one]);
    // Two and one, three hubs.
    let mut m = behind_nat(&[1, 2, 3]);
    hubs_answer(&mut m, 4_000, |h, _| if h == 3 { one } else { two });
    assert_eq!(m.pm.hub_reported(L0), Some(two), "two and one");
    // One and one, two hubs.
    let mut m = behind_nat(&[1, 2]);
    hubs_answer(&mut m, 4_000, |h, _| if h == 1 { one } else { two });
    assert_eq!(m.pm.hub_reported(L0), None, "one and one");
}

/// `packets` records `n` packets of one path at one instant exactly as `n` calls of
/// `packet` do (the data loop records each batch's packets of a path at once): the same
/// reports, sent at the same instants with the same counts and rates, and the same paths.
#[test]
fn a_batch_of_packets_counts_as_each_of_them() {
    let tag = [7, 7, 7, 7];
    let setup = || {
        let mut m = M::member();
        m.up(PEER, S, SessionKind::Normal, 1);
        let req = Probe::Request {
            token: [1; 8],
            tag,
            len: wire::PROBE_MIN,
        }
        .to_vec();
        m.ev(Input::Probe {
            peer: PEER,
            session: S,
            lane: 0,
            via: direct(them()),
            len: 80,
            plaintext: &req,
        });
        m
    };
    let (mut each, mut batch) = (setup(), setup());
    let sizes = [1000usize, 1400, 80, 1];
    type Sent = Vec<(u64, Vec<u8>)>;
    let mut reports: (Sent, Sent) = (Vec::new(), Vec::new());
    for k in 0..400u64 {
        let now = k * 10;
        each.now = now;
        batch.now = now;
        // A batch of 0 to 3 packets (and a step with none).
        let n = (k % 5).min(3) as usize;
        let mut moved = false;
        for len in &sizes[..n] {
            moved |= each
                .pm
                .packet(PEER, S, 0, direct(them()), *len, Carried::Ip, now);
        }
        let bytes: usize = sizes[..n].iter().sum();
        let moved_batch = batch.pm.packets(
            PEER,
            S,
            0,
            direct(them()),
            n as u64,
            bytes as u64,
            Carried::Ip,
            now,
        );
        assert_eq!(moved, moved_batch, "at {now}: the same deadline news");
        for (m, out) in [(&mut each, &mut reports.0), (&mut batch, &mut reports.1)] {
            for (_, ctype, body) in controls(&m.run(now)) {
                if ctype == wire::CTYPE_REPORT {
                    out.push((now, body));
                }
            }
        }
        assert_eq!(
            each.pm.paths(&PEER, now),
            batch.pm.paths(&PEER, now),
            "at {now}"
        );
    }
    assert!(
        reports.0.len() >= 4,
        "reports were sent: {}",
        reports.0.len()
    );
    assert_eq!(reports.0, reports.1, "the same reports");
    let last = Report::parse(&reports.0.last().unwrap().1).expect("a report");
    assert!(
        last.records
            .iter()
            .any(|r| r.tag == tag && r.rx_packets > 0),
        "they count the packets: {last:?}"
    );
}

/// Control §6.3 rule 5, in the direction data comes IN: data that arrives
/// on a kind of path whose lease is out may not be delivered; on the other kind it may.
/// One case for each kind of path out, and the peer this machine doesn't know.
#[test]
fn data_in_follows_the_lease_of_its_kind_of_path() {
    let mut m = M::member();
    let d = direct(them());
    let r = Via::Relayed(RelayId(7));
    // A new peer starts with both leases in (the caller sets them).
    assert!(m.pm.data_in(&PEER, &d) && m.pm.data_in(&PEER, &r));
    // The direct lease out, the relayed in (a role's lease is the shorter).
    m.ev(Input::Lease {
        peer: PEER,
        direct: false,
        relayed: true,
    });
    assert!(
        !m.pm.data_in(&PEER, &d),
        "data in on a direct path with its lease out"
    );
    assert!(m.pm.data_in(&PEER, &r));
    assert_eq!(m.pm.leases(&PEER), (false, true));
    // The relayed lease out, the direct in.
    m.ev(Input::Lease {
        peer: PEER,
        direct: true,
        relayed: false,
    });
    assert!(m.pm.data_in(&PEER, &d));
    assert!(
        !m.pm.data_in(&PEER, &r),
        "data in on a relayed path with its lease out"
    );
    // A peer it doesn't know: nothing.
    assert!(!m.pm.data_in(&[9; 16], &d) && !m.pm.data_in(&[9; 16], &r));
    assert_eq!(m.pm.leases(&[9; 16]), (false, false));
}

/// The whole UDP payloads of the requests among `acts` on `via` that are larger than the
/// smallest (§8's size probes and the 5-second measurement at the current size).
fn sized(acts: &[Action], via: Via) -> Vec<usize> {
    requests(acts)
        .iter()
        .filter(|r| r.via == via && r.len + 32 > wire::PROBE_WIRE_MIN)
        .map(|r| r.len + 32)
        .collect()
}

/// §6 and §8 (Relay §5): a hub probes upward on its path to a member though that session
/// has no IP traffic; a member never size-probes its path to a hub.
#[test]
fn a_hub_raises_its_path_to_a_member_and_a_member_never_its_path_to_a_hub() {
    let mut h = M::new(Config {
        hub: true,
        ..Config::default()
    });
    h.ev(Input::Locals(&[local(1, 0, me())]));
    h.peer(PEER, false, &[]);
    h.up(PEER, S, SessionKind::Normal, 1);
    h.cand(PEER, S, 1, &[host(0, them())]);
    h.validate(PEER, S, them());
    // The leg carries 1440 and no more.
    let acts = h.run_live(h.now + 10_000, |r| (r.len + 32 <= 1440).then(me));
    assert_eq!(
        sized(&acts, direct(them())),
        [1408, 1440, 1472, 1472, 1472],
        "the ladder from 1232; 1472 three times, then not for 10 minutes"
    );
    assert_eq!(h.view(&PEER, direct(them())).unwrap().size, 1440);
    assert_eq!(h.pm.confirmed_size(&PEER), Some(1440));

    // A member, with traffic to another peer: its path to the hub stays at 1232.
    let hub_at = pub4(1, 1, 7000);
    let mut m = validated();
    m.peer(HUB, true, &[hub_at]);
    m.up(HUB, S + 1, SessionKind::Normal, 1);
    m.validate(HUB, S + 1, hub_at);
    let acts = m.run_live(m.now + 10_000, |_| Some(me()));
    assert!(sized(&acts, direct(hub_at)).is_empty(), "{acts:?}");
    assert_eq!(m.view(&HUB, direct(hub_at)).unwrap().size, 1232);
    assert!(
        !sized(&acts, direct(them())).is_empty(),
        "the pair's own path is raised"
    );
}

/// Relay §5: a relayed path is never larger than the hub's figure. A larger figure is
/// reached by the path's own probes; a smaller one lowers the path at once.
#[test]
fn a_relayed_paths_size_is_capped_by_the_hubs_figure() {
    let mut m = validated();
    let relayed = Via::Relayed(RelayId(5));
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1232,
    });
    m.validate_relay();
    let live = |r: &Req| {
        Some(if matches!(r.via, Via::Relayed(_)) {
            Addr::ZERO
        } else {
            me()
        })
    };
    let acts = m.run_live(m.now + 10_000, live);
    assert!(
        sized(&acts, relayed).is_empty(),
        "nothing above a figure of 1232"
    );
    assert_eq!(m.view(&PEER, relayed).unwrap().size, 1232);
    m.ev(Input::RelaySize {
        peer: PEER,
        relay: RelayId(5),
        size: 1440,
    });
    assert_eq!(
        m.view(&PEER, relayed).unwrap().size,
        1232,
        "a larger figure raises nothing by itself"
    );
    let acts = m.run_live(m.now + 10_000, live);
    let s = sized(&acts, relayed);
    assert!(s.contains(&1408) && s.contains(&1440), "{s:?}");
    assert_eq!(s.iter().max(), Some(&1440), "never above the figure: {s:?}");
    assert_eq!(m.view(&PEER, relayed).unwrap().size, 1440);
    m.ev(Input::RelaySize {
        peer: PEER,
        relay: RelayId(5),
        size: 1408,
    });
    assert_eq!(
        m.view(&PEER, relayed).unwrap().size,
        1408,
        "lowered at once"
    );
    // A direct path is not bounded by it: it reached 1472.
    assert_eq!(m.view(&PEER, direct(them())).unwrap().size, 1472);
}

/// Relay §5: "a peer uses the smaller of the hub's figure and what its own probes
/// confirm", and a machine's paths never go above its own ceiling (`max_size`, what its
/// lane's buffers hold). A grant of 4000 to a member whose ceiling is 1472 starts the
/// relayed path at 1472, its probes never ask for more, and a figure raised later
/// changes nothing.
#[test]
fn a_relayed_path_never_starts_above_the_members_ceiling() {
    let mut m = validated();
    assert_eq!(m.pm.config().max_size, 1472);
    let relayed = Via::Relayed(RelayId(5));
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 4000,
    });
    assert_eq!(
        m.view(&PEER, relayed).unwrap().size,
        1472,
        "the member's ceiling, not the grant's 4000"
    );
    m.validate_relay();
    let live = |r: &Req| {
        Some(if matches!(r.via, Via::Relayed(_)) {
            Addr::ZERO
        } else {
            me()
        })
    };
    let acts = m.run_live(m.now + 10_000, live);
    let s = sized(&acts, relayed);
    assert!(s.iter().all(|x| *x <= 1472), "nothing above 1472: {s:?}");
    assert_eq!(m.view(&PEER, relayed).unwrap().size, 1472);
    m.ev(Input::RelaySize {
        peer: PEER,
        relay: RelayId(5),
        size: 8944,
    });
    let acts = m.run_live(m.now + 10_000, live);
    let s = sized(&acts, relayed);
    assert!(s.iter().all(|x| *x <= 1472), "nothing above 1472: {s:?}");
    assert_eq!(m.view(&PEER, relayed).unwrap().size, 1472);
    // A figure below the ceiling still lowers it at once.
    m.ev(Input::RelaySize {
        peer: PEER,
        relay: RelayId(5),
        size: 1408,
    });
    assert_eq!(m.view(&PEER, relayed).unwrap().size, 1408);
}

/// A member's roster path to a hub that went to Probing while the hub was gone
/// (its schedule at the 60-second gap) sends a request at once when a new normal session
/// with the hub comes up (§3: the first request goes with CONF), under that session, and
/// is Validated by its answer; unanswered, the next follows at the 1-second gap.
#[test]
fn a_new_hub_session_probes_its_roster_path_at_once() {
    let hub_addr = Addr::v4([198, 19, 0, 9], 7000);
    let via = direct(hub_addr);
    for answered in [true, false] {
        let mut m = M::member();
        m.peer(HUB, true, &[hub_addr]);
        m.up(HUB, 0x50, SessionKind::Normal, 1);
        // The hub never answers: the path stays in Probing and its schedule reaches the
        // 60-second gap.
        let mut times = Vec::new();
        while m.now < 200_000 {
            let a = m.run(m.now + 100);
            if requests(&a).iter().any(|r| r.via == via) {
                times.push(m.now);
            }
        }
        assert!(!times.is_empty(), "the roster path is probed");
        let gaps: Vec<u64> = times.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(
            gaps.last().is_some_and(|g| *g >= 59_900),
            "at the 60-second gap: {times:?}"
        );
        assert_eq!(m.view(&HUB, via).unwrap().state, State::Probing);
        // A new session with the hub (the hub came back).
        m.now = 200_500;
        let mut acts = m.up(HUB, 0x51, SessionKind::Normal, 1);
        acts.extend(m.run(m.now));
        let r = requests(&acts)
            .into_iter()
            .find(|r| r.via == via)
            .expect("a request on the roster path at once");
        assert_eq!(r.session, 0x51, "under the new session");
        if answered {
            m.now += 5;
            m.answer(&r, me());
            assert_eq!(m.view(&HUB, via).unwrap().state, State::Validated);
        } else {
            let acts = m.run(m.now + 1_000);
            assert!(
                requests(&acts)
                    .iter()
                    .any(|r| r.via == via && r.session == 0x51),
                "the next at the 1-second gap"
            );
        }
    }
}

/// Paths §9: "a machine remembers the direct address it last had Validated, by a token
/// round trip on a normal session, for lane 0 of each peer": a hub is a peer like any
/// other (PN54 has M hold a hint for the hub H, "the same" as for the member P). A member
/// whose direct lane-0 path to a hub is Validated on a normal session writes the hint.
#[test]
fn a_member_writes_a_hint_for_a_hub_whose_direct_path_it_validates() {
    let h_addr = Addr::v4([198, 18, 0, 10], 5000);
    let mut m = M::member();
    m.peer(HUB, true, &[h_addr]);
    m.up(HUB, S, SessionKind::Normal, 1);
    let via = direct(h_addr);
    let mut writes = Vec::new();
    for _ in 0..100 {
        let acts = m.run(m.now + 100);
        if let Some(r) = requests(&acts)
            .into_iter()
            .find(|r| r.peer == HUB && r.via == via)
        {
            m.now += 10;
            for a in m.answer(&r, me()) {
                if let Action::WriteHint { peer, hint } = a {
                    writes.push((peer, hint.addr));
                }
            }
            break;
        }
    }
    assert_eq!(
        m.view(&HUB, via).map(|v| v.state),
        Some(State::Validated),
        "the hub's direct path Validated"
    );
    assert_eq!(
        writes,
        vec![(HUB, h_addr)],
        "the hint for the hub, written then"
    );
    assert_eq!(m.pm.hint(&HUB, m.now).map(|(h, _)| h.addr), Some(h_addr));
}

/// PN54 (paths draft 22, §9; K5P draft 75, N79), the reference's record
/// `pn54-hint-own-suspension`: M holds a hint for P, a member that is not a hub, and one
/// for the hub H. A notice against M comes into force at M: the daemon erases what it
/// holds of P with its pair key (the node's `Forget`, here `PeerGone`), and P's hint goes
/// in that step; H's is kept. At the reinstate P is back with no hint: M's INIT to P goes
/// on the relayed path through H only, nothing to P's old address; and when a direct
/// path to it is Validated on the normal session that follows, its hint is written again.
#[test]
fn pn54_a_hint_goes_with_the_pair_key_erased_for_the_machines_own_suspension() {
    let p_addr = Addr::v4([198, 51, 100, 20], 51820);
    let h_addr = Addr::v4([198, 18, 0, 10], 5000);
    const SH: u32 = 0x20;
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    m.cand(PEER, S, 1, &[host(0, p_addr)]);
    m.validate(PEER, S, p_addr);
    // H's hint: M's key store gives it at H's `PeerUp`, as it would one it holds (M
    // writes one for a hub as for a member, §9:
    // `a_member_writes_a_hint_for_a_hub_whose_direct_path_it_validates`).
    m.ev(Input::PeerUp {
        peer: HUB,
        hub: true,
        roster: &[h_addr],
        hint: Some((
            Hint {
                addr: h_addr,
                kind: wire::CandKind::Host,
            },
            0,
        )),
    });
    m.up(HUB, SH, SessionKind::Normal, 1);
    let hint = |m: &M, peer: &PeerId| m.pm.hint(peer, m.now).map(|(h, _)| h.addr);
    assert_eq!(hint(&m, &PEER), Some(p_addr), "M's hint for P");
    assert_eq!(hint(&m, &HUB), Some(h_addr), "M's hint for H");
    // 300,000 ms: the notice against M in force at M.
    m.now = 300_000;
    let acts = m.ev(Input::PeerGone { peer: PEER });
    // (The hub's path, due since 0 ms, is probed in the same step: nothing of P's.)
    let erased: Vec<&Action> = acts
        .iter()
        .filter(|a| matches!(a, Action::EraseHint { .. }))
        .collect();
    assert_eq!(
        erased,
        [&Action::EraseHint { peer: PEER }],
        "P's hint, in that step, and not H's"
    );
    assert_eq!(hint(&m, &PEER), None);
    assert_eq!(hint(&m, &HUB), Some(h_addr), "H's hint is kept");
    // 360,000 ms: the reinstate. P is back with no hint (the key file erased it), and
    // the hub's grant gives the relayed path.
    m.now = 360_000;
    m.peer(PEER, false, &[]);
    m.ev(Input::RelayUp {
        peer: PEER,
        relay: RelayId(5),
        hub: HUB,
        lane: 0,
        size: 1422,
    });
    let t = m.pm.init_targets(&PEER, m.now);
    assert_eq!(
        t.relayed,
        Some(RelayId(5)),
        "M's INIT to P goes relayed via H"
    );
    assert!(
        t.direct.is_empty(),
        "nothing to P's old address: {:?}",
        t.direct
    );
    // The normal session that follows; a direct path to P Validated on it (362,000 ms).
    m.now = 361_900;
    let s2 = S + 1;
    m.up(PEER, s2, SessionKind::Normal, 1);
    m.ip_in(PEER, s2, Via::Relayed(RelayId(5)));
    m.cand(PEER, s2, 1, &[host(0, p_addr)]);
    m.validate(PEER, s2, p_addr);
    assert_eq!(hint(&m, &PEER), Some(p_addr), "P's hint written again");
    assert_eq!(hint(&m, &HUB), Some(h_addr));
}

// ---------------------------------------------------------------------------------------
// Paths drafts 29 and 30: a member whose NAT gives it another address (§6, §7.1, §9;
// PN57 to PN61).
// ---------------------------------------------------------------------------------------

/// Hub `h` of [`behind_nat`]: its id, its session, and M's path to its roster address.
fn hub_id(h: u8) -> PeerId {
    let mut id = [0u8; 16];
    id[0] = h;
    id
}
fn hub_session(h: u8) -> u32 {
    0x50 + u32::from(h) - 1
}
fn hub_via(h: u8) -> Via {
    direct(Addr::v4([198, 19, 0, h], 7000))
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

/// Runs `m` to `until` as [`timed`] does, answering each request for which `answer` gives
/// an `observed` address 2 ms after it went (every packet 1 ms on its way), and the
/// requests those answers lead to.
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
            // Answered even if that is after `until`: the clock moves past it.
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

/// The requests to `peer` on `via` in a log, by instant.
fn req_times(log: &[(u64, Action)], peer: PeerId, via: Via) -> Vec<u64> {
    reqs_in(log)
        .into_iter()
        .filter(|(_, r)| r.peer == peer && r.via == via)
        .map(|(t, _)| t)
        .collect()
}

/// The `CAND`s sent to `peer` in a log, with their instants.
fn cands_to(log: &[(u64, Action)], peer: PeerId) -> Vec<(u64, wire::Cand)> {
    log.iter()
        .filter_map(|(t, a)| match a {
            Action::SendControl {
                peer: p,
                ctype,
                body,
                ..
            } if *p == peer && *ctype == wire::CTYPE_CAND => {
                Some((*t, wire::Cand::parse(body).expect("a CAND")))
            }
            _ => None,
        })
        .collect()
}

/// The new lists sent to `peer` in a log: the first sending of each `gen` (not its
/// resends, §7.1), with its instant.
fn new_lists(log: &[(u64, Action)], peer: PeerId) -> Vec<(u64, wire::Cand)> {
    let mut out: Vec<(u64, wire::Cand)> = Vec::new();
    for (t, c) in cands_to(log, peer) {
        if out.last().is_none_or(|(_, x)| x.generation != c.generation) {
            out.push((t, c));
        }
    }
    out
}

/// The reflexive records of a list.
fn reflexives(c: &wire::Cand) -> Vec<Addr> {
    c.records
        .iter()
        .filter(|r| r.kind == 2)
        .map(|r| r.addr)
        .collect()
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

/// A member behind a NAT ([`behind_nat`]) whose hubs see it at `x1`: its paths to them
/// Validated, `x1` its hub-reported address and its list sent; each hub's next keepalive
/// answered with `x1` 2 ms after it went, and then each hub's probe after the list
/// arrived. Returns the instant at which M's last request to the first hub went; the
/// clock is at most 100 ms after it.
fn settled(hubs: &[u8], x1: Addr) -> (M, u64) {
    let mut m = behind_nat(hubs);
    hubs_answer(&mut m, 2_000, |_, _| x1);
    assert_eq!(m.pm.hub_reported(L0), Some(x1));
    let mut log = Vec::new();
    let t0 = loop {
        assert!(m.now < 60_000, "no keepalive to the first hub");
        let end = m.now + 100;
        live(&mut m, end, &mut log, &|r| (r.peer[0] < 0x10).then_some(x1));
        if let Some(t) = req_times(&log, hub_id(hubs[0]), hub_via(hubs[0])).last()
            && m.now >= t + 2
        {
            break *t;
        }
    };
    for h in hubs {
        hub_request(&mut m, *h);
    }
    (m, t0)
}

/// PN57 (§6, paths draft 29): a busy member's address changes at its NAT (the same IP,
/// another port), and it learns it within 25 seconds: its request to its hub goes at
/// 25 s though it sent the hub a control frame at 5, 10, 15 and 20 s.
#[test]
fn pn57_a_busy_members_new_address_is_learnt_within_25_seconds() {
    let x1 = Addr::v4([198, 18, 50, 50], 40001);
    let x2 = Addr::v4([198, 18, 50, 50], 40002);
    let (mut m, t0) = settled(&[1], x1);
    let h = hub_id(1);
    let mut log = Vec::new();
    for k in 1..=4u64 {
        timed(&mut m, t0 + 5_000 * k, &mut log);
        let mut out = Vec::new();
        let now = m.now;
        m.pm.send_control(
            &h,
            hub_session(1),
            Sending::Control,
            now,
            &mut m.rng,
            &mut out,
        )
        .expect("a path to the hub");
        log.extend(out.into_iter().map(|a| (now, a)));
        // H answers within 2 ms while what it sends reaches M (until 11 s).
        if m.now < t0 + 11_000 {
            timed(&mut m, now + 2, &mut log);
            let at = m.now;
            let _ =
                m.pm.packet(h, hub_session(1), 0, hub_via(1), 64, Carried::Control, at);
        }
    }
    timed(&mut m, t0 + 25_000, &mut log);
    let reqs: Vec<(u64, Req)> = reqs_in(&log)
        .into_iter()
        .filter(|(_, r)| r.peer == h)
        .collect();
    assert_eq!(
        reqs.iter().map(|(t, _)| t - t0).collect::<Vec<_>>(),
        vec![25_000],
        "one request to the hub, at 25 s, though a control frame went there at 20 s"
    );
    let r = reqs[0].1;
    assert_eq!(r.len, wire::PROBE_MIN, "of the smallest size");
    assert_eq!(r.via, hub_via(1));
    let c = m.pm.counters();
    timed(&mut m, t0 + 25_002, &mut log);
    let acts = m.answer(&r, x2);
    log.extend(acts.into_iter().map(|a| (t0 + 25_002, a)));
    assert_eq!(
        m.pm.counters().response_accepted,
        c.response_accepted + 1,
        "its IP is M's"
    );
    assert_eq!(m.pm.counters().response_address, c.response_address);
    assert_eq!(m.pm.hub_reported(L0), Some(x2));
    let lists: Vec<(u64, Vec<Addr>)> = new_lists(&log, h)
        .into_iter()
        .map(|(t, c)| (t - t0, reflexives(&c)))
        .collect();
    assert_eq!(
        lists,
        vec![(25_002, vec![x2])],
        "the list, rebuilt and sent at once"
    );
}

/// PN58 (§6, paths draft 29): a request with the handshake K5P's `DEAD_AFTER` starts with
/// the hub at 17 s, sealed under the session M holds; none with a resend of that
/// handshake; and the next keepalive 25 seconds after it, not at 25 s.
#[test]
fn pn58_a_request_goes_with_the_handshake_dead_after_starts() {
    let x1 = Addr::v4([198, 18, 50, 50], 40001);
    let x2 = Addr::v4([198, 18, 50, 50], 40002);
    let (mut m, t0) = settled(&[1], x1);
    let h = hub_id(1);
    let mut log = Vec::new();
    timed(&mut m, t0 + 17_000, &mut log);
    assert_eq!(req_times(&log, h, hub_via(1)), Vec::<u64>::new());
    m.pm.handshake_started(&h, 0xA001);
    timed(&mut m, t0 + 17_000, &mut log);
    let reqs: Vec<(u64, Req)> = reqs_in(&log)
        .into_iter()
        .filter(|(_, r)| r.peer == h)
        .collect();
    assert_eq!(
        reqs.iter().map(|(t, _)| t - t0).collect::<Vec<_>>(),
        vec![17_000],
        "a request with the first INIT"
    );
    let r = reqs[0].1;
    assert_eq!(
        r.session,
        hub_session(1),
        "sealed under the session M holds"
    );
    assert_eq!(r.len, wire::PROBE_MIN, "of the smallest size");
    timed(&mut m, t0 + 17_002, &mut log);
    let acts = m.answer(&r, x2);
    log.extend(acts.into_iter().map(|a| (t0 + 17_002, a)));
    assert_eq!(m.pm.hub_reported(L0), Some(x2));
    let lists: Vec<(u64, Vec<Addr>)> = new_lists(&log, h)
        .into_iter()
        .map(|(t, c)| (t - t0, reflexives(&c)))
        .collect();
    assert_eq!(
        lists,
        vec![(17_002, vec![x2])],
        "the list, rebuilt and sent"
    );
    // A resend of that handshake sends none.
    timed(&mut m, t0 + 18_000, &mut log);
    m.pm.handshake_started(&h, 0xA001);
    live(&mut m, t0 + 42_000, &mut log, &|r| {
        (r.peer == h).then_some(x2)
    });
    assert_eq!(
        req_times(&log, h, hub_via(1))
            .iter()
            .map(|t| t - t0)
            .collect::<Vec<_>>(),
        vec![17_000, 42_000],
        "none with the resend, and none at 25 s: the 25 seconds count from 17 s"
    );
}

/// M of PN59 and PN60: [`settled`] with one hub, and a member PEER with traffic whose
/// one path is the relayed path through that hub, Validated.
fn with_relayed_pair(x1: Addr) -> (M, u64) {
    let (mut m, t0) = settled(&[1], x1);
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
    let relayed = Via::Relayed(RelayId(5));
    let mut log = Vec::new();
    let end = m.now + 1_000;
    live(&mut m, end, &mut log, &|r| {
        (r.via == relayed).then_some(Addr::ZERO)
    });
    assert_eq!(m.view(&PEER, relayed).unwrap().state, State::Validated);
    (m, t0)
}

/// PN59 (§9, paths draft 29): relaying starts again as soon as the hub has the new
/// address. M's relayed path through H has gone to Probing; the first request from H
/// after M sent it a new list starts that path's probing schedule again, from its first
/// request; a second request from H, for the same list, does not.
#[test]
fn pn59_relaying_starts_again_when_the_hub_probes_after_a_new_list() {
    let x1 = Addr::v4([198, 18, 50, 50], 40001);
    let x2 = Addr::v4([198, 18, 60, 60], 40002);
    let (mut m, t0) = with_relayed_pair(x1);
    let h = hub_id(1);
    let relayed = Via::Relayed(RelayId(5));
    // Nothing through H is answered now: the relayed path goes to Probing.
    let mut log = Vec::new();
    while m.view(&PEER, relayed).unwrap().state != State::Probing {
        assert!(m.now < t0 + 20_000, "the relayed path still not in Probing");
        let end = m.now + 100;
        timed(&mut m, end, &mut log);
    }
    // M's request to H at 25 s, answered with the new address: the list goes at once.
    live(&mut m, t0 + 25_002, &mut log, &|r| {
        (r.peer == h).then_some(x2)
    });
    assert_eq!(m.pm.hub_reported(L0), Some(x2));
    let lists: Vec<(u64, Vec<Addr>)> = new_lists(&log, h)
        .into_iter()
        .map(|(t, c)| (t - t0, reflexives(&c)))
        .collect();
    assert_eq!(lists, vec![(25_002, vec![x2])], "the new list");
    let before = req_times(&log, PEER, relayed);
    // H applies it and probes x2: its request reaches M at 25.004 s.
    timed(&mut m, t0 + 25_004, &mut log);
    let acts = hub_request(&mut m, 1);
    log.extend(acts.into_iter().map(|a| (t0 + 25_004, a)));
    timed(&mut m, t0 + 29_000, &mut log);
    let after: Vec<u64> = req_times(&log, PEER, relayed)
        .into_iter()
        .filter(|t| *t >= t0 + 25_004)
        .map(|t| t - t0)
        .collect();
    assert_eq!(
        after,
        vec![25_004, 25_304, 25_604, 26_604, 28_604],
        "the schedule from its first request (before: {before:?})"
    );
    // A second request from H, for the same list: nothing is started again.
    let acts = hub_request(&mut m, 1);
    log.extend(acts.into_iter().map(|a| (t0 + 29_000, a)));
    timed(&mut m, t0 + 32_000, &mut log);
    let later: Vec<u64> = req_times(&log, PEER, relayed)
        .into_iter()
        .filter(|t| *t >= t0 + 29_000)
        .map(|t| t - t0)
        .collect();
    assert_eq!(
        later,
        Vec::<u64>::new(),
        "once for each new list: next at 32.604 s"
    );
}

/// PN59's rule on a relayed path that is Validated (§9, paths draft 29): the hub's first
/// request after a new list sends a request on it at once.
#[test]
fn pn59_a_validated_relayed_path_is_asked_at_once() {
    let x1 = Addr::v4([198, 18, 50, 50], 40001);
    let x2 = Addr::v4([198, 18, 60, 60], 40002);
    let (mut m, t0) = with_relayed_pair(x1);
    let h = hub_id(1);
    let relayed = Via::Relayed(RelayId(5));
    let mut log = Vec::new();
    let answer = |r: &Req| {
        if r.via == relayed {
            Some(Addr::ZERO)
        } else {
            (r.peer == h).then_some(x2)
        }
    };
    live(&mut m, t0 + 25_002, &mut log, &answer);
    assert_eq!(m.view(&PEER, relayed).unwrap().state, State::Validated);
    assert_eq!(new_lists(&log, h).len(), 1, "the new list");
    // H's request comes at an instant at which nothing is due on the relayed path.
    let at = t0 + 25_003;
    timed(&mut m, at, &mut log);
    assert!(
        !req_times(&log, PEER, relayed).contains(&at),
        "nothing of its own at that instant"
    );
    let acts = hub_request(&mut m, 1);
    log.extend(acts.into_iter().map(|a| (at, a)));
    timed(&mut m, at, &mut log);
    assert!(
        req_times(&log, PEER, relayed).contains(&at),
        "a request at once on the Validated relayed path"
    );
}

/// PN60 (§7.1, §9; paths draft 30): the NAT gives the member another IP address, with
/// one hub. The hub's response fails the address check and is its report: the list is
/// rebuilt and sent at once with the new address as its one reflexive record, and the
/// old one is not in it (the candidate for that hub alone ended with that response).
/// The next request is answered with the new address and accepted.
#[test]
fn pn60_a_new_ip_with_one_hub_leaves_the_old_address_out() {
    let x1 = Addr::v4([198, 18, 50, 50], 40001);
    let x2 = Addr::v4([198, 18, 60, 60], 40002);
    let (mut m, t0) = settled(&[1], x1);
    let h = hub_id(1);
    let mut log = Vec::new();
    let c = m.pm.counters();
    live(&mut m, t0 + 25_002, &mut log, &|r| {
        (r.peer == h).then_some(x2)
    });
    assert_eq!(
        req_times(&log, h, hub_via(1))
            .iter()
            .map(|t| t - t0)
            .collect::<Vec<_>>(),
        vec![25_000]
    );
    assert_eq!(
        m.pm.counters().response_address,
        c.response_address + 1,
        "PN26"
    );
    assert_eq!(
        m.view(&h, hub_via(1)).unwrap().state,
        State::Validated,
        "it authenticated on the path"
    );
    assert_eq!(m.pm.hub_reported(L0), Some(x2), "the one hub's report");
    let lists: Vec<(u64, Vec<Addr>)> = new_lists(&log, h)
        .into_iter()
        .map(|(t, c)| (t - t0, reflexives(&c)))
        .collect();
    assert_eq!(
        lists,
        vec![(25_002, vec![x2])],
        "at once, and x1 not in it: no candidate for the hub alone"
    );
    // The next request, at 50 s, is answered with x2 and accepted.
    let c = m.pm.counters();
    live(&mut m, t0 + 50_002, &mut log, &|r| {
        (r.peer == h).then_some(x2)
    });
    assert_eq!(m.pm.counters().response_accepted, c.response_accepted + 1);
    assert_eq!(m.pm.counters().response_address, c.response_address);
    assert_eq!(
        new_lists(&log, h).len(),
        1,
        "the list stays as it is: {:?}",
        new_lists(&log, h)
    );
}

/// PN61 (§7.1, paths draft 30): two hubs, and the NAT gives the member another IP address.
/// H1's report changes at 25.002 s: H2 is asked at once, and no list goes; H2's report
/// changes at 25.004 s: H1 is asked; H1 answers at 25.006 s, and the list goes then to
/// both hubs with the new address its one reflexive record. H2's request due at 35 s
/// does not go.
#[test]
fn pn61_two_hubs_move_the_address_when_both_have_answered() {
    let x1 = Addr::v4([198, 18, 50, 50], 40001);
    let x2 = Addr::v4([198, 18, 60, 60], 40002);
    let (mut m, t0) = settled(&[1, 2], x1);
    let (h1, h2) = (hub_id(1), hub_id(2));
    let mut log = Vec::new();
    // M's last request to H2 at 10 s (a handshake with it starts then, §6).
    timed(&mut m, t0 + 10_000, &mut log);
    m.pm.handshake_started(&h2, 0xB001);
    live(&mut m, t0 + 10_002, &mut log, &|r| {
        (r.peer[0] < 0x10).then_some(x1)
    });
    assert_eq!(
        req_times(&log, h2, hub_via(2))
            .iter()
            .map(|t| t - t0)
            .collect::<Vec<_>>(),
        vec![10_000]
    );
    // From 11 s the hubs see x2.
    let from = log.len();
    live(&mut m, t0 + 36_000, &mut log, &|r| {
        (r.peer[0] < 0x10).then_some(x2)
    });
    let to = |h: u8| -> Vec<u64> {
        req_times(&log[from..], hub_id(h), hub_via(h))
            .iter()
            .map(|t| t - t0)
            .collect()
    };
    assert_eq!(
        to(1),
        vec![25_000, 25_004],
        "H1: its own at 25 s, then asked"
    );
    assert_eq!(
        to(2),
        vec![25_002],
        "H2: asked at 25.002 s, and nothing at 35 s"
    );
    assert_eq!(m.pm.hub_reported(L0), Some(x2));
    for h in [h1, h2] {
        let lists: Vec<(u64, Vec<Addr>)> = new_lists(&log[from..], h)
            .into_iter()
            .map(|(t, c)| (t - t0, reflexives(&c)))
            .collect();
        assert_eq!(
            lists,
            vec![(25_006, vec![x2])],
            "one list to {}, when both hubs have answered",
            h[0]
        );
    }
}

/// Paths §6 (draft 29, said): the probe of the path in use when the peer's list changes
/// is sent on a session with a hub too, at the hub's end: it is how a hub leaves an
/// address a member has left (§9).
#[test]
fn a_hub_probes_the_path_in_use_when_a_members_list_changes() {
    let mut h = M::new(Config {
        hub: true,
        ..Config::default()
    });
    h.ev(Input::Locals(&[local(1, 0, me())]));
    h.peer(PEER, false, &[]);
    h.up(PEER, S, SessionKind::Normal, 1);
    let x1 = pub4(50, 50, 40001);
    let x2 = pub4(60, 60, 40002);
    h.cand(PEER, S, 1, &[reflexive(0, x1)]);
    h.validate(PEER, S, x1);
    let now = h.now;
    let r =
        h.pm.forward_route(&PEER, 0, now)
            .expect("a path to the member");
    assert_eq!(r.primary.via, direct(x1), "x1 is the path in use");
    h.now += 5_000;
    let mut log = Vec::new();
    let now = h.now;
    timed(&mut h, now, &mut log);
    let smallest_on_x1 = |acts: &[Action]| {
        requests(acts)
            .iter()
            .any(|r| r.via == direct(x1) && r.len == wire::PROBE_MIN)
    };
    let due: Vec<Action> = log
        .iter()
        .filter(|(t, _)| *t == now)
        .map(|(_, a)| a.clone())
        .collect();
    assert!(!smallest_on_x1(&due), "none of its own at that instant");
    let acts = h.cand(PEER, S, 2, &[reflexive(0, x2)]);
    assert!(
        smallest_on_x1(&acts),
        "a request of the smallest size on the path in use at once: {:?}",
        requests(&acts)
    );
}

/// EN19 (relay draft 27, §3 "The same `set_no`"), the paths' half: a grant repeated with
/// the same `set_no` starts the probing schedule again, from its first request, on each of
/// the set's relayed paths in Probing; a path of it that is Validated is not touched.
#[test]
fn en19_a_repeated_grant_restarts_probing_on_the_sets_paths() {
    let mut m = M::member();
    m.up(PEER, S, SessionKind::Normal, 1);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    for (relay, lane) in [(5u32, 0u8), (6, 0)] {
        m.ev(Input::RelayUp {
            peer: PEER,
            relay: RelayId(relay),
            hub: HUB,
            lane,
            size: 1232,
        });
    }
    let (r5, r6) = (Via::Relayed(RelayId(5)), Via::Relayed(RelayId(6)));
    // Relay 6 answers and is Validated; relay 5 never does, and its schedule's gaps grow.
    let mut log = Vec::new();
    let end = m.now + 40_000;
    live(&mut m, end, &mut log, &|r| {
        (r.via == r6).then_some(Addr::ZERO)
    });
    assert_eq!(m.view(&PEER, r5).unwrap().state, State::Probing);
    assert_eq!(m.view(&PEER, r6).unwrap().state, State::Validated);
    m.ip_in(PEER, S, Via::Relayed(RelayId(99)));
    let at = m.now;
    let r6_before: Vec<u64> = req_times(&log, PEER, r6);
    let n =
        m.pm.restart_relayed(&PEER, |id| id == RelayId(5) || id == RelayId(6), at);
    assert_eq!(n, 1, "one path of the set in Probing");
    let mut log = Vec::new();
    live(&mut m, at + 4_000, &mut log, &|r| {
        (r.via == r6).then_some(Addr::ZERO)
    });
    assert_eq!(
        req_times(&log, PEER, r5)
            .iter()
            .map(|t| t - at)
            .collect::<Vec<_>>(),
        vec![0, 300, 600, 1_600, 3_600],
        "relay 5's schedule from its first request"
    );
    // Relay 6 keeps its own times: its measurement every 5 seconds, nothing now.
    assert!(
        !req_times(&log, PEER, r6).contains(&at),
        "relay 6, Validated, untouched (before: {:?})",
        r6_before.last()
    );
    assert_eq!(m.view(&PEER, r6).unwrap().state, State::Validated);
}

/// Relay §1 and paths §1 cause 4, with two lanes: a member's envelopes of a lane go to the
/// hub's socket of that lane (`remote_toward`), so the hub forwards them from the socket
/// they came in on. The hub's lane-1 socket is at another port than its roster address;
/// its request from there on lane 1 makes the member a path there (cause 4), which the
/// member validates. Then lane 1's envelopes go there, lane 0's to the roster address.
/// (Before, every lane's went to the roster address: the hub received lane 1's on its
/// lane-0 socket and copied each into its lane-1 queue, one allocation a datagram.)
#[test]
fn a_lanes_envelopes_go_to_the_hubs_socket_of_that_lane() {
    let hub_at = Addr::v4([198, 18, 0, 9], 7000);
    let hub_l1 = Addr::v4([198, 18, 0, 9], 7001);
    let l1 = Addr::v4([198, 18, 0, 1], 5001);
    let mut m = M::new(Config::default());
    m.ev(Input::Locals(&[local(1, 0, me()), local(2, 1, l1)]));
    m.peer(HUB, true, &[hub_at]);
    m.up(HUB, 0x20, SessionKind::Normal, 2);
    let pt = Probe::Request {
        token: [7; 8],
        tag: [0; 4],
        len: 48,
    }
    .to_vec();
    m.ev(Input::Probe {
        peer: HUB,
        session: 0x20,
        lane: 1,
        via: Via::Direct {
            local: LocalId(2),
            remote: hub_l1,
        },
        len: 80,
        plaintext: &pt,
    });
    let until = m.now + 5_000;
    m.run_live(until, |_| Some(me()));
    let on = |remote: Addr, local: u16| Via::Direct {
        local: LocalId(local),
        remote,
    };
    assert_eq!(
        m.view(&HUB, on(hub_l1, 2)).map(|v| v.state),
        Some(State::Validated),
        "the member's lane-1 path to the hub's lane-1 socket"
    );
    assert_eq!(
        m.pm.remote_toward(&HUB, 1),
        Some(hub_l1),
        "lane 1's envelopes"
    );
    assert_eq!(
        m.pm.remote_toward(&HUB, 0),
        Some(hub_at),
        "lane 0's envelopes"
    );
}
