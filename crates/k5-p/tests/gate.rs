//! The real gate (`k5p::gate`): the duplicate filter, the budgets and the load rule of
//! `spec/k5p-v1.md` §4.6, against the reference's negative vectors N7 to N9j, with the
//! numbers its record gives.
//!
//! The gate does no cryptography, so these tests give it the facts of each INIT
//! directly: the source, the ephemeral key, the digest, and whether `mac2` verified.
//! An INIT from a member is followed by the second question (`after`); junk, which
//! fails at step 5 or 6, is not.

mod common;

use common::{Json, vector};
use k5p::gate::*;
use k5p::responder::{After, Before, Gate, InitFacts, Source};

const PEER: [u8; 16] = [0x77; 16];

fn v4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[a, b, c, d]);
    addr
}

fn at(addr: [u8; 16], port: u16) -> Source {
    Source { addr, port }
}

/// The real peer's address and port in the vectors.
fn peer_source() -> Source {
    at(v4(192, 0, 2, 1), 51820)
}

/// An INIT's facts. `n` makes its ephemeral key and its bytes.
fn init(n: u32, source: Source, mac2_ok: bool) -> InitFacts {
    let mut e_i = [0xE1u8; 32];
    e_i[..4].copy_from_slice(&n.to_le_bytes());
    let mut digest = [0xD1u8; 16];
    digest[..4].copy_from_slice(&n.to_le_bytes());
    InitFacts {
        source,
        e_i,
        digest,
        mac2_ok,
    }
}

/// The same INIT as `original`, byte for byte except `mac2`, from another source.
fn replay(original: &InitFacts, source: Source, mac2_ok: bool) -> InitFacts {
    InitFacts {
        source,
        mac2_ok,
        ..*original
    }
}

/// What happens to an INIT a member made: the gate's two answers in turn.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Resp,
    CookieReply,
    DroppedAtStep4,
    DroppedAtStep7,
}

fn member(g: &mut RealGate, facts: &InitFacts, now: u64) -> Outcome {
    match g.before(facts, now) {
        Before::CookieReply => Outcome::CookieReply,
        Before::Drop => Outcome::DroppedAtStep4,
        Before::Open { repeat } => match g.after(facts, &PEER, repeat, now) {
            After::Answer => Outcome::Resp,
            After::CookieReply => Outcome::CookieReply,
            After::Drop => Outcome::DroppedAtStep7,
        },
    }
}

/// The budgets the vectors record for the peer: everything, its /24, its /32, its
/// verified bucket and its unverified bucket.
fn budgets(g: &RealGate, now: u64) -> (f64, f64, f64, f64, f64) {
    let levels = g.source().tokens(&peer_source().addr, now);
    (
        levels[0].expect("everything"),
        levels[2].expect("the /24"),
        levels[3].expect("the /32"),
        g.verified_tokens(&PEER, &peer_source().addr, now),
        g.unverified_tokens(&PEER, now),
    )
}

fn recorded(v: &Json, key: &str) -> (f64, f64, f64, f64, f64) {
    let b = v.get(key);
    let f = |k: &str| b.get(k).text().parse::<f64>().expect("a number");
    (
        f("all"),
        f("v4/24"),
        f("v4/32"),
        f("verified"),
        f("unverified"),
    )
}

fn observed(id: &str) -> Json {
    vector("n-negatives")
        .get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == id)
        .unwrap_or_else(|| panic!("no vector {id}"))
        .get("observed")
        .clone()
}

#[test]
fn n7_and_n8_a_replay_after_its_entry_has_gone_is_a_new_init() {
    let o = observed("N7, N8");
    let mut g = RealGate::new();
    let original = init(1, peer_source(), false);
    assert_eq!(member(&mut g, &original, 0), Outcome::Resp);
    let elsewhere = at(v4(198, 18, 0, 2), 4000);
    // Within 240 s it is a repeat: answered, nothing charged.
    assert!(
        o.get("within_240_s")
            .text()
            .starts_with("RESP; nothing charged")
    );
    let before = budgets(&g, 100_000);
    assert_eq!(
        member(&mut g, &replay(&original, elsewhere, false), 100_000),
        Outcome::Resp
    );
    assert_eq!(budgets(&g, 100_000), before);
    assert_eq!(g.filter_len(), 1);
    // N7: 300 s later the entry has gone. The replay is new: a RESP, one unverified
    // token, a new filter entry, and nothing else.
    assert!(
        o.get("N7")
            .text()
            .starts_with("RESP; unverified tokens 5 -> 4; a new filter entry")
    );
    let now = 300_000;
    let before = budgets(&g, now);
    assert_eq!(before.4, 5.0);
    assert_eq!(
        member(&mut g, &replay(&original, elsewhere, false), now),
        Outcome::Resp
    );
    let after = budgets(&g, now);
    assert_eq!(after.4, 4.0);
    assert_eq!(
        (after.0, after.1, after.2, after.3),
        (before.0, before.1, before.2, before.3)
    );
    assert_eq!(g.filter_len(), 1);
    // N8: the same with the unverified budget empty: a cookie reply, no RESP.
    assert_eq!(o.get("N8").text(), "cookie reply");
    let mut g = RealGate::new();
    assert_eq!(member(&mut g, &original, 0), Outcome::Resp);
    let now = 300_000;
    for n in 10..15 {
        assert_eq!(
            member(&mut g, &init(n, peer_source(), false), now),
            Outcome::Resp
        );
    }
    assert_eq!(g.unverified_tokens(&PEER, now), 0.0);
    let entries = g.filter_len();
    assert_eq!(
        member(&mut g, &replay(&original, elsewhere, false), now),
        Outcome::CookieReply
    );
    assert_eq!(g.filter_len(), entries, "a cookie reply enters nothing");
}

#[test]
fn n9_replays_from_elsewhere_use_the_other_count_and_cost_the_peer_nothing() {
    let o = observed("N9");
    let mut g = RealGate::new();
    let original = init(1, peer_source(), true);
    assert_eq!(member(&mut g, &original, 0), Outcome::Resp);
    let elsewhere = at(v4(198, 18, 0, 2), 4000);
    let (mut answered, mut dropped) = (0, 0);
    for _ in 0..250 {
        match member(&mut g, &replay(&original, elsewhere, false), 0) {
            Outcome::Resp => answered += 1,
            Outcome::DroppedAtStep4 => dropped += 1,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(answered, o.get("replays_answered").number());
    assert_eq!(dropped, o.get("replays_dropped_at_step_4").number());
    // The real peer's next INIT, with a valid mac2, gets its RESP.
    assert_eq!(
        member(&mut g, &init(2, peer_source(), true), 0),
        Outcome::Resp
    );
}

#[test]
fn n9b_replays_with_the_peers_source_forged_charge_no_budget() {
    let o = observed("N9b");
    let mut g = RealGate::new();
    let original = init(1, peer_source(), true);
    assert_eq!(member(&mut g, &original, 0), Outcome::Resp);
    let before = budgets(&g, 0);
    assert_eq!(before, recorded(&o, "budgets_before"));
    let (mut answered, mut dropped) = (0, 0);
    for _ in 0..250 {
        match member(&mut g, &original, 0) {
            Outcome::Resp => answered += 1,
            Outcome::DroppedAtStep4 => dropped += 1,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(answered, o.get("replays_answered").number());
    assert_eq!(dropped, o.get("dropped_before_cryptography").number());
    assert_eq!(
        g.counters().repeats_opened,
        o.get("step5_runs_by_replays").number()
    );
    assert_eq!(budgets(&g, 0), recorded(&o, "budgets_after"));
    assert_eq!(
        member(&mut g, &init(2, peer_source(), true), 0),
        Outcome::Resp
    );
}

#[test]
fn n9c_junk_with_a_valid_mac2_is_held_to_the_source_levels() {
    let o = observed("N9c");
    let per_second = |j: &Json| j.list().iter().map(Json::number).collect::<Vec<u64>>();
    let mut g = RealGate::new();
    // 1,000 a second from one address, cycling ports, for 3 s. Not a member: step 5
    // is reached and the INIT fails there, so the second question is never asked.
    let mut reached = vec![0u64; 3];
    for i in 0..3_000u32 {
        let facts = init(
            100_000 + i,
            at(v4(198, 18, 1, 1), 10_000 + (i % 5_000) as u16),
            true,
        );
        if matches!(g.before(&facts, u64::from(i)), Before::Open { .. }) {
            reached[(i / 1_000) as usize] += 1;
        }
    }
    assert_eq!(reached, per_second(o.get("step5_per_second_one_address")));
    // 10,000 a second from 1,000 /64s of one /48, for 3 s: the /48 level is what binds.
    let mut reached = vec![0u64; 3];
    for i in 0..30_000u32 {
        let mut addr = [0u8; 16];
        addr[..6].copy_from_slice(&[0x20, 0x01, 0x00, 0x02, 0x00, 0x00]);
        addr[6..8].copy_from_slice(&((i % 1_000) as u16).to_be_bytes());
        addr[15] = 1;
        let now = 3_000 + u64::from(i) / 10;
        if matches!(
            g.before(&init(200_000 + i, at(addr, 9), true), now),
            Before::Open { .. }
        ) {
            reached[(i / 10_000) as usize] += 1;
        }
    }
    assert_eq!(reached, per_second(o.get("step5_per_second_one_48")));
    // A peer elsewhere is not affected.
    assert_eq!(o.get("peer_elsewhere").text(), "RESP");
    assert_eq!(
        member(&mut g, &init(1, peer_source(), true), 6_000),
        Outcome::Resp
    );
}

#[test]
fn n9d_replays_cannot_use_up_the_real_senders_own_answers() {
    let mut g = RealGate::new();
    let original = init(1, peer_source(), true);
    assert_eq!(member(&mut g, &original, 0), Outcome::Resp);
    // The case is words and one count: "replays: 8 answered (the other count is now
    // full)", and the real sender's two resends each answered with a RESP.
    let o = observed("N9d");
    let answered: u32 = o
        .get("replays")
        .text()
        .split(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .expect("a count of replays answered");
    assert_eq!(u32::from(ANSWERS_OTHER), answered, "N9d: the other count");
    let elsewhere = at(v4(198, 18, 0, 2), 4000);
    for n in 0..answered {
        assert_eq!(
            member(&mut g, &replay(&original, elsewhere, false), 10),
            Outcome::Resp,
            "replay {n}"
        );
    }
    assert_eq!(
        member(&mut g, &replay(&original, elsewhere, false), 10),
        Outcome::DroppedAtStep4
    );
    // The real sender's resends at 1 s and 3 s are still answered.
    let resends: Vec<&str> = o
        .get("real_resends")
        .list()
        .iter()
        .map(Json::text)
        .collect();
    assert_eq!(resends, ["RESP", "RESP"]);
    assert_eq!(member(&mut g, &original, 1_000), Outcome::Resp);
    assert_eq!(member(&mut g, &original, 3_000), Outcome::Resp);
}

#[test]
fn n9g_and_n9h_many_sources_share_one_count_and_charge_nothing() {
    let o = observed("N9g");
    let mut g = RealGate::new();
    let original = init(1, peer_source(), true);
    assert_eq!(member(&mut g, &original, 0), Outcome::Resp);
    let before = budgets(&g, 0);
    assert_eq!(before, recorded(&o, "budgets_before"));
    // 64 replays from 64 addresses of one /24, each with a mac2 valid for its own address.
    let mut other = 0;
    for host in 0..64u8 {
        if member(
            &mut g,
            &replay(&original, at(v4(198, 18, 2, host), 7), true),
            0,
        ) == Outcome::Resp
        {
            other += 1;
        }
    }
    // Then the same INIT with the peer's address forged, 100 times.
    let mut first = 0;
    for _ in 0..100 {
        if member(&mut g, &original, 0) == Outcome::Resp {
            first += 1;
        }
    }
    assert_eq!(other, o.get("other_answers").number());
    assert_eq!(first, o.get("first_source_answers").number());
    assert_eq!(g.filter_len() as u64, o.get("filter_entries").number());
    assert_eq!(budgets(&g, 0), recorded(&o, "budgets_after"));
    assert_eq!(
        member(&mut g, &init(2, peer_source(), true), 0),
        Outcome::Resp
    );

    // N9h: the peer's INIT, then 100 cycles of the same INIT from 8 ports of one
    // address without mac2 and once with the peer's address forged.
    let o = observed("N9h");
    let mut g = RealGate::new();
    assert_eq!(member(&mut g, &original, 0), Outcome::Resp);
    let before = budgets(&g, 0);
    assert_eq!(before, recorded(&o, "budgets_before"));
    let mut answers = 1;
    for _ in 0..100 {
        for port in 0..8u16 {
            if member(
                &mut g,
                &replay(&original, at(v4(198, 18, 3, 3), 2000 + port), false),
                0,
            ) == Outcome::Resp
            {
                answers += 1;
            }
        }
        if member(&mut g, &original, 0) == Outcome::Resp {
            answers += 1;
        }
    }
    assert_eq!(answers, o.get("answers_including_the_original").number());
    assert_eq!(budgets(&g, 0), recorded(&o, "budgets_after"));
}

#[test]
fn n9i_a_copy_that_wins_the_race_costs_one_init_and_one_unverified_token() {
    let o = observed("N9i");
    let mut g = RealGate::new();
    assert_eq!(budgets(&g, 0), recorded(&o, "budgets_before"));
    // The attacker's copy of a fresh INIT arrives first, without a mac2.
    let original = init(1, peer_source(), true);
    let attacker = at(v4(198, 18, 4, 4), 4444);
    assert_eq!(
        member(&mut g, &replay(&original, attacker, false), 0),
        Outcome::Resp
    );
    // Eight more copies from other places use up the other count.
    for host in 5..13u8 {
        assert_eq!(
            member(
                &mut g,
                &replay(&original, at(v4(198, 18, 4, host), 1), false),
                0
            ),
            Outcome::Resp
        );
    }
    // The original is not the first source: it shares the other count, which is used up.
    assert!(o.get("original").text().starts_with("4.1/4"));
    assert_eq!(member(&mut g, &original, 0), Outcome::DroppedAtStep4);
    // The peer's source levels and verified budget are untouched; one unverified token went.
    assert_eq!(budgets(&g, 0), recorded(&o, "budgets_after"));
    assert_eq!(
        member(&mut g, &init(2, peer_source(), true), 0),
        Outcome::Resp
    );
}

#[test]
fn n9j_a_remembered_ephemeral_with_other_bytes_pays_its_own_way() {
    let o = observed("N9j");
    let mut g = RealGate::new();
    let original = init(1, peer_source(), true);
    assert_eq!(member(&mut g, &original, 0), Outcome::Resp);
    let junk = |n: u32, source: Source, mac2_ok: bool| {
        let mut facts = replay(&original, source, mac2_ok);
        facts.digest[8..12].copy_from_slice(&n.to_le_bytes());
        facts
    };
    // 5,000 from one address with a mac2, in one second.
    let (mut reached, mut dropped) = (0, 0);
    for i in 0..5_000u32 {
        match g.before(&junk(i, at(v4(198, 18, 5, 5), 5), true), u64::from(i) / 5) {
            Before::Open { repeat } => {
                assert!(!repeat, "it is not a repeat of anything");
                reached += 1;
            }
            Before::Drop => dropped += 1,
            Before::CookieReply => panic!("it carried a mac2"),
        }
    }
    assert_eq!(reached, o.get("step5_runs_one_address").number());
    assert_eq!(dropped, o.get("drops_one_address").get("4.1/4").number());
    // 5,000 from 100 addresses in 100 /24s without a mac2, while under load.
    g.set_queue_len(LOAD_QUEUE + 1);
    let (mut reached, mut cookies) = (0, 0);
    for i in 0..5_000u32 {
        match g.before(
            &junk(10_000 + i, at(v4(198, 19, (i % 100) as u8, 1), 5), false),
            2_000,
        ) {
            Before::Open { .. } => reached += 1,
            Before::CookieReply => cookies += 1,
            Before::Drop => panic!("the load rule answers with a cookie reply"),
        }
    }
    assert_eq!(reached, o.get("step5_runs_100_addresses").number());
    assert_eq!(cookies, o.get("cookie_replies_100_addresses").number());
    // None entered the filter, and one that did reach step 7 would be dropped there.
    assert_eq!(
        g.filter_len() as u64,
        1 + o.get("filter_entries_added").number()
    );
    g.set_queue_len(0);
    let stray = junk(99_999, at(v4(198, 20, 0, 1), 5), true);
    assert!(matches!(
        g.before(&stray, 10_000),
        Before::Open { repeat: false }
    ));
    assert_eq!(g.after(&stray, &PEER, false, 10_000), After::Drop);
    assert_eq!(g.filter_len(), 1);
    // The remembered INIT's own repeats are still answered.
    assert_eq!(o.get("remembered_INIT_repeat").text(), "RESP");
    assert_eq!(member(&mut g, &original, 10_000), Outcome::Resp);
}

#[test]
fn n9k_other_principals_cannot_push_an_entry_out() {
    let o = observed("N9k");
    let mut g = RealGate::new();
    // P's INIT, without a mac2, at t = 0.
    let original = init(0, peer_source(), false);
    assert_eq!(member(&mut g, &original, 0), Outcome::Resp);
    let unverified = g.unverified_tokens(&PEER, 0);
    // 64 new INITs from each of 1,100 other principals, each from a /24 of its own,
    // put in through the gate's step-7 call, one from every principal every 3 seconds
    // (inside each principal's budget of 5 a second), the last at t = 189 s.
    let other = |k: u32| {
        let mut id = [0x33u8; 16];
        id[..4].copy_from_slice(&k.to_le_bytes());
        id
    };
    for round in 0..64u32 {
        let now = u64::from(round) * 3_000;
        for k in 0..1_100u32 {
            let source = at(v4(198, 18 + (k >> 8) as u8, k as u8, 1), 7);
            let facts = init(1 + round * 1_100 + k, source, true);
            assert_eq!(g.after(&facts, &other(k), false, now), After::Answer);
        }
    }
    assert_eq!(g.filter_len() as u64, o.get("entries_held").number());
    assert_eq!(g.filter_len_for(&PEER), 1);
    assert!(matches!(o.get("p_entry_still_held"), Json::Bool(true)));
    // P's recorded INIT, replayed at t = 201 s: a repeat, answered, nothing charged.
    let now = 201_000;
    let before = (
        g.unverified_tokens(&PEER, now),
        g.verified_tokens(&PEER, &peer_source().addr, now),
        g.source().tokens(&peer_source().addr, now),
    );
    assert!(matches!(
        g.before(&original, now),
        Before::Open { repeat: true }
    ));
    assert_eq!(g.after(&original, &PEER, true, now), After::Answer);
    let after = (
        g.unverified_tokens(&PEER, now),
        g.verified_tokens(&PEER, &peer_source().addr, now),
        g.source().tokens(&peer_source().addr, now),
    );
    assert_eq!(before, after);
    assert!(unverified < 5.0, "P's first INIT did take a token");
    assert_eq!(
        o.get("replay").text(),
        "RESP, a repeat; P's budgets unchanged"
    );
}

#[test]
fn n9e_a_dropped_init_makes_no_bucket_and_a_full_table_makes_room() {
    // 65,536 addresses, each in a /24 of its own, one INIT each, a thousand a second.
    let mut budget = SourceBudget::new(LOAD_RATE_DEFAULT);
    for i in 0..SOURCE_BUCKETS as u32 {
        let addr = v4(10, (i / 256) as u8, (i % 256) as u8, 1);
        assert!(budget.take(&addr, u64::from(i)), "address {i}");
    }
    // Ten seconds later every one of those buckets is full again, and still in the table.
    let now = SOURCE_BUCKETS as u64 + 10_000;
    assert_eq!(
        budget.buckets()[3],
        SOURCE_BUCKETS,
        "the address level's table is full"
    );
    // Empty one /24's bucket: 80 INITs at one instant from four more of its addresses.
    let mut taken = 0;
    for host in 2..6u8 {
        for _ in 0..20 {
            if budget.take(&v4(10, 0, 0, host), now) {
                taken += 1;
            }
        }
    }
    assert_eq!(taken, 80);
    assert_eq!(
        budget.tokens(&v4(10, 0, 0, 200), now)[2],
        Some(0.0),
        "that /24 is empty"
    );
    assert_eq!(
        budget.buckets()[3],
        SOURCE_BUCKETS,
        "full buckets made room for the four"
    );
    // The case is words: "dropped_INIT: 4.1/4, created no /32 bucket" and "new_address:
    // RESP; a full bucket was evicted, the table is still 65,536". §4.1 step 4 is the
    // source budget, which is what `take` is.
    let o = observed("N9e");
    assert!(o.get("dropped_INIT").text().starts_with("4.1/4,"));
    let still: usize = o
        .get("new_address")
        .text()
        .rsplit(' ')
        .next()
        .map(|n| n.replace(',', ""))
        .and_then(|n| n.parse().ok())
        .expect("the table's size");
    assert_eq!(still, SOURCE_BUCKETS, "N9e: the record's table size");
    // An INIT from another address in that /24: dropped at the /24, and nothing was
    // created for it below.
    assert!(!budget.take(&v4(10, 0, 0, 200), now));
    assert_eq!(budget.buckets()[3], SOURCE_BUCKETS);
    assert_eq!(
        budget.tokens(&v4(10, 0, 0, 200), now)[3],
        Some(20.0),
        "it has no bucket: a full one"
    );
    // An INIT from a new address elsewhere: accepted, a full bucket making room.
    assert!(budget.take(&peer_source().addr, now));
    assert_eq!(
        budget.buckets()[3],
        SOURCE_BUCKETS,
        "the table is still 65,536"
    );
    assert_eq!(budget.tokens(&peer_source().addr, now)[3], Some(19.0));
}

#[test]
fn n9f_a_flood_from_one_48_under_load_leaves_a_peer_elsewhere_served() {
    let o = observed("N9f");
    let mut g = RealGate::new();
    g.set_queue_len(LOAD_QUEUE + 1);
    for i in 0..10_922u32 {
        let mut addr = [0u8; 16];
        addr[..6].copy_from_slice(&[0x20, 0x01, 0x00, 0x02, 0x00, 0x01]);
        addr[6..8].copy_from_slice(&(i as u16).to_be_bytes());
        addr[15] = 1;
        let _ = g.before(
            &init(300_000 + i, at(addr, 9), true),
            u64::from(i) * 10_000 / 10_922,
        );
    }
    assert_eq!(o.get("peer").text(), "RESP");
    assert_eq!(
        member(&mut g, &init(1, peer_source(), true), 10_000),
        Outcome::Resp
    );
    // The flood's /48 has one bucket at its level, as the reference records.
    assert_eq!(
        g.source().buckets()[2] as u64,
        1 + o.get("table_sizes_after_the_flood").get("v6/48").number()
    );
}

#[test]
fn the_filter_holds_64_per_principal_and_forgets_after_240_seconds() {
    let mut g = RealGate::new();
    // 64 different INITs of one principal, spread so that the budgets refill.
    for n in 0..FILTER_PER_PRINCIPAL as u32 {
        assert_eq!(
            member(&mut g, &init(n, peer_source(), true), u64::from(n) * 1_000),
            Outcome::Resp
        );
    }
    assert_eq!(g.filter_len_for(&PEER), FILTER_PER_PRINCIPAL);
    // The 65th pushes the oldest out; the others are still remembered.
    let now = 64_000;
    assert_eq!(
        member(&mut g, &init(1_000, peer_source(), true), now),
        Outcome::Resp
    );
    assert_eq!(g.filter_len_for(&PEER), FILTER_PER_PRINCIPAL);
    let before = g.verified_tokens(&PEER, &peer_source().addr, now);
    assert_eq!(
        member(&mut g, &init(1, peer_source(), true), now),
        Outcome::Resp
    );
    assert_eq!(
        g.verified_tokens(&PEER, &peer_source().addr, now),
        before,
        "INIT 1 is still a repeat"
    );
    assert_eq!(
        member(&mut g, &init(0, peer_source(), true), now),
        Outcome::Resp
    );
    assert_eq!(
        g.verified_tokens(&PEER, &peer_source().addr, now),
        before - 1.0,
        "INIT 0 was pushed out: new again"
    );
    // Another principal's entries are not counted against this one.
    let mut g = RealGate::new();
    assert_eq!(
        member(&mut g, &init(1, peer_source(), false), 0),
        Outcome::Resp
    );
    assert_eq!(g.filter_len(), 1);
    // 240 s: forgotten.
    let _ = g.before(&init(2, peer_source(), false), FILTER_MS - 1);
    assert_eq!(g.filter_len(), 1);
    let _ = g.before(&init(3, peer_source(), false), FILTER_MS);
    assert_eq!(g.filter_len(), 0);
}

#[test]
fn the_verified_budget_is_five_deep_per_principal_and_address() {
    let mut g = RealGate::new();
    for n in 0..5 {
        assert_eq!(
            member(&mut g, &init(n, peer_source(), true), 0),
            Outcome::Resp
        );
    }
    assert_eq!(
        member(&mut g, &init(5, peer_source(), true), 0),
        Outcome::DroppedAtStep7
    );
    // The same principal from another address has its own bucket.
    assert_eq!(
        member(&mut g, &init(6, at(v4(192, 0, 2, 9), 1), true), 0),
        Outcome::Resp
    );
    // One token comes back every 200 ms.
    assert_eq!(
        member(&mut g, &init(7, peer_source(), true), 199),
        Outcome::DroppedAtStep7
    );
    assert_eq!(
        member(&mut g, &init(8, peer_source(), true), 200),
        Outcome::Resp
    );
}

#[test]
fn load_lasts_two_seconds_after_its_cause() {
    let mut g = RealGate::new();
    assert!(!g.under_load(0));
    g.set_queue_len(LOAD_QUEUE);
    assert!(!g.under_load(0), "64 waiting is not more than 64");
    g.set_queue_len(LOAD_QUEUE + 1);
    assert!(g.under_load(0));
    assert_eq!(
        member(&mut g, &init(1, peer_source(), false), 0),
        Outcome::CookieReply
    );
    assert_eq!(
        member(&mut g, &init(2, peer_source(), true), 0),
        Outcome::Resp,
        "a valid mac2 passes under load"
    );
    g.set_queue_len(0);
    assert!(g.under_load(1_999));
    assert!(!g.under_load(2_000));
    assert_eq!(
        member(&mut g, &init(3, peer_source(), false), 2_000),
        Outcome::Resp
    );
    // More than LOAD_RATE INITs past step 4 in one second is load too.
    let mut g = RealGate::with_load_rate(10);
    for n in 0..11 {
        assert!(matches!(
            g.before(&init(100 + n, at(v4(198, 18, n as u8, 1), 1), false), 0),
            Before::Open { .. }
        ));
    }
    assert!(g.under_load(0));
}
