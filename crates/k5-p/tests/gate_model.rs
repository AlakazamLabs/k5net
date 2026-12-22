//! The real gate against the explicit-state checker (`model/checker/filter_check.py`).
//!
//! The checker explores every reachable state of the duplicate filter at small bounds,
//! checks LK2 on every transition, and writes walks that between them take every
//! transition once, each event with what the checker says happens. This test puts the
//! same events through [`RealGate`], set to the same bounds, and compares, event by
//! event: the outcome; EVERY budget of every principal and every source (the ones the
//! checker says were charged, and that no other moved); and how many entries the filter
//! then holds for EVERY principal. (Comparing only the event's own principal would not
//! see a gate that charged, or evicted from, another one.)
//!
//! The walks are generated, not committed (they are large). `scripts/check.sh` runs the
//! checker and then this test with `K5P_GATE_WALKS` naming the file. Without that
//! variable the test fails: it never passes by not running.
#![cfg(feature = "test-hooks")]

use std::io::{BufRead, BufReader};

use k5p::gate::{LOAD_QUEUE, Limits, RealGate};
use k5p::responder::{After, Before, Gate, InitFacts, Source};

fn source(s: u8) -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[198, 18, s, 1]);
    Source { addr, port: 4000 }
}

fn principal(p: u8) -> [u8; 16] {
    let mut x = [0x70u8; 16];
    x[0] = p;
    x
}

/// The ephemeral key of INIT `k` of principal `p`.
fn ephemeral(p: u8, k: u8) -> [u8; 32] {
    let mut e = [0xE0u8; 32];
    e[0] = p;
    e[1] = k;
    e
}

fn fresh<const N: usize>(mark: u8, n: u64) -> [u8; N] {
    let mut x = [mark; N];
    x[..8].copy_from_slice(&n.to_le_bytes());
    x
}

/// Every budget there is in a configuration: each source's own level of the source
/// budget; each principal's unverified budget; each principal's verified budget at each
/// source. In that order.
fn budgets(g: &RealGate, principals: u8, sources: u8, now: u64) -> Vec<f64> {
    let mut all = Vec::new();
    for s in 0..sources {
        all.push(g.source().tokens(&source(s).addr, now)[3].expect("the address level"));
    }
    for p in 0..principals {
        all.push(g.unverified_tokens(&principal(p), now));
        for s in 0..sources {
            all.push(g.verified_tokens(&principal(p), &source(s).addr, now));
        }
    }
    all
}

/// Deep budgets: the checker records a charge as an event and does not count tokens, so
/// here no budget may run out.
const DEEP: u32 = 1_000_000;

#[test]
fn the_real_gate_agrees_with_the_checker_on_every_transition() {
    let path = std::env::var("K5P_GATE_WALKS").expect(
        "K5P_GATE_WALKS must name the walks file written by model/checker/filter_check.py --walks",
    );
    let file = std::fs::File::open(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut limits: Option<(Limits, u8, u8)> = None;
    let (mut walks, mut steps, mut configs) = (0u64, 0u64, 0u32);
    let mut unique = 0u64;
    for (line_no, line) in BufReader::new(file).lines().enumerate() {
        let line = line.expect("a line");
        if let Some(rest) = line.strip_prefix("# config ") {
            let n: Vec<usize> = rest
                .split(' ')
                .map(|x| x.parse().expect("a number"))
                .collect();
            assert_eq!(n.len(), 7, "line {}", line_no + 1);
            limits = Some((
                Limits {
                    filter_per_principal: n[4],
                    answers_first: n[5] as u8,
                    answers_other: n[6] as u8,
                    principal_depth: DEEP,
                    source_depths: [DEEP; 3],
                },
                n[1] as u8,
                n[3] as u8,
            ));
            configs += 1;
            continue;
        }
        let (limits, principals, sources) = limits.expect("a config line before the first walk");
        let mut g = RealGate::with_limits(DEEP, limits);
        let mut now = 0u64;
        walks += 1;
        for (at, token) in line.split(' ').enumerate() {
            steps += 1;
            if token == "W" {
                now += 120_000;
                continue;
            }
            let here = || format!("line {}, event {at}: {token}", line_no + 1);
            let mut parts = token.split('/');
            let ev = parts.next().expect("the event").as_bytes();
            let want = parts.next().expect("the outcome");
            let want_held: Vec<usize> = parts
                .next()
                .expect("the counts")
                .split('.')
                .map(|x| x.parse().expect("a number"))
                .collect();
            assert_eq!(ev.len(), 6, "{}", here());
            let genuine = ev[0] == b'D';
            let p = ev[1] - b'0';
            let s_no = ev[3] - b'0';
            let src = source(s_no);
            let mac2_ok = ev[4] == b'1';
            let load = ev[5] == b'1';
            unique += 1;
            let facts = match (genuine, ev[2]) {
                (true, k) => InitFacts {
                    source: src,
                    e_i: ephemeral(p, k - b'0'),
                    digest: fresh(0xD0, u64::from(k)),
                    mac2_ok,
                },
                (false, b'f') => InitFacts {
                    source: src,
                    e_i: fresh(0xF1, unique),
                    digest: fresh(0xF2, unique),
                    mac2_ok,
                },
                (false, k) => InitFacts {
                    source: src,
                    e_i: ephemeral(p, k - b'0'),
                    digest: fresh(0xF3, unique),
                    mac2_ok,
                },
            };
            g.set_queue_len(if load { LOAD_QUEUE + 1 } else { 0 });
            let before = budgets(&g, principals, sources, now);
            let outcome = match g.before(&facts, now) {
                Before::CookieReply => 'C',
                Before::Drop => '4',
                Before::Open { .. } if !genuine => 'o',
                Before::Open { repeat } => match g.after(&facts, &principal(p), repeat, now) {
                    After::Answer => 'R',
                    After::CookieReply => 'c',
                    After::Drop => '7',
                },
            };
            let after = budgets(&g, principals, sources, now);
            // What the checker says was charged, and to whom: the event's source, and
            // the event's principal's verified (at that source) or unverified budget.
            // EVERY other budget, of every principal and source, must be untouched.
            let per = 1 + usize::from(sources);
            let base = usize::from(sources) + usize::from(p) * per;
            let mut spent = vec![0.0; before.len()];
            for letter in want.chars().skip(1) {
                let at = match letter {
                    's' => usize::from(s_no),
                    'u' => base,
                    'v' => base + 1 + usize::from(s_no),
                    other => panic!("{}: an unknown charge {other}", here()),
                };
                spent[at] += 1.0;
            }
            let got_spent: Vec<f64> = before.iter().zip(&after).map(|(b, a)| b - a).collect();
            assert_eq!(got_spent, spent, "{}: the budgets charged", here());
            assert_eq!(
                outcome,
                want.chars().next().expect("an outcome"),
                "{}",
                here()
            );
            let held: Vec<usize> = (0..principals)
                .map(|q| g.filter_len_for(&principal(q)))
                .collect();
            assert_eq!(
                held,
                want_held,
                "{}: entries held by each principal",
                here()
            );
        }
    }
    assert!(
        configs >= 3 && walks > 0 && steps > 100_000,
        "the walks file is too small: {configs} configurations, {walks} walks, {steps} steps"
    );
    println!(
        "gate against checker: {configs} configurations, {walks} walks, {steps} events, all agree"
    );
}

/// §4.6, §11 LK2: an entry leaves the filter early only for INITs of ITS OWN principal.
/// (Until K5P draft 27 the filter also had a limit on entries in all, and the INITs of
/// enough other principals pushed a principal's entry out; its recorded INIT then
/// replayed as new, against its budgets.)
#[test]
fn other_principals_never_push_an_entry_out() {
    let limits = Limits {
        filter_per_principal: 2,
        answers_first: 8,
        answers_other: 8,
        principal_depth: DEEP,
        source_depths: [DEEP; 3],
    };
    let mut g = RealGate::with_limits(DEEP, limits);
    let src = source(1);
    let init = |p: u8, k: u8| InitFacts {
        source: src,
        e_i: ephemeral(p, k),
        digest: fresh(0xD0, u64::from(k)),
        mac2_ok: true,
    };
    let victim = init(0, 0);
    assert!(matches!(
        g.before(&victim, 0),
        Before::Open { repeat: false }
    ));
    assert!(matches!(
        g.after(&victim, &principal(0), false, 0),
        After::Answer
    ));
    // 200 other principals fill their own two slots each: 400 entries.
    for p in 1..=200u8 {
        for k in 0..2 {
            let f = init(p, k);
            assert!(matches!(g.before(&f, 1), Before::Open { repeat: false }));
            assert!(matches!(
                g.after(&f, &principal(p), false, 1),
                After::Answer
            ));
        }
    }
    assert_eq!(g.filter_len_for(&principal(0)), 1);
    // The victim's recorded INIT is still a repeat, and charges nothing.
    let before = budgets(&g, 1, 2, 2);
    let Before::Open { repeat: true } = g.before(&victim, 2) else {
        panic!("the victim's INIT must still be remembered");
    };
    assert!(matches!(
        g.after(&victim, &principal(0), true, 2),
        After::Answer
    ));
    let after = budgets(&g, 1, 2, 2);
    assert_eq!(before, after);
}
