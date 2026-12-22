//! The whole-stack soak's sampler and its reorder rule (`tests/sampler`, used by
//! `tests/soak_stack.rs`), driven by samples made by hand:
//! a lane's data moved from one hub's relayed path to the other's with a reorder in
//! flight is explained, and the same reorder with no path change is not; a failover copy
//! (Paths §5: the path in use Suspect, another Validated) explains one, a Suspect path
//! with nothing to copy on does not; the 3,000 ms rule is unchanged; and the pair's path
//! events before a reorder are there to print. And the stand-in kernel's draining: one
//! turn's packets are judged in the order the lanes wrote them (`in_write_order`).

mod sampler;

use k5net_path::{RelayId, State, Via};
use sampler::{
    DISTURBED_MS, Drained, Look, PathWatch, SEEN_LATE_MS, Seen, explained, in_write_order,
};

const NAMES: [&str; 2] = ["alpha", "charlie"];
const PAIR: usize = 0;
/// alpha's relayed paths to charlie through the first hub and the second.
const HUB1: Via = Via::Relayed(RelayId(0x8000_0000));
const HUB2: Via = Via::Relayed(RelayId(0x8000_0002));

fn seen(via: Via, state: State) -> Seen {
    Seen {
        lane: 0,
        via,
        state,
        demoted: false,
    }
}

/// Samples every 100 ms from `from` to `to` (inclusive), alpha's view of charlie at each
/// as `view` gives it (the path in use, the pair table); every disturbance kept.
fn run(
    w: &mut PathWatch,
    disturbed: &mut Vec<(u64, u64)>,
    from: u64,
    to: u64,
    view: impl Fn(u64) -> (Option<Seen>, Vec<Seen>),
) {
    for t in (from..=to).step_by(100) {
        let (in_use, paths) = view(t);
        let look = Look {
            from: 0,
            to: 1,
            pair: PAIR,
            in_use,
            paths: &paths,
        };
        disturbed.extend(w.look(t, &look, &NAMES));
    }
}

/// Both hubs' paths Validated; the data on the first hub's until `switch_at`, then on the
/// second's (`None`: it never moves).
fn two_hubs(switch_at: Option<u64>) -> impl Fn(u64) -> (Option<Seen>, Vec<Seen>) {
    move |t| {
        let table = vec![seen(HUB1, State::Validated), seen(HUB2, State::Validated)];
        let on = if switch_at.is_some_and(|s| t >= s) {
            HUB2
        } else {
            HUB1
        };
        (Some(seen(on, State::Validated)), table)
    }
}

#[test]
fn a_move_to_the_other_hubs_path_explains_a_reorder_in_flight_and_none_does_not() {
    // The data moves to the second hub's path at 10 s; a block sent on the first arrives
    // after later packets sent on the second, 50 ms after the move.
    let (mut w, mut d) = (PathWatch::new(), Vec::new());
    run(&mut w, &mut d, 0, 20_000, two_hubs(Some(10_000)));
    assert_eq!(
        w.via_changes, 1,
        "one change of the lane's path, of the same kind"
    );
    assert_eq!(w.kind_changes, 0, "relayed both before and after");
    assert!(explained(&d, 10_050), "the reorder in flight is explained");
    // Seen up to a sample and a turn late, and explained for 3 s after.
    assert!(explained(&d, 10_000 - SEEN_LATE_MS));
    assert!(explained(&d, 10_000 + DISTURBED_MS));
    assert!(
        !explained(&d, 10_000 + DISTURBED_MS + 1),
        "the 3,000 ms rule is unchanged"
    );
    let ev = w.events_before(PAIR, 10_050);
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert!(
        ev[0].starts_with("10000 ms: alpha->charlie lane 0 path in use"),
        "{ev:?}"
    );
    // The same reorder, and the data never moved: unexplained.
    let (mut w, mut d) = (PathWatch::new(), Vec::new());
    run(&mut w, &mut d, 0, 20_000, two_hubs(None));
    assert_eq!((w.via_changes, w.kind_changes, w.copies), (0, 0, 0));
    assert!(d.is_empty());
    assert!(!explained(&d, 10_050), "no path change, no explanation");
    assert!(w.events_before(PAIR, 10_050).is_empty());
}

#[test]
fn a_failover_copy_explains_a_reorder_and_a_suspect_path_alone_does_not() {
    // The path in use is Suspect from 20 s to 21.5 s; the other hub's path Validated (a
    // failover copy) or still Probing (nothing to copy on).
    let suspect = |other: State| {
        move |t: u64| {
            let s = if (20_000..21_500).contains(&t) {
                State::Suspect
            } else {
                State::Validated
            };
            (Some(seen(HUB1, s)), vec![seen(HUB1, s), seen(HUB2, other)])
        }
    };
    let (mut w, mut d) = (PathWatch::new(), Vec::new());
    run(&mut w, &mut d, 0, 30_000, suspect(State::Validated));
    assert_eq!(w.copies, 1);
    assert!(explained(&d, 21_000), "during the copy");
    assert!(
        explained(&d, 21_400 + DISTURBED_MS),
        "3 s after its last sample"
    );
    assert!(!explained(&d, 21_400 + DISTURBED_MS + 1));
    assert!(!explained(&d, 15_000), "nothing before it");
    let ev = w.events_before(PAIR, 21_600);
    assert_eq!(ev.len(), 2, "{ev:?}");
    assert!(ev[0].contains("is Suspect: a failover copy"), "{ev:?}");
    assert!(ev[1].contains("the failover copy ended"), "{ev:?}");
    let (mut w, mut d) = (PathWatch::new(), Vec::new());
    run(&mut w, &mut d, 0, 30_000, suspect(State::Probing));
    assert_eq!(w.copies, 0);
    assert!(
        !explained(&d, 21_000),
        "a Suspect path with no copy explains nothing"
    );
    let ev = w.events_before(PAIR, 21_000);
    assert!(
        ev.len() == 1 && ev[0].contains("no other path Validated"),
        "shown all the same: {ev:?}"
    );
}

#[test]
fn a_demotion_is_an_event_and_a_restart_is_not_a_change() {
    // The first hub's path is demoted at 5 s (an event, no disturbance by itself); the
    // data moves at 6 s (the disturbance).
    let view = |t: u64| {
        let mut h1 = seen(HUB1, State::Validated);
        h1.demoted = t >= 5_000;
        let table = vec![h1, seen(HUB2, State::Validated)];
        let on = if t >= 6_000 { HUB2 } else { HUB1 };
        (Some(seen(on, State::Validated)), table)
    };
    let (mut w, mut d) = (PathWatch::new(), Vec::new());
    run(&mut w, &mut d, 0, 5_900, view);
    assert!(d.is_empty(), "a demotion disturbs nothing by itself");
    run(&mut w, &mut d, 6_000, 8_000, view);
    assert!(explained(&d, 6_100));
    let ev = w.events_before(PAIR, 6_100);
    assert!(ev.len() == 2 && ev[0].contains("demoted"), "{ev:?}");
    // alpha restarts: a new process's first path is no change.
    w.forget(0);
    let mut d2 = Vec::new();
    run(&mut w, &mut d2, 9_000, 9_000, two_hubs(None));
    assert!(
        d2.is_empty(),
        "the first sample after a restart sets the path"
    );
}

/// Flow 7's numbers in the order `got` holds them.
fn numbers(got: &[Drained]) -> Vec<u64> {
    got.iter().filter_map(|d| d.flow).map(|(_, s)| s).collect()
}

/// The stand-in kernel's draining (a reorder of 20 numbers of two flows of
/// one pair, all delivered at one instant). Flow 7 written in order, numbers 4 to 6 by
/// lane 1 and the rest by lane 0; one turn drains queue 0 and then queue 1: as drained
/// 4 to 6 come after 9, three packets the draining alone put behind; in the order written
/// none is. What a lane wrote out of order stays so, and is not the draining's.
#[test]
fn what_one_turn_drains_is_judged_in_the_order_it_was_written() {
    let lane = |s: u64| usize::from((4..7).contains(&s));
    let mut got: Vec<Drained> = [0, 1]
        .into_iter()
        .flat_map(|q| (0..10u64).filter(move |s| lane(*s) == q))
        .map(|s| Drained {
            order: s,
            queue: lane(s),
            flow: Some((7, s)),
            bytes: Vec::new(),
        })
        .collect();
    assert_eq!(numbers(&got), [0, 1, 2, 3, 7, 8, 9, 4, 5, 6], "as drained");
    assert_eq!(in_write_order(&mut got), 3);
    assert_eq!(numbers(&got), (0..10).collect::<Vec<u64>>(), "as written");

    // A lane that wrote 1 before 0, beside a packet of no flow: as written, still out of
    // order (the daemon's, to be judged), and nothing counted as the draining's.
    let d = |order, flow| Drained {
        order,
        queue: 0,
        flow,
        bytes: Vec::new(),
    };
    let mut got = vec![d(2, None), d(0, Some((7, 1))), d(1, Some((7, 0)))];
    assert_eq!(in_write_order(&mut got), 0);
    assert_eq!(numbers(&got), [1, 0]);
}
