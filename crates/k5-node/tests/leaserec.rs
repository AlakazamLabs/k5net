//! The reference's record of a pair's lease (CN173; control draft 108, §6.3 rule 4),
//! replayed on real nodes: `vectors/control/ref/node/node-pair-lease.json`.
//!
//! What is compared is the node's part: at each second the record lists, what each
//! machine's node says of the other, its direct-path and its relayed-path lease
//! ([`Lease`], the `data` of the node's `Admit`), with `est − top` as the node has it.
//! The record's word for the session ("yes" while either lease holds, else
//! "control-only": K5P §2) is the daemon's to give from those two; here it is checked
//! against them. Which path an IP packet goes on, and what is dropped where it
//! arrives (paths §5, PN55), is the path manager's part of the record and is not read.
//!
//! The machines are the time cases' world, whose leases are the values a network is
//! born with: `A` is charlie (role 4, 900 seconds) and `B` is alpha (role 1, 86,400);
//! `C` is alpha and `D` is delta, a member of role 1 added by an entry of its own. Each
//! accepts the same heartbeat from its hub at its own second 0, so `est` = `top` there,
//! and the signer is then silent. In (a') `B` accepted it two seconds before `A` did.
//!
//! Every case is run as the daemon runs a node, with a `Tick` only at the instants the
//! node asks for: a lease that ends between two `est` saves (901 is 1 second after one)
//! has to be in that answer. The windows up to 86,403 are run again with a `Tick` each
//! second.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::json::{self, Json};
use judge::timecase::Kc;
use judge::{CoSigner, Token, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5node::{Lease, PeerId, Role};
use k5roster::admit::pair_lease;
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const HEARTBEAT: u8 = 0x13;

/// The world, and its heartbeat issued at 2,000.
fn the_world() -> Kc {
    world(&["HUBS 1", "HB h2000 s1 2000 0 on"])
}

/// One more entry on the world's chain, approved by tokens A and B.
fn entry(kc: &mut Kc, change: &Change) {
    let state = kc.world.state.clone();
    let after = apply(&P, &state, change).expect("the change applies");
    let last = kc.world.chain.last().expect("a chain");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: kc.world.chain[0].body.entry_id(&P),
        epoch: last.body.epoch + 1,
        prev: last.body.entry_id(&P),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let signed = signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active);
    kc.world.chain.push(signed);
    kc.world.state = after;
}

/// How a machine's clock is run.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Clock {
    /// A `Tick` at each instant the node asks for and at no other, as the daemon gives
    /// them.
    AsAsked,
    /// A `Tick` each second.
    EachSecond,
}

/// A machine that has just accepted the world's heartbeat on a session with `from`:
/// `est` = `top` = 2,000 at its own second 0.
fn machine(kc: &Kc, role: Role, me: PeerId, from: PeerId) -> Host {
    let mut host = started(role, me, disk(kc, Some((1000, 1000))));
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(from, 10);
    host.frame(from, 10, HEARTBEAT, &kc.objects["h2000"].0);
    assert_eq!(
        host.node.time(),
        (Some(2000), Some(2000)),
        "{:?}",
        host.alarms
    );
    host
}

/// The machine's clock runs to `secs` seconds after it accepted the heartbeat.
fn run_to(host: &mut Host, secs: u64, clock: Clock) {
    let end = secs * 1000;
    assert!(host.ms <= end, "the record's seconds go forward");
    match clock {
        Clock::AsAsked => while host.quiet_step(end) {},
        Clock::EachSecond => {
            while host.ms < end {
                host.tick(1);
            }
        }
    }
}

/// `est − top` as the node has them.
fn est_less_top(host: &Host) -> u64 {
    let (top, est) = host.node.time();
    est.expect("an est") - top.expect("a top")
}

fn flag(value: &Json) -> bool {
    match value {
        Json::Bool(flag) => *flag,
        other => panic!("not true or false: {other:?}"),
    }
}

fn role_of(kc: &Kc, peer: &PeerId) -> u8 {
    kc.world
        .state
        .members
        .iter()
        .find(|m| &m.peer_id == peer)
        .expect("a member")
        .role
}

/// One case of two members, `x` and `y` (the record's letters): every second the case
/// lists, up to `last`, at both ends.
fn pair(kc: &Kc, case: &Json, letters: [&str; 2], ids: [PeerId; 2], clock: Clock, last: u64) {
    let hub = kc.hubs["ha"];
    let [x, y] = letters;
    // The number each end uses (§6.3 rule 4), as the roster gives it for the two roles.
    let leases = case
        .get(&format!(
            "the direct lease at {x} for {y}, and at {y} for {x}"
        ))
        .list();
    for (n, lease) in leases.iter().enumerate() {
        let (mine, peers) = (role_of(kc, &ids[n]), role_of(kc, &ids[1 - n]));
        assert_eq!(
            pair_lease(&kc.world.state.leases, peers, Some(mine)).map(u64::from),
            Some(lease.number()),
            "the lease {} uses for {}",
            letters[n],
            letters[1 - n]
        );
    }
    let mut hosts = [
        machine(kc, Role::Member, ids[0], hub),
        machine(kc, Role::Member, ids[1], hub),
    ];
    let mut compared = 0;
    for row in case.get("seconds").list() {
        let t = row.get("t").number();
        if t > last {
            continue;
        }
        let at = row.get(&format!("est - top at {x}, {y}")).list();
        for n in 0..2 {
            let (me, other) = (letters[n], letters[1 - n]);
            let secs = at[n].number();
            run_to(&mut hosts[n], secs, clock);
            // The node's `est` is as of the last instant it was run. With a `Tick` each
            // second that is this one; run as the daemon runs it, it is this one only
            // where the node asked to be run now, and what it says of the peer is
            // compared either way.
            let est = est_less_top(&hosts[n]);
            match clock {
                Clock::EachSecond => assert_eq!(est, secs, "est − top at {me}, t = {t}"),
                Clock::AsAsked => assert!(est <= secs, "est − top at {me}, t = {t}: {est}"),
            }
            let said = row
                .get(&format!(
                    "at {me}: leases for {other} (direct, relayed), admit, its IP on, at {other}"
                ))
                .list();
            let want = Lease {
                direct: flag(&said[0].list()[0]),
                relayed: flag(&said[0].list()[1]),
            };
            assert_eq!(
                hosts[n].admits[&ids[1 - n]],
                (false, want),
                "{clock:?}: what {me}'s node says of {other} at t = {t} (est − top = {secs})"
            );
            // K5P §2: the session's admit is yes while either lease holds.
            let word = if want.direct || want.relayed {
                "yes"
            } else {
                "control-only"
            };
            assert_eq!(said[1].text(), word, "the record's admit at {me}, t = {t}");
            compared += 1;
        }
    }
    assert!(compared >= 12, "{compared} ends compared");
}

/// The record's `A` (role 4) and `B` (role 1).
fn a_and_b(kc: &Kc) -> [PeerId; 2] {
    let ids = [member(kc, "charlie"), member(kc, "alpha")];
    assert_eq!((role_of(kc, &ids[0]), role_of(kc, &ids[1])), (4, 1));
    ids
}

/// The world with `D` in it, and the record's `C` and `D`: both of role 1.
fn c_and_d() -> (Kc, [PeerId; 2]) {
    let mut kc = the_world();
    let mut delta = kc.world.member("delta", "kd");
    delta.role = 1;
    let d = delta.peer_id;
    entry(&mut kc, &Change::AddMember(Box::new(delta)));
    let ids = [member(&kc, "alpha"), d];
    assert_eq!((role_of(&kc, &ids[0]), role_of(&kc, &ids[1])), (1, 1));
    (kc, ids)
}

const CASE_A: &str = "(a) A of role 4, B of role 1, the clocks agree";
const CASE_A2: &str = "(a') the same, B's est 2 seconds ahead of A's";
const CASE_B: &str = "(b) C and D, both of role 1";

/// (a), (a') and (b), each machine run as the daemon runs it: at `A` the direct lease
/// for `B` is out at 901, exactly as `B`'s for `A` is; both relayed leases hold to
/// 604,800; and two machines of role 1 hold the direct lease to 86,400.
#[test]
fn node_pair_lease_second_by_second_at_both_ends() {
    let record = json::vector("node/node-pair-lease");
    let kc = the_world();
    let ids = a_and_b(&kc);
    pair(
        &kc,
        record.get(CASE_A),
        ["A", "B"],
        ids,
        Clock::AsAsked,
        u64::MAX,
    );
    pair(
        &kc,
        record.get(CASE_A2),
        ["A", "B"],
        ids,
        Clock::AsAsked,
        u64::MAX,
    );
    let (kc, ids) = c_and_d();
    pair(
        &kc,
        record.get(CASE_B),
        ["C", "D"],
        ids,
        Clock::AsAsked,
        u64::MAX,
    );
}

/// The same with a `Tick` each second: (a) to 903, (a') and (b) whole.
#[test]
fn node_pair_lease_the_same_with_a_tick_each_second() {
    let record = json::vector("node/node-pair-lease");
    let kc = the_world();
    let ids = a_and_b(&kc);
    pair(
        &kc,
        record.get(CASE_A),
        ["A", "B"],
        ids,
        Clock::EachSecond,
        903,
    );
    pair(
        &kc,
        record.get(CASE_A2),
        ["A", "B"],
        ids,
        Clock::EachSecond,
        u64::MAX,
    );
    let (kc, ids) = c_and_d();
    pair(
        &kc,
        record.get(CASE_B),
        ["C", "D"],
        ids,
        Clock::EachSecond,
        u64::MAX,
    );
}

/// (c): `A` and a hub. "No lease at either end, at any est" (rule 6): at each `est − top`
/// the record lists, `A`'s node says of the hub, and the hub's node of `A`, that data
/// may go on both kinds of path.
#[test]
fn node_pair_lease_a_hub_is_never_leased() {
    let record = json::vector("node/node-pair-lease");
    let kc = the_world();
    let (a, hub) = (member(&kc, "charlie"), kc.hubs["ha"]);
    let mut at_a = machine(&kc, Role::Member, a, hub);
    let mut at_hub = machine(&kc, Role::Hub, hub, a);
    let open = (
        false,
        Lease {
            direct: true,
            relayed: true,
        },
    );
    let Json::Object(rows) = record.get("(c) A and a hub") else {
        panic!("(c) is an object");
    };
    let mut seen = Vec::new();
    for (key, row) in rows {
        let secs: u64 = key
            .strip_prefix("est - top = ")
            .expect("a row of (c)")
            .parse()
            .expect("seconds");
        run_to(&mut at_a, secs, Clock::AsAsked);
        run_to(&mut at_hub, secs, Clock::AsAsked);
        // Each of these seconds is one both nodes asked to be run at (an `est` save, or
        // the second after a lease's last), so `est` is this instant's.
        assert_eq!(est_less_top(&at_a), secs);
        assert_eq!(est_less_top(&at_hub), secs);
        // The record: no lease is used at either end, and none stops data.
        for end in [
            "at A for the hub: direct, relayed",
            "at the hub for A: direct, relayed",
        ] {
            let none = row.get(end).list();
            assert!(
                matches!(none, [Json::Null, Json::Null]),
                "{key}, {end}: {none:?}"
            );
        }
        assert!(!flag(
            row.get("at A, data toward the hub stopped by a lease")
        ));
        assert_eq!(at_a.admits[&hub], open, "A's node of the hub, {key}");
        assert_eq!(at_hub.admits[&a], open, "the hub's node of A, {key}");
        seen.push(secs);
    }
    assert_eq!(seen, [0, 900, 901, 86_401, 604_801]);
}
