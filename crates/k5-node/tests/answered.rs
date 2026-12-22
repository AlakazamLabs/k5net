//! What answers a catch-up (control §8's table: "an entry that extends its head";
//! §8.2's Behind row asks again only after such entries; its last Behind row: "no valid
//! answer after the retries: stay on the current head; try again at the next trigger").
//!
//! A machine that is Behind is sent, every second, a copy of an entry it holds, by a
//! peer it is asking. That copy answers nothing: the asks are sent again 1, 3 and 7
//! seconds after the first and in no other second, and then the catch-up is given up.
//! (Until this was held, the node took any entry from a peer it was asking for an
//! answer, and asked afresh a second later: such a peer could keep it Behind, asking
//! every second and passing nothing on, for as long as it liked.)
//!
//! Nor does the announcement of a large entry (`ENTRY_BIG`) answer anything, of an entry
//! the machine holds or of one it does not: the last two tests.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::{CoSigner, Token, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5control::frames::Frame;
use k5control::state::State;
use k5node::{PeerId, Role};
use k5roster::log::tokens_needed;
use sim::setup::{disk, member, world};
use sim::{Host, P};

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;
const ENTRY_BIG: u8 = 0x26;
/// `GET_PART` and `ENTRY_PART` share a type.
const ENTRY_PART: u8 = 0x27;
const H1000: &str = "HB h1000 s1 1000 0 on";

/// An ordinary entry on a parent: its bytes, its id and the state after it.
fn on(
    network: [u8; 32],
    parent: &State,
    prev: [u8; 32],
    epoch: u64,
    seconds: u32,
) -> (Vec<u8>, [u8; 32], State) {
    let mut leases = parent.leases;
    leases[3] = seconds;
    let change = Change::SetLeases(leases);
    let after = apply(&P, parent, &change).expect("the change applies");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: network,
        epoch: epoch + 1,
        prev,
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let id = body.entry_id(&P);
    let tokens = [Token::A, Token::B];
    let need = tokens_needed(parent, &change);
    let signed = signed_entry(parent, body, &tokens[..need], None, CoSigner::Active);
    (signed.encode(), id, after)
}

/// The `GET_ENTRIES` the node sent since the last look: to whom.
fn asks(host: &Host) -> Vec<PeerId> {
    host.sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == GET_ENTRIES)
        .map(|(to, _, _)| *to)
        .collect()
}

fn head_frame(host: &Host, epoch: u64, head: [u8; 32]) -> Vec<u8> {
    Frame::Head {
        epoch,
        head,
        reroot: host.node.machine().expect("running").log().last_reroot(),
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1
}

#[test]
fn a_copy_it_holds_from_a_peer_it_is_asking_is_no_answer_to_the_catch_up() {
    let kc = world(&["HUBS 2", H1000]);
    let (h1, h2) = (kc.hubs["ha"], kc.hubs["hb"]);
    let network = kc.world.chain[0].body.entry_id(&P);
    let last = kc.world.chain.last().expect("a chain");
    let (e4, epoch4) = (last.body.entry_id(&P), last.body.epoch);
    // The entry it holds, as a peer would send it again.
    let e4_copy = Frame::Entry(last.encode()).encode().1;
    let (e5, e5_id, after5) = on(network, &kc.world.state, e4, epoch4, 4_000);
    let (_, e6_id, _) = on(network, &after5, e5_id, epoch4 + 1, 5_000);

    let mut m = Host::new(
        Role::Member,
        member(&kc, "alpha"),
        disk(&kc, Some((1_000, 1_000))),
    );
    m.device_seed = Some([0x26; 32]);
    m.start();
    assert!(m.ready.is_some(), "{:?}", m.alarms);
    m.session_up(h1, 1);
    m.session_up(h2, 2);
    m.sent.clear();

    // H1's HEAD shows a head two entries on: M asks H1 and every hub, and is Behind.
    let head = head_frame(&m, epoch4 + 2, e6_id);
    m.frame(h1, 1, HEAD, &head);
    let mut first = asks(&m);
    first.sort_unstable();
    let mut both = vec![h1, h2];
    both.sort_unstable();
    assert_eq!(first, both, "the first asks: {:?}", m.trace);
    let abandoned = m.node.counts().asks_abandoned;

    // Every second H2, which is being asked, sends a copy of E4, which M holds.
    for second in 1..=12u64 {
        m.sent.clear();
        m.frame(h2, 2, ENTRY, &e4_copy);
        m.quiet(1);
        let mut again = asks(&m);
        again.sort_unstable();
        let want = if matches!(second, 1 | 3 | 7) {
            both.clone()
        } else {
            Vec::new()
        };
        assert_eq!(
            again, want,
            "the asks {second} s after the first: sent again at 1, 3 and 7 s, and a held \
             copy starts none"
        );
    }
    // "No valid answer after the retries: stay on the current head; try again at the
    // next trigger", and the machine is Synced.
    assert_eq!(
        m.node.counts().asks_abandoned,
        abandoned + 1,
        "the catch-up is given up after its last repeat"
    );
    assert_eq!(
        m.node.machine().expect("running").log().head(),
        e4,
        "it stays on its head"
    );
    // Synced: an entry that extends its head is applied and passed on (a machine that
    // is Behind passes nothing on).
    m.sent.clear();
    m.frame(h1, 1, ENTRY, &Frame::Entry(e5.clone()).encode().1);
    assert_eq!(m.node.machine().expect("running").log().head(), e5_id);
    assert!(
        m.sent
            .iter()
            .any(|(to, ctype, _)| *to == h2 && *ctype == ENTRY),
        "Synced, it passes E5 on: {:?}",
        m.trace
    );
    // And the next trigger starts a catch-up again.
    m.sent.clear();
    m.frame(h2, 2, HEAD, &head);
    assert!(
        asks(&m).contains(&h2),
        "a HEAD that shows a higher epoch is the next trigger: {:?}",
        m.trace
    );
}

/// An entry that extends the head, from a peer it is asking, is an answer: the machine
/// asks again a second later while more is owed.
#[test]
fn an_entry_that_extends_the_head_from_a_peer_it_is_asking_is_an_answer() {
    let kc = world(&["HUBS 2", H1000]);
    let h1 = kc.hubs["ha"];
    let network = kc.world.chain[0].body.entry_id(&P);
    let last = kc.world.chain.last().expect("a chain");
    let (e4, epoch4) = (last.body.entry_id(&P), last.body.epoch);
    let (e5, e5_id, after5) = on(network, &kc.world.state, e4, epoch4, 4_000);
    let (_, e6_id, _) = on(network, &after5, e5_id, epoch4 + 1, 5_000);

    let mut m = Host::new(
        Role::Member,
        member(&kc, "alpha"),
        disk(&kc, Some((1_000, 1_000))),
    );
    m.device_seed = Some([0x26; 32]);
    m.start();
    assert!(m.ready.is_some(), "{:?}", m.alarms);
    m.session_up(h1, 1);
    m.sent.clear();
    let head = head_frame(&m, epoch4 + 2, e6_id);
    m.frame(h1, 1, HEAD, &head);
    assert_eq!(asks(&m), [h1], "{:?}", m.trace);
    // E5 in answer: applied, and E6 is still owed.
    m.sent.clear();
    m.frame(h1, 1, ENTRY, &Frame::Entry(e5).encode().1);
    assert_eq!(m.node.machine().expect("running").log().head(), e5_id);
    m.sent.clear();
    m.quiet(1);
    assert_eq!(asks(&m), [h1], "it asks again while more is owed");
    // That ask is a new one, with its own repeats: 1 s after it, not 2 s after the first.
    m.sent.clear();
    m.quiet(1);
    assert_eq!(asks(&m), [h1], "the new ask's first repeat");
    m.sent.clear();
    m.quiet(1);
    assert!(asks(&m).is_empty(), "and its second is 2 s after that");
}

/// The announcement of a large entry (`ENTRY_BIG`) answers nothing either: a large entry
/// answers a catch-up when it is whole and extends the head, as any entry does. A peer
/// the machine is asking announces one every second for 12 s. `held`: the entry
/// announced is one the machine holds (its head); else one it does not hold, which it
/// begins to fetch. In both the asks are sent again 1, 3 and 7 seconds after the first
/// and in no other second, and then the catch-up is given up.
fn an_announcement_every_second(held: bool) {
    let kc = world(&["HUBS 2", H1000]);
    let (h1, h2) = (kc.hubs["ha"], kc.hubs["hb"]);
    let network = kc.world.chain[0].body.entry_id(&P);
    let last = kc.world.chain.last().expect("a chain");
    let (e4, epoch4) = (last.body.entry_id(&P), last.body.epoch);
    let (e5, e5_id, after5) = on(network, &kc.world.state, e4, epoch4, 4_000);
    let (_, e6_id, _) = on(network, &after5, e5_id, epoch4 + 1, 5_000);
    // A length above an `ENTRY`'s limit (196,608), as every `ENTRY_BIG` names.
    let announce = Frame::EntryBig {
        entry_id: if held { e4 } else { [0xEE; 32] },
        length: 200_000,
    }
    .encode()
    .1;

    let mut m = Host::new(
        Role::Member,
        member(&kc, "alpha"),
        disk(&kc, Some((1_000, 1_000))),
    );
    m.device_seed = Some([0x26; 32]);
    m.start();
    assert!(m.ready.is_some(), "{:?}", m.alarms);
    m.session_up(h1, 1);
    m.session_up(h2, 2);
    m.sent.clear();

    let head = head_frame(&m, epoch4 + 2, e6_id);
    m.frame(h1, 1, HEAD, &head);
    let mut first = asks(&m);
    first.sort_unstable();
    let mut both = vec![h1, h2];
    both.sort_unstable();
    assert_eq!(first, both, "the first asks: {:?}", m.trace);
    let before = m.node.counts();
    let (abandoned, malformed) = (before.asks_abandoned, before.malformed);
    let (entries_held, big_announced) = (before.entries_held, before.big_announced);

    let mut parts_asked = 0;
    for second in 1..=12u64 {
        m.sent.clear();
        m.frame(h2, 2, ENTRY_BIG, &announce);
        parts_asked += m
            .sent
            .iter()
            .filter(|(to, ctype, _)| *to == h2 && *ctype == ENTRY_PART)
            .count();
        m.quiet(1);
        let mut again = asks(&m);
        again.sort_unstable();
        let want = if matches!(second, 1 | 3 | 7) {
            both.clone()
        } else {
            Vec::new()
        };
        assert_eq!(
            again, want,
            "the asks {second} s after the first: sent again at 1, 3 and 7 s, and an \
             announcement starts none (held: {held})"
        );
    }
    // Each announcement was read as one: none was malformed. One of an entry it holds
    // is counted as held and nothing is asked for; one of an entry it does not hold is
    // counted as announced and its first part is asked for.
    let after = m.node.counts();
    assert_eq!(after.malformed, malformed, "no announcement was malformed");
    if held {
        assert_eq!(after.entries_held, entries_held + 12);
        assert_eq!(after.big_announced, big_announced);
        assert_eq!(parts_asked, 0, "nothing is fetched of an entry it holds");
    } else {
        assert_eq!(after.entries_held, entries_held);
        assert_eq!(after.big_announced, big_announced + 12);
        assert!(
            parts_asked >= 1,
            "the entry it does not hold is being fetched"
        );
    }
    assert_eq!(
        after.asks_abandoned,
        abandoned + 1,
        "the catch-up is given up after its last repeat"
    );
    assert_eq!(
        m.node.machine().expect("running").log().head(),
        e4,
        "it stays on its head"
    );
    // Synced: an entry that extends its head is applied and passed on.
    m.sent.clear();
    m.frame(h1, 1, ENTRY, &Frame::Entry(e5).encode().1);
    assert_eq!(m.node.machine().expect("running").log().head(), e5_id);
    assert!(
        m.sent
            .iter()
            .any(|(to, ctype, _)| *to == h2 && *ctype == ENTRY),
        "Synced, it passes E5 on: {:?}",
        m.trace
    );
}

#[test]
fn the_announcement_of_a_large_entry_it_holds_is_no_answer_to_the_catch_up() {
    an_announcement_every_second(true);
}

#[test]
fn the_announcement_of_a_large_entry_it_does_not_hold_is_no_answer_to_the_catch_up() {
    an_announcement_every_second(false);
}
