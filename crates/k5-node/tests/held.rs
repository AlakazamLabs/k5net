//! Slice 2d: held re-roots, vetoes, signer's objections, and the end of a hold
//! (control §4.3, §5.4, §8.1 `GET_HELD` and `HELD_END`, drafts 59 and 60).
//!
//! CN139 has no record of the reference yet and the model has no `GET_HELD` exchange
//! at frame level: each case here is this crate's own reading of the spec, one test
//! for each case of the row, with the frames lost and put out of order by the test.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::hybrid_sign;
use judge::json;
use judge::rerootcase::{Kb, key_record, key_sign, signer};
use k5control::entry::SignedEntry;
use k5control::file;
use k5control::frames::Frame;
use k5control::objects::{Heartbeat, Notice};
use k5node::files;
use k5node::{Answer, Command, ExportKind, FileId, Input, PeerId, Role};
use k5roster::reroot::Machine;
use sim::{Host, P};

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;
const HEARTBEAT: u8 = 0x13;
const OBJECTION: u8 = 0x1A;
const GET_HELD: u8 = 0x25;
const HELD_END: u8 = 0x2B;

/// The hold of every held form here, in seconds.
const HOLD: u64 = 86_400;

fn kb(lines: &[&str]) -> Kb {
    let lines: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    Kb::new(&lines)
}

/// The world most cases use: one hub, and a re-root by one token (`t3`), which is held.
fn one_hub() -> Kb {
    kb(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF ht 7 t3 s1 t3,tx s1,s2",
        "DEF bad 50 t8,t9 s1 t8,t9 s1,s2",
    ])
}

fn disk_of(kb: &Kb, hub: Option<PeerId>, given: &[&str]) -> BTreeMap<FileId, Vec<u8>> {
    let mut machine = Machine::start(&P, kb.chain.clone(), hub).expect("a machine");
    for name in given {
        machine.give(&P, &kb.bytes[*name]);
    }
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    disk
}

/// A peer for a test's own frames: a node takes a session only with a peer it admits
/// (policy §2), so it is a member of the world's state and not a made-up id. `signer`:
/// the signer's machine (role 5), else the first member that is not.
fn a_peer(kb: &Kb, signer: bool) -> PeerId {
    let machine = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    let hubs: Vec<PeerId> = kb.hubs.iter().map(|(_, id)| *id).collect();
    machine
        .log()
        .state()
        .members
        .iter()
        .find(|m| (m.role == 5) == signer && !hubs.contains(&m.peer_id))
        .unwrap_or_else(|| panic!("the world has no such member (signer: {signer})"))
        .peer_id
}

/// A member of the world (its first), started on the world's chain.
fn member(kb: &Kb) -> Host {
    let machine = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    let hubs: Vec<PeerId> = kb.hubs.iter().map(|(_, id)| *id).collect();
    let me = machine
        .log()
        .state()
        .members
        .iter()
        .map(|m| m.peer_id)
        .find(|id| !hubs.contains(id))
        .expect("a member that is no hub");
    let mut host = Host::new(Role::Member, me, disk_of(kb, None, &[]));
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host
}

/// `secs` seconds pass on a running daemon.
fn pass(host: &mut Host, secs: u64) {
    // A running daemon reads its clock at least once a minute; a longer gap between
    // two ticks is a sleep (the node's `SLEPT_SECS`), which a test asks for by name.
    let mut left = secs;
    loop {
        let step = left.min(60);
        host.ms += step * 1000;
        host.give(Input::Tick);
        left -= step;
        if left == 0 {
            break;
        }
    }
}

fn machine(host: &Host) -> &Machine {
    host.node.machine().expect("a running node")
}

/// The nonces of the `GET_HELD`s in what the host has sent to `hub`; the list is taken.
fn asked(host: &mut Host, hub: PeerId) -> Vec<[u8; 8]> {
    let sent = std::mem::take(&mut host.sent);
    sent.iter()
        .filter(|(peer, ctype, _)| *peer == hub && *ctype == GET_HELD)
        .map(
            |(_, _, body)| match Frame::decode(GET_HELD, body).expect("a GET_HELD") {
                Frame::GetHeld { nonce } => nonce,
                other => panic!("{other:?}"),
            },
        )
        .collect()
}

/// A `HEAD` as a hub at the member's own head would send it.
fn head_of(host: &Host) -> Vec<u8> {
    let log = machine(host).log();
    Frame::Head {
        epoch: log.head_epoch(),
        head: log.head(),
        reroot: log.last_reroot(),
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1
}

struct End {
    base: [u8; 32],
    vetoes: Vec<[u8; 34]>,
    objected: Vec<[u8; 34]>,
    held: Vec<[u8; 32]>,
}

fn end(host: &Host) -> End {
    End {
        base: machine(host).log().last_reroot(),
        vetoes: Vec::new(),
        objected: Vec::new(),
        held: Vec::new(),
    }
}

fn held_end(nonce: [u8; 8], end: &End) -> Vec<u8> {
    Frame::HeldEnd {
        nonce,
        base: end.base,
        vetoes: end.vetoes.clone(),
        objected: end.objected.clone(),
        held: end.held.clone(),
    }
    .encode()
    .1
}

/// A member that holds `ht`, given by its one hub, at the second its hold ends: it has
/// just asked the hub `GET_HELD`. Returns the member, the hub and the nonce.
fn at_hold_end(kb: &Kb, name: &str) -> (Host, PeerId, [u8; 8]) {
    let mut host = member(kb);
    let hub = kb.hubs[0].1;
    host.session_up(hub, 1);
    host.frame(hub, 1, ENTRY, &kb.bytes[name]);
    assert_eq!(machine(&host).held(), [kb.id_of[name]], "{:?}", host.alarms);
    assert!(host.alarms.iter().any(|a| a.contains("a re-root is held")));
    pass(&mut host, HOLD - 1);
    assert_eq!(
        asked(&mut host, hub),
        [] as [[u8; 8]; 0],
        "the hold still runs"
    );
    pass(&mut host, 1);
    let nonces = asked(&mut host, hub);
    assert_eq!(nonces.len(), 1, "GET_HELD at the hold's end");
    (host, hub, nonces[0])
}

#[test]
fn a_running_hold_is_saved_every_sixty_seconds_and_goes_on_after_a_restart() {
    // Control §4.3 "Kept": a held re-root is saved when it is first received, "with how
    // much of its hold has run", and again every 60 seconds.
    let kb = one_hub();
    let mut host = member(&kb);
    let hub = kb.hubs[0].1;
    host.session_up(hub, 1);
    host.frame(hub, 1, ENTRY, &kb.bytes["ht"]);
    assert_eq!(machine(&host).hold_ends_in(), Some(HOLD));
    pass(&mut host, 3_030);
    assert_eq!(machine(&host).hold_ends_in(), Some(HOLD - 3_030));
    // The process dies 30 seconds after the last save: those 30 are not counted, and
    // no more than a minute ever is.
    host.crash();
    assert_eq!(machine(&host).held(), [kb.id_of["ht"]]);
    assert_eq!(machine(&host).hold_ends_in(), Some(HOLD - 3_000));
    // The hold goes on from there, and the hub is asked at its end.
    host.session_up(hub, 2);
    host.sent.clear();
    pass(&mut host, HOLD - 3_000 - 1);
    assert_eq!(asked(&mut host, hub).len(), 0);
    pass(&mut host, 1);
    assert_eq!(asked(&mut host, hub).len(), 1);
}

#[test]
fn cn139_a_head_of_the_hubs_own_ends_no_answer_and_the_veto_drops_the_re_root() {
    let kb = one_hub();
    let (mut host, hub, nonce) = at_hold_end(&kb, "ht");
    let before = machine(&host).log().head();
    // A HEAD the hub sent by itself arrives first: nothing is applied.
    host.frame(hub, 1, HEAD, &head_of(&host));
    assert_eq!(machine(&host).held(), [kb.id_of["ht"]]);
    assert_eq!(machine(&host).log().head(), before);
    // Then the answer: the veto, HEAD, HELD_END naming the vetoed key.
    host.frame(hub, 1, OBJECTION, &kb.veto("t3@e0@t1"));
    assert!(machine(&host).held().is_empty(), "dropped at the veto");
    assert!(host.alarms.iter().any(|a| a.contains("dropped for good")));
    host.frame(hub, 1, HEAD, &head_of(&host));
    let mut named = end(&host);
    named.vetoes = vec![key_record("t3")];
    host.frame(hub, 1, HELD_END, &held_end(nonce, &named));
    assert_eq!(machine(&host).log().head(), before, "nothing was applied");
    assert_eq!(host.node.counts().held_applied, 0);
    // The veto is saved: a restart still refuses the re-root.
    host.crash();
    assert!(machine(&host).held().is_empty());
    assert_eq!(machine(&host).vetoes().len(), 1);
}

#[test]
fn cn139_with_no_veto_it_is_applied_at_the_held_end_and_at_neither_head() {
    let kb = one_hub();
    let (mut host, hub, nonce) = at_hold_end(&kb, "ht");
    let before = machine(&host).log().head();
    host.frame(hub, 1, HEAD, &head_of(&host));
    host.frame(hub, 1, HEAD, &head_of(&host));
    assert_eq!(machine(&host).log().head(), before, "a HEAD ends no answer");
    assert_eq!(machine(&host).held(), [kb.id_of["ht"]]);
    host.frame(hub, 1, HELD_END, &held_end(nonce, &end(&host)));
    assert_eq!(machine(&host).log().head(), kb.id_of["ht"]);
    assert_eq!(machine(&host).log().last_reroot(), kb.id_of["ht"]);
    assert!(machine(&host).held().is_empty());
    let counts = host.node.counts();
    assert_eq!((counts.held_ends_whole, counts.held_applied), (1, 1));
    // It is on disk: a restart is on the re-root.
    host.crash();
    assert_eq!(machine(&host).log().last_reroot(), kb.id_of["ht"]);
}

#[test]
fn cn139_a_veto_whose_frame_is_lost_is_named_and_asked_for_again() {
    let kb = one_hub();
    let (mut host, hub, nonce) = at_hold_end(&kb, "ht");
    let before = machine(&host).log().head();
    // The veto's frame is lost. The HELD_END names its key: not whole.
    let mut named = end(&host);
    named.vetoes = vec![key_record("t3")];
    host.frame(hub, 1, HELD_END, &held_end(nonce, &named));
    assert_eq!(machine(&host).log().head(), before);
    assert_eq!(machine(&host).held(), [kb.id_of["ht"]]);
    assert_eq!(host.node.counts().held_ends_open, 1);
    // It asks again, with a new nonce, after 1 second.
    pass(&mut host, 1);
    let again = asked(&mut host, hub);
    assert_eq!(again.len(), 1);
    assert_ne!(again[0], nonce);
    // This time the veto comes, and the re-root is dropped.
    host.frame(hub, 1, OBJECTION, &kb.veto("t3@e0@t1"));
    assert!(machine(&host).held().is_empty());
    host.frame(hub, 1, HELD_END, &held_end(again[0], &named));
    assert_eq!(machine(&host).log().head(), before);
    assert_eq!(host.node.counts().held_applied, 0);
}

#[test]
fn cn139_a_held_end_that_overtakes_the_veto_applies_nothing() {
    let kb = one_hub();
    let (mut host, hub, nonce) = at_hold_end(&kb, "ht");
    let before = machine(&host).log().head();
    let mut named = end(&host);
    named.vetoes = vec![key_record("t3")];
    host.frame(hub, 1, HELD_END, &held_end(nonce, &named));
    assert_eq!(
        machine(&host).held(),
        [kb.id_of["ht"]],
        "not until the veto"
    );
    assert_eq!(machine(&host).log().head(), before);
    host.frame(hub, 1, OBJECTION, &kb.veto("t3@e0@t1"));
    assert!(machine(&host).held().is_empty());
    assert_eq!(machine(&host).log().head(), before);
}

#[test]
fn cn139_a_named_key_that_does_not_approve_the_held_re_root_binds_until_its_veto_comes() {
    // The answer is whole when the machine has everything it names, "however each
    // reached it": a veto of t2, which did not approve `ht`, arrives after the
    // HELD_END that names it, and the answer is whole then, with no new HELD_END.
    let kb = one_hub();
    let (mut host, hub, nonce) = at_hold_end(&kb, "ht");
    let mut named = end(&host);
    named.vetoes = vec![key_record("t2")];
    host.frame(hub, 1, HELD_END, &held_end(nonce, &named));
    assert_eq!(machine(&host).held(), [kb.id_of["ht"]]);
    host.frame(hub, 1, OBJECTION, &kb.veto("t2@e0@t1"));
    assert_eq!(
        machine(&host).log().head(),
        kb.id_of["ht"],
        "whole: applied"
    );
}

#[test]
fn an_answer_that_is_whole_stays_whole_when_a_later_held_end_of_that_hub_names_more() {
    // Control §4.3: "An answer is whole when ... its `HELD_END` has arrived ... and the
    // machine has everything it names". Each ask's answer is its own. (Found by the
    // outside review of the model's part KH, its order E1: a node that kept only the
    // hub's LAST `HELD_END` judged the first answer by the second one's names, and with
    // the second's veto lost no answer was ever whole.)
    let kb = one_hub();
    let (mut host, hub, first) = at_hold_end(&kb, "ht");
    let before = machine(&host).log().head();
    // The first answer: the hub holds a re-root this machine has never been given.
    let mut one = end(&host);
    one.held = vec![kb.id_of["bad"]];
    host.frame(hub, 1, HELD_END, &held_end(first, &one));
    assert_eq!(
        machine(&host).log().head(),
        before,
        "not whole: `bad` was never given"
    );
    // It asks again. By then a veto of a key that did not approve `ht` has reached the
    // hub: the second answer names that key too, and the veto's frame is lost.
    pass(&mut host, 1);
    let again = asked(&mut host, hub);
    assert_eq!(again.len(), 1);
    let mut two = end(&host);
    two.held = vec![kb.id_of["bad"]];
    two.vetoes = vec![key_record("t2")];
    host.frame(hub, 1, HELD_END, &held_end(again[0], &two));
    assert_eq!(machine(&host).log().head(), before);
    // The re-root the FIRST answer named is given (and refused). The first answer is
    // whole now: it names nothing else. The second is not, and that changes nothing.
    host.frame(hub, 1, ENTRY, &kb.bytes["bad"]);
    assert_eq!(
        machine(&host).log().head(),
        kb.id_of["ht"],
        "the first answer is whole"
    );
    assert_eq!(host.node.counts().held_ends_whole, 1);
    assert!(machine(&host).vetoes().is_empty(), "the veto never came");
    // The same two answers the other way round in time change nothing either: a
    // machine given the second HELD_END first, then the first, then the re-root.
    let (mut host, hub, first) = at_hold_end(&kb, "ht");
    pass(&mut host, 1);
    let again = asked(&mut host, hub);
    host.frame(hub, 1, HELD_END, &held_end(again[0], &two));
    host.frame(hub, 1, HELD_END, &held_end(first, &one));
    assert_eq!(machine(&host).held(), [kb.id_of["ht"]]);
    host.frame(hub, 1, ENTRY, &kb.bytes["bad"]);
    assert_eq!(machine(&host).log().head(), kb.id_of["ht"]);
}

#[test]
fn a_nonce_counts_only_on_the_session_it_was_sent_on() {
    // Control §4.3: "the nonce of a `GET_HELD` this machine sent on that session". The
    // session with the hub ends before the answer comes; on the new session the old
    // nonce's HELD_END counts for nothing, and the hub is asked again at once.
    let kb = one_hub();
    let (mut host, hub, first) = at_hold_end(&kb, "ht");
    let before = machine(&host).log().head();
    host.session_down(hub, 1);
    host.session_up(hub, 2);
    let again = asked(&mut host, hub);
    assert_eq!(again.len(), 1, "asked on the new session");
    assert_ne!(again[0], first);
    let dropped = host.node.counts().held_ends_dropped;
    host.frame(hub, 2, HELD_END, &held_end(first, &end(&host)));
    assert_eq!(host.node.counts().held_ends_dropped, dropped + 1);
    assert_eq!(machine(&host).log().head(), before);
    assert_eq!(machine(&host).held(), [kb.id_of["ht"]]);
    // The answer to the ask sent on this session: whole.
    host.frame(hub, 2, HELD_END, &held_end(again[0], &end(&host)));
    assert_eq!(machine(&host).log().head(), kb.id_of["ht"]);
}

#[test]
fn when_one_of_two_sessions_with_a_hub_ends_it_is_asked_again_at_once_on_the_other() {
    // Two sessions with one hub that crossed. The ask went out while both were up; the
    // first is erased. No session will "come up", so the hub is asked again in that same
    // call, on the session that is left, and the answer to THAT ask counts.
    let kb = one_hub();
    let mut host = member(&kb);
    let hub = kb.hubs[0].1;
    host.session_up(hub, 1);
    host.session_up(hub, 2);
    host.frame(hub, 1, ENTRY, &kb.bytes["ht"]);
    assert_eq!(machine(&host).held(), [kb.id_of["ht"]], "{:?}", host.alarms);
    host.sent.clear();
    pass(&mut host, HOLD);
    let first = asked(&mut host, hub);
    assert_eq!(first.len(), 1, "GET_HELD at the hold's end");
    let before = machine(&host).log().head();
    // The first session is erased: asked again at once, with a new nonce.
    host.session_down(hub, 1);
    let again = asked(&mut host, hub);
    assert_eq!(
        again.len(),
        1,
        "asked again in the call that ended the session"
    );
    assert_ne!(again[0], first[0]);
    // The old nonce's HELD_END, arriving on the session that is left: nothing.
    let dropped = host.node.counts().held_ends_dropped;
    host.frame(hub, 2, HELD_END, &held_end(first[0], &end(&host)));
    assert_eq!(host.node.counts().held_ends_dropped, dropped + 1);
    assert_eq!(machine(&host).log().head(), before);
    // The answer to the ask sent since: whole, and the re-root is applied.
    host.frame(hub, 2, HELD_END, &held_end(again[0], &end(&host)));
    assert_eq!(machine(&host).log().head(), kb.id_of["ht"]);
    // When the hub's LAST session ends nothing is asked: there is nobody to ask.
    let (mut host, hub, _) = at_hold_end(&kb, "ht");
    host.session_down(hub, 1);
    assert_eq!(asked(&mut host, hub).len(), 0);
}

#[test]
fn cn139_a_hub_on_another_base_binds_nothing() {
    let kb = one_hub();
    let (mut host, hub, nonce) = at_hold_end(&kb, "ht");
    // It has applied the re-root: its base is the re-root, and it names a key.
    let other = End {
        base: kb.id_of["ht"],
        vetoes: vec![key_record("t3")],
        objected: vec![key_record("t2")],
        held: vec![[8; 32]],
    };
    host.frame(hub, 1, HELD_END, &held_end(nonce, &other));
    assert_eq!(
        machine(&host).log().head(),
        kb.id_of["ht"],
        "whole at the HELD_END"
    );
}

#[test]
fn cn139_a_key_vetoed_only_through_the_re_roots_list_counts() {
    // The base `kl` lists t3 as vetoed by t1; no machine here holds a veto object. A
    // re-root by t2 alone is held on it.
    let kb = kb(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF kl 50 t1,t2 s1 t1,t2,t3 s1,s2",
        "DEF h2 90 t2 s1 t2,tx s1,s2 kl",
        "CARRIES kl t3@t1",
    ]);
    let mut host = member(&kb);
    let hub = kb.hubs[0].1;
    host.session_up(hub, 1);
    host.frame(hub, 1, ENTRY, &kb.bytes["kl"]);
    assert_eq!(machine(&host).log().last_reroot(), kb.id_of["kl"]);
    assert!(machine(&host).vetoes().is_empty());
    host.frame(hub, 1, ENTRY, &kb.bytes["h2"]);
    assert_eq!(machine(&host).held(), [kb.id_of["h2"]], "{:?}", host.alarms);
    host.sent.clear();
    pass(&mut host, HOLD);
    let nonces = asked(&mut host, hub);
    assert_eq!(nonces.len(), 1);
    let mut named = end(&host);
    named.vetoes = vec![key_record("t3")];
    host.frame(hub, 1, HELD_END, &held_end(nonces[0], &named));
    assert_eq!(
        machine(&host).log().head(),
        kb.id_of["h2"],
        "counted: applied"
    );
}

#[test]
fn cn139_a_named_re_root_counts_once_given_and_one_never_given_is_asked_for() {
    let kb = one_hub();
    let (mut host, hub, nonce) = at_hold_end(&kb, "ht");
    let before = machine(&host).log().head();
    // `bad` is a re-root this machine is given and refuses; the hub also names one the
    // machine has never been given.
    host.frame(hub, 1, ENTRY, &kb.bytes["bad"]);
    assert_eq!(machine(&host).held(), [kb.id_of["ht"]]);
    host.sent.clear();
    let mut named = end(&host);
    named.held = vec![kb.id_of["ht"], kb.id_of["bad"], [7; 32]];
    host.frame(hub, 1, HELD_END, &held_end(nonce, &named));
    assert_eq!(machine(&host).log().head(), before, "not whole");
    // The one never given is asked for by name; the refused one is not.
    let wanted: Vec<[u8; 32]> = host
        .sent
        .iter()
        .filter(|(peer, ctype, _)| *peer == hub && *ctype == GET_ENTRIES)
        .map(
            |(_, _, body)| match Frame::decode(GET_ENTRIES, body).expect("a GET_ENTRIES") {
                Frame::GetEntries { want, .. } => want,
                other => panic!("{other:?}"),
            },
        )
        .collect();
    assert_eq!(wanted, [[7; 32]]);
    // With only the held and the refused one named, it is whole.
    pass(&mut host, 1);
    let again = asked(&mut host, hub);
    assert_eq!(again.len(), 1);
    named.held = vec![kb.id_of["ht"], kb.id_of["bad"]];
    host.frame(hub, 1, HELD_END, &held_end(again[0], &named));
    assert_eq!(machine(&host).log().head(), kb.id_of["ht"]);
}

#[test]
fn cn139_cn140_a_nonce_never_sent_and_an_answer_counts_for_the_holds_that_had_ended_at_its_ask() {
    // Two re-roots by different keys, the second given 100 seconds after the first.
    let kb = kb(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF ht 7 t3 s1 t3,tx s1,s2",
        "DEF h2 9 t2 s1 t2,tx s1,s2",
    ]);
    let two_held = |kb: &Kb| -> (Host, PeerId, [u8; 8]) {
        let mut host = member(kb);
        let hub = kb.hubs[0].1;
        host.session_up(hub, 1);
        host.frame(hub, 1, ENTRY, &kb.bytes["ht"]);
        pass(&mut host, 100);
        host.frame(hub, 1, ENTRY, &kb.bytes["h2"]);
        assert_eq!(machine(&host).held().len(), 2, "{:?}", host.alarms);
        host.sent.clear();
        pass(&mut host, HOLD - 100);
        let first = asked(&mut host, hub);
        assert_eq!(first.len(), 1, "the first hold has ended");
        (host, hub, first[0])
    };
    // 1. A nonce it never sent: dropped and counted.
    let (mut host, hub, first) = two_held(&kb);
    let before = machine(&host).log().head();
    host.frame(hub, 1, HELD_END, &held_end([0xEE; 8], &end(&host)));
    assert_eq!(host.node.counts().held_ends_dropped, 1);
    assert_eq!(machine(&host).log().head(), before);
    // 2. The hub is silent until the second hold has ended too; it is asked again then.
    // The answer to the FIRST ask arrives after that: it was sent after `ht`'s hold
    // ended, so it counts for `ht` (control §4.3, draft 61), which is applied; and a
    // machine that accepts a re-root drops the other one it held.
    pass(&mut host, 100);
    let second = asked(&mut host, hub);
    assert!(!second.is_empty() && !second.contains(&first));
    host.frame(hub, 1, HELD_END, &held_end(first, &end(&host)));
    assert_eq!(host.node.counts().held_ends_dropped, 1, "it is not dropped");
    assert_eq!(machine(&host).log().head(), kb.id_of["ht"]);
    assert!(machine(&host).held().is_empty(), "`h2` is dropped with it");
    // 3. The same, but a veto of t3 arrives first and drops `ht`. The answer to the
    // first ask then counts for nothing that is left: it was sent before `h2`'s hold
    // ended. The answer to an ask sent since counts for `h2`.
    let (mut host, hub, first) = two_held(&kb);
    let before = machine(&host).log().head();
    pass(&mut host, 100);
    let second = asked(&mut host, hub);
    host.frame(hub, 1, OBJECTION, &kb.veto("t3@e0@t1"));
    assert_eq!(machine(&host).held(), [kb.id_of["h2"]]);
    let mut named = end(&host);
    named.vetoes = vec![key_record("t3")];
    host.frame(hub, 1, HELD_END, &held_end(first, &named));
    assert_eq!(
        machine(&host).log().head(),
        before,
        "not for the second re-root"
    );
    assert_eq!(machine(&host).held(), [kb.id_of["h2"]]);
    let last = *second.last().expect("an ask");
    host.frame(hub, 1, HELD_END, &held_end(last, &named));
    assert_eq!(machine(&host).log().head(), kb.id_of["h2"]);
}

#[test]
fn cn139_only_an_objected_key_that_approves_a_re_root_held_under_step_three_binds() {
    // Drafts 60 and 65. `sn` names a brand-new signer key by two tokens: step 3's hold.
    let world = kb(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF sn 30 t1,t2 n1 t1,t2,t3 n1,n2",
        "DEF ht 7 t3 s1 t3,tx s1,s2",
    ]);
    // A hub that names objected keys that approve no re-root the machine holds under
    // step 3's hold (t3 approved `ht`, a one-token hold): none binds, and the answer is
    // whole at the HELD_END.
    let (mut host, hub, nonce) = at_hold_end(&world, "ht");
    let mut named = end(&host);
    named.objected = vec![key_record("t1"), key_record("t2"), key_record("t3")];
    host.frame(hub, 1, HELD_END, &held_end(nonce, &named));
    assert_eq!(machine(&host).log().head(), world.id_of["ht"]);
    // One that names an objected key that approves the held step-3 re-root, while the
    // key is not objected here: not whole; when the objection comes, the re-root is
    // dropped. One of its two keys is enough.
    let (mut host, hub, nonce) = at_hold_end(&world, "sn");
    let before = machine(&host).log().head();
    let mut named = end(&host);
    named.objected = vec![key_record("t2")];
    host.frame(hub, 1, HELD_END, &held_end(nonce, &named));
    assert_eq!(machine(&host).held(), [world.id_of["sn"]], "not whole");
    assert_eq!(machine(&host).log().head(), before);
    host.frame(hub, 1, OBJECTION, &world.objection("sn", &signer("s1")));
    assert!(machine(&host).held().is_empty(), "dropped at the objection");
    assert_eq!(machine(&host).log().head(), before);
}

#[test]
fn a_get_held_with_no_nonce_is_malformed_and_one_with_a_nonce_is_answered_in_order() {
    // A hub that holds `ht` and a veto of another key (t2, which did not approve it).
    let kb = kb(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF ht 7 t3 s1 t3,tx s1,s2",
        "HUBLIST h1 h2 h3",
    ]);
    let me = kb.hubs[0].1;
    let mut hub = Host::new(Role::Hub, me, disk_of(&kb, Some(me), &["ht"]));
    hub.start();
    assert!(hub.ready.is_some(), "{:?}", hub.alarms);
    let asker = a_peer(&kb, false);
    hub.session_up(asker, 1);
    // A new session is offered the held re-root.
    assert!(hub.sent.contains(&(asker, ENTRY, kb.bytes["ht"].clone())));
    hub.frame(asker, 1, OBJECTION, &kb.veto("t2@e0@t1"));
    assert_eq!(hub.node.counts().objections_kept, 1);
    hub.sent.clear();
    let malformed = hub.node.counts().malformed;
    hub.frame(asker, 1, GET_HELD, &[]);
    assert_eq!(hub.node.counts().malformed, malformed + 1);
    assert!(hub.sent.is_empty());
    hub.frame(asker, 1, GET_HELD, &[5; 8]);
    let types: Vec<u8> = hub.sent.iter().map(|(_, ctype, _)| *ctype).collect();
    assert_eq!(types, [OBJECTION, ENTRY, HEAD, HELD_END]);
    assert_eq!(hub.sent[0].2, kb.veto("t2@e0@t1"));
    assert_eq!(hub.sent[1].2, kb.bytes["ht"]);
    assert_eq!(
        Frame::decode(HELD_END, &hub.sent[3].2),
        Ok(Frame::HeldEnd {
            nonce: [5; 8],
            base: machine(&hub).log().last_reroot(),
            vetoes: vec![key_record("t2")],
            objected: Vec::new(),
            held: vec![kb.id_of["ht"]],
        })
    );
    // It serves the held re-root by name, and asks nobody anything.
    hub.sent.clear();
    let (_, ask) = Frame::GetEntries {
        from_epoch: 0,
        count: 1,
        want: kb.id_of["ht"],
    }
    .encode();
    hub.frame(asker, 1, GET_ENTRIES, &ask);
    assert_eq!(hub.sent, [(asker, ENTRY, kb.bytes["ht"].clone())]);
    assert_eq!(hub.node.counts().held_asks, 0);
}

/// Frames are carried between machines until nobody has one to send; `cut` drops what
/// one machine sends to another. What goes to a peer that is no machine here is not
/// carried.
fn carry(hosts: &mut [Host], ids: &[PeerId], cut: Option<(usize, usize)>) {
    for _ in 0..1_000 {
        let mut moved = false;
        for from in 0..hosts.len() {
            for (to, ctype, body) in std::mem::take(&mut hosts[from].sent) {
                moved = true;
                let Some(at) = ids.iter().position(|id| *id == to) else {
                    continue;
                };
                if cut == Some((from, at)) {
                    continue;
                }
                let me = ids[from];
                hosts[at].frame(me, 1, ctype, &body);
            }
        }
        if !moved {
            return;
        }
    }
    panic!("the machines never stop talking");
}

/// Three hubs in the list; two of them (0 and 1) and a member (2) are up, with a
/// session between each pair, and each holds `ht`: it was given to the member by a
/// peer that is no machine here, and the member passed it on.
fn three_that_hold_ht() -> (Kb, Vec<Host>, Vec<PeerId>) {
    let kb = kb(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF ht 7 t3 s1 t3,tx s1,s2",
        "HUBLIST h1 h2 h3",
    ]);
    let (h1, h2) = (kb.hubs[0].1, kb.hubs[1].1);
    let mut hosts: Vec<Host> = Vec::new();
    for hub in [h1, h2] {
        let mut host = Host::new(Role::Hub, hub, disk_of(&kb, Some(hub), &[]));
        host.start();
        hosts.push(host);
    }
    hosts.push(member(&kb));
    let ids: Vec<PeerId> = hosts.iter().map(|h| h.me).collect();
    for host in hosts.iter_mut() {
        let me = host.me;
        for peer in ids.iter().filter(|id| **id != me) {
            host.session_up(*peer, 1);
        }
    }
    carry(&mut hosts, &ids, None);
    // The third hub of the list, which is no machine here.
    let outside = kb.hubs[2].1;
    hosts[2].session_up(outside, 1);
    hosts[2].frame(outside, 1, ENTRY, &kb.bytes["ht"]);
    carry(&mut hosts, &ids, None);
    for host in &hosts {
        assert_eq!(machine(host).held(), [kb.id_of["ht"]], "{:?}", host.alarms);
    }
    (kb, hosts, ids)
}

#[test]
fn a_veto_given_to_one_hub_reaches_every_machine_and_nothing_is_applied() {
    let (kb, mut hosts, ids) = three_that_hold_ht();
    let before = machine(&hosts[2]).log().head();
    // Ten seconds before the hold ends a veto is given to h1: it passes it on at once
    // (control §4.3), and every machine drops the re-root.
    for host in hosts.iter_mut() {
        pass(host, HOLD - 10);
    }
    carry(&mut hosts, &ids, None);
    // The third hub of the list, which is no machine here.
    let outside = kb.hubs[2].1;
    hosts[0].session_up(outside, 1);
    hosts[0].sent.retain(|(peer, _, _)| *peer != outside);
    hosts[0].frame(outside, 1, OBJECTION, &kb.veto("t3@e0@t1"));
    carry(&mut hosts, &ids, None);
    for host in &hosts {
        assert!(machine(host).held().is_empty());
        assert_eq!(machine(host).vetoes().len(), 1);
    }
    // The hold's end comes and goes: nothing is applied anywhere, and nobody asks.
    for host in hosts.iter_mut() {
        pass(host, 20);
    }
    carry(&mut hosts, &ids, None);
    for host in &hosts {
        assert_eq!(machine(host).log().head(), before);
        assert_eq!(host.node.counts().held_applied, 0);
        assert_eq!(host.node.counts().held_asks, 0);
    }
}

#[test]
fn cn140_a_member_needs_two_hubs_of_three_and_a_hub_counts_itself_and_needs_one_other() {
    // Control §4.3, draft 61. The hold ends on all three. The member's GET_HELD to h2
    // is lost: one hub of three is not more than half, so the member applies nothing.
    // Each hub has the other's whole answer: with what it holds itself that is two of
    // three, and it applies.
    let (kb, mut hosts, ids) = three_that_hold_ht();
    let before = machine(&hosts[2]).log().head();
    for host in hosts.iter_mut() {
        pass(host, HOLD);
    }
    carry(&mut hosts, &ids, Some((2, 1)));
    assert_eq!(machine(&hosts[2]).held(), [kb.id_of["ht"]], "one of three");
    assert_eq!(machine(&hosts[2]).log().head(), before);
    assert_eq!(hosts[2].node.counts().held_ends_whole, 1);
    for hub in &hosts[..2] {
        assert_eq!(
            machine(hub).log().head(),
            kb.id_of["ht"],
            "itself and one other"
        );
        assert_eq!(hub.node.counts().held_applied, 1);
        assert_eq!(hub.node.counts().held_ends_whole, 1);
    }
    // The member asks again a second later, and this time h2 hears it: two of three.
    pass(&mut hosts[2], 1);
    carry(&mut hosts, &ids, None);
    assert_eq!(machine(&hosts[2]).log().head(), kb.id_of["ht"]);
}

#[test]
fn cn140_a_hub_of_three_with_no_other_hubs_answer_applies_nothing_and_an_only_hub_needs_nobody() {
    // A hub of a list of three that reaches no other hub: itself is one of three.
    let three = kb(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF ht 7 t3 s1 t3,tx s1,s2",
        "HUBLIST h1 h2 h3",
    ]);
    let me = three.hubs[0].1;
    let mut alone = Host::new(Role::Hub, me, disk_of(&three, Some(me), &["ht"]));
    alone.start();
    assert_eq!(machine(&alone).held(), [three.id_of["ht"]]);
    pass(&mut alone, HOLD + 100);
    assert_eq!(machine(&alone).held(), [three.id_of["ht"]], "one of three");
    assert_eq!(alone.node.counts().held_applied, 0);
    // A network's only hub: its held re-root is applied at its hold's end, and nobody
    // is asked. (Before draft 61 it could never be applied: there was no other hub.)
    let one = one_hub();
    let me = one.hubs[0].1;
    let mut only = Host::new(Role::Hub, me, disk_of(&one, Some(me), &["ht"]));
    only.start();
    pass(&mut only, HOLD - 1);
    assert_eq!(machine(&only).held(), [one.id_of["ht"]]);
    pass(&mut only, 1);
    assert_eq!(machine(&only).log().head(), one.id_of["ht"]);
    assert_eq!(only.node.counts().held_applied, 1);
    assert_eq!(only.node.counts().held_asks, 0);
    // It is saved.
    only.crash();
    assert_eq!(machine(&only).log().last_reroot(), one.id_of["ht"]);
}

#[test]
fn a_head_that_names_another_re_root_has_it_asked_for_and_raises_the_alarm_once() {
    let kb = one_hub();
    let mut host = member(&kb);
    let hub = kb.hubs[0].1;
    host.session_up(hub, 1);
    host.sent.clear();
    // The hub's HEAD names `bad` as its last re-root: bytes this machine has not seen.
    let log = machine(&host).log();
    let (_, head) = Frame::Head {
        epoch: log.head_epoch(),
        head: log.head(),
        reroot: kb.id_of["bad"],
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode();
    host.frame(hub, 1, HEAD, &head);
    let (_, ask) = Frame::GetEntries {
        from_epoch: 0,
        count: 1,
        want: kb.id_of["bad"],
    }
    .encode();
    assert_eq!(host.sent, [(hub, GET_ENTRIES, ask)]);
    assert!(
        !host.alarms.iter().any(|a| a.contains("conflict")),
        "no alarm unseen"
    );
    // It is delivered, and refused: now it is one this machine has seen and does not
    // follow. The alarm, once.
    host.frame(hub, 1, ENTRY, &kb.bytes["bad"]);
    let conflicts = |host: &Host| {
        host.alarms
            .iter()
            .filter(|a| a.contains("conflict"))
            .count()
    };
    assert_eq!(conflicts(&host), 1);
    host.frame(hub, 1, HEAD, &head);
    assert_eq!(conflicts(&host), 1, "once for each re-root");
    assert_eq!(host.node.counts().reroots_unfetched, 0);
    // One that nobody delivers: no alarm, and counted after the waits.
    let (_, other) = Frame::Head {
        epoch: machine(&host).log().head_epoch(),
        head: machine(&host).log().head(),
        reroot: [0x5A; 32],
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode();
    host.sent.clear();
    host.frame(hub, 1, HEAD, &other);
    // It is asked for by name, and again 1 and 3 seconds after (control §8, draft 97);
    // at 7 seconds it is counted as not given, and it is not asked for a fourth time.
    let by_name = Frame::GetEntries {
        from_epoch: 0,
        count: 1,
        want: [0x5A; 32],
    }
    .encode()
    .1;
    let asks = |host: &Host| {
        host.sent
            .iter()
            .filter(|(to, ctype, body)| *to == hub && *ctype == GET_ENTRIES && body == &by_name)
            .count()
    };
    assert_eq!(asks(&host), 1);
    for (step, so_far) in [(1, 2), (1, 2), (1, 3), (3, 3)] {
        pass(&mut host, step);
        assert_eq!(asks(&host), so_far, "{} s after the ask", host.ms / 1000);
        assert_eq!(host.node.counts().reroots_unfetched, 0);
    }
    pass(&mut host, 1);
    assert_eq!(asks(&host), 3, "not a fourth time");
    assert_eq!(host.node.counts().reroots_unfetched, 1);
    assert_eq!(conflicts(&host), 1);
}

#[test]
fn the_signers_console_shows_the_alarm_when_a_hub_names_a_re_root_it_does_not_follow() {
    // Control §8.1's conflict, at the signer (slice 5b's ruling, tested here as slice 5c
    // owed): a hub's `HEAD` names as its last re-root one the signer has not seen; it is
    // asked for by name; delivered, the signer refuses it; now a hub is naming a re-root
    // the signer was given and does not follow, and the signer's machine raises the
    // alarm, once.
    let kb = one_hub();
    let chain = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    let me = chain
        .log()
        .state()
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("the world's roster has a signer's machine")
        .peer_id;
    let mut host = Host::new(Role::Signer, me, disk_of(&kb, None, &[]));
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    assert!(host.node.signer().is_some());
    let hub = kb.hubs[0].1;
    host.session_up(hub, 1);
    host.sent.clear();
    let log = machine(&host).log();
    let (_, head) = Frame::Head {
        epoch: log.head_epoch(),
        head: log.head(),
        reroot: kb.id_of["bad"],
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode();
    host.frame(hub, 1, HEAD, &head);
    let (_, ask) = Frame::GetEntries {
        from_epoch: 0,
        count: 1,
        want: kb.id_of["bad"],
    }
    .encode();
    assert!(
        host.sent.contains(&(hub, GET_ENTRIES, ask)),
        "it asks that hub for the re-root by name"
    );
    let conflicts = |host: &Host| {
        host.alarms
            .iter()
            .filter(|a| a.contains("conflict"))
            .count()
    };
    assert_eq!(conflicts(&host), 0, "no alarm for one it has not seen");
    host.frame(hub, 1, ENTRY, &kb.bytes["bad"]);
    assert_eq!(conflicts(&host), 1, "the alarm: {:?}", host.alarms);
    assert_eq!(host.node.counts().conflicts, 1);
    host.frame(hub, 1, HEAD, &head);
    assert_eq!(conflicts(&host), 1, "once for each re-root");
    // Its log did not move, and it signed nothing for it.
    assert_ne!(machine(&host).log().last_reroot(), kb.id_of["bad"]);
    assert!(
        host.node
            .signer()
            .expect("a signer")
            .records()
            .positions
            .is_empty()
    );
}

#[test]
fn a_held_re_root_and_a_veto_travel_as_files() {
    // Control §5.1: "any signed entry, notice, re-root (held ones too) or veto".
    let kb = one_hub();
    let hub = kb.hubs[0].1;
    let mut first = member(&kb);
    first.session_up(hub, 1);
    first.frame(hub, 1, ENTRY, &kb.bytes["ht"]);
    let export = |host: &mut Host, kind: ExportKind, id: &[u8]| -> Answer {
        host.answers.clear();
        host.give(Input::Command {
            id: 5,
            cmd: Command::Export { kind, id },
        });
        host.answers[0].1.clone()
    };
    let import = |host: &mut Host, bytes: &[u8]| -> Answer {
        let messages = file::read(bytes).expect("the file reads");
        host.answers.clear();
        host.give(Input::Imported {
            id: 6,
            messages: &messages,
        });
        host.answers[0].1.clone()
    };
    // The held re-root, exported by one machine and imported by another, is held there.
    let Answer::File { bytes: held, .. } = export(&mut first, ExportKind::Held, &kb.id_of["ht"])
    else {
        panic!("a file");
    };
    let mut second = member(&kb);
    assert_eq!(
        import(&mut second, &held),
        Answer::Done("1: a re-root, held: applied when its hold ends unless vetoed".into())
    );
    assert_eq!(machine(&second).held(), [kb.id_of["ht"]]);
    // It is not an entry of the chain: exported as an entry, it is not found.
    assert!(matches!(
        export(&mut first, ExportKind::Entry, &kb.id_of["ht"]),
        Answer::Refused(_)
    ));
    // A veto is given to the first; exported by the key it vetoes; imported by the
    // second, where it drops the re-root.
    assert!(matches!(
        export(&mut first, ExportKind::Veto, &key_record("t3")),
        Answer::Refused(_)
    ));
    first.frame(hub, 1, OBJECTION, &kb.veto("t3@e0@t1"));
    let Answer::File { bytes: veto, .. } = export(&mut first, ExportKind::Veto, &key_record("t3"))
    else {
        panic!("a file");
    };
    assert_eq!(
        import(&mut second, &veto),
        Answer::Done("1: saved; a held re-root is dropped for good".into())
    );
    assert!(machine(&second).held().is_empty());
    assert_eq!(machine(&second).vetoes().len(), 1);
    // Imported again: it holds it.
    assert_eq!(
        import(&mut second, &veto),
        Answer::Done("1: held already".into())
    );
}

#[test]
fn a_kept_notice_asks_for_the_re_root_at_its_epoch_and_is_acted_on_when_it_comes() {
    // Control §7: a notice whose epoch is above the machine's last re-root's "may name
    // a re-root the machine hasn't received yet"; it is kept, and the sender asked. A
    // real hub that has applied the re-root `own` (epoch 5) answers the ask (want zero,
    // from_epoch the notice's epoch, count 1) with that re-root; the member applies it,
    // and the kept notice, now good, is acted on.
    const SUSPENSION: u8 = 0x15;
    let kb = kb(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF own 5 t1,t2 s1 t1,t2,t3 s1,s2",
    ]);
    let hub_id = kb.hubs[0].1;
    let mut hub = Host::new(Role::Hub, hub_id, disk_of(&kb, Some(hub_id), &["own"]));
    hub.start();
    assert!(hub.ready.is_some(), "{:?}", hub.alarms);
    assert_eq!(machine(&hub).log().last_reroot(), kb.id_of["own"]);
    let mut host = member(&kb);
    let me = host.me;
    // The target: another member of the world.
    // (One this machine admits: the signer's machine, which a member never has a
    // session with, would have nothing to forget.)
    let target = host
        .admits
        .keys()
        .copied()
        .find(|id| *id != me && *id != hub_id)
        .expect("a second member that is admitted");
    // Stamped with the epoch the re-root has on the chain (the cases' "5" is the
    // builder's number for it, not the entry's own).
    let epoch = k5control::entry::SignedEntry::decode(&kb.bytes["own"])
        .expect("a re-root")
        .body
        .epoch;
    let mut notice = Notice {
        network_id: kb.network,
        notice_id: [3; 8],
        peer_id: target,
        epoch,
        approvals: Vec::new(),
    };
    let object = notice.signed_part();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = ["t1", "t2"]
        .iter()
        .map(|t| (key_record(t), key_sign(t, b"k5r suspend", &object)))
        .collect();
    approvals.sort();
    notice.approvals = approvals;
    let notice = notice.encode();
    host.session_up(hub_id, 1);
    host.session_up(target, 2);
    hub.session_up(me, 1);
    host.sent.clear();
    hub.sent.clear();
    host.frame(hub_id, 1, SUSPENSION, &notice);
    assert_eq!(host.node.counts().notices_kept, 1);
    assert!(host.forgot.is_empty());
    let (_, ask) = Frame::GetEntries {
        from_epoch: epoch,
        count: 1,
        want: [0; 32],
    }
    .encode();
    assert_eq!(host.sent, [(hub_id, GET_ENTRIES, ask.clone())]);
    // The hub answers that ask with the re-root.
    hub.frame(me, 1, GET_ENTRIES, &ask);
    assert_eq!(hub.sent, [(me, ENTRY, kb.bytes["own"].clone())]);
    // It arrives: applied; the notice is good now, and the target is out.
    host.sent.clear();
    host.frame(hub_id, 1, ENTRY, &kb.bytes["own"]);
    assert_eq!(machine(&host).log().last_reroot(), kb.id_of["own"]);
    assert_eq!(host.forgot, [target]);
    assert_eq!(host.node.counts().notices_acted, 1);
    assert!(host.sent.contains(&(target, SUSPENSION, notice.clone())));
    // It is in force and saved.
    host.crash();
    assert_eq!(machine(&host).notices().len(), 1);
}

#[test]
fn cn147_a_hub_keeps_one_objection_through_the_rounds_and_names_its_two_keys() {
    // Control draft 65, §5.4: an objection marks its two approving keys, and nothing is
    // counted or forgotten. Two stolen tokens make re-roots for brand-new signer keys
    // one after another; the signer objects to each.
    let world = kb(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF sn 30 t1,t2 n1 t1,t2,t3 n1,n2",
        "DEF sn2 31 t1,t2 n1 t1,t2,t3 n1,n2",
        "DEF sn3 32 t1,t2 n1 t1,t2,t3 n1,n2",
        "HUBLIST h1 h2 h3",
    ]);
    let me = world.hubs[0].1;
    let mut hub = Host::new(Role::Hub, me, disk_of(&world, Some(me), &[]));
    hub.start();
    assert!(hub.ready.is_some(), "{:?}", hub.alarms);
    let signer_peer = a_peer(&world, true);
    hub.session_up(signer_peer, 1);
    let first = world.objection("sn", &signer("s1"));
    for round in ["sn", "sn2", "sn3"] {
        hub.frame(signer_peer, 1, ENTRY, &world.bytes[round]);
        hub.frame(
            signer_peer,
            1,
            OBJECTION,
            &world.objection(round, &signer("s1")),
        );
    }
    // One object is kept, whatever the rounds, and no re-root of them is held.
    assert_eq!(machine(&hub).objections().len(), 1);
    assert!(machine(&hub).held().is_empty());
    assert_eq!(hub.node.counts().objections_kept, 1);
    // A machine that was away asks at its hold's end: the hub answers with that one
    // objection, and its HELD_END names the two keys.
    let asker = a_peer(&world, false);
    hub.session_up(asker, 2);
    hub.sent.clear();
    hub.frame(asker, 2, GET_HELD, &[5; 8]);
    let to_asker: Vec<(u8, Vec<u8>)> = hub
        .sent
        .iter()
        .filter(|(peer, _, _)| *peer == asker)
        .map(|(_, ctype, body)| (*ctype, body.clone()))
        .collect();
    let types: Vec<u8> = to_asker.iter().map(|(ctype, _)| *ctype).collect();
    assert_eq!(types, [OBJECTION, HEAD, HELD_END]);
    assert_eq!(to_asker[0].1, first);
    let mut keys = vec![key_record("t1"), key_record("t2")];
    keys.sort_unstable();
    assert_eq!(
        Frame::decode(HELD_END, &to_asker[2].1),
        Ok(Frame::HeldEnd {
            nonce: [5; 8],
            base: machine(&hub).log().last_reroot(),
            vetoes: Vec::new(),
            objected: keys,
            held: Vec::new(),
        })
    );
    // The machine that was away: it holds the first re-root, its hold has ended, and
    // the hub's objection frame is lost. The HELD_END names the keys: nothing applied.
    let (mut away, hub_id, nonce) = at_hold_end(&world, "sn");
    let before = machine(&away).log().head();
    let mut named = end(&away);
    named.objected = vec![key_record("t1"), key_record("t2")];
    named.objected.sort_unstable();
    away.frame(hub_id, 1, HELD_END, &held_end(nonce, &named));
    assert_eq!(machine(&away).held(), [world.id_of["sn"]], "not whole");
    // The objection comes: dropped; and a later round by those keys is refused.
    away.frame(hub_id, 1, OBJECTION, &first);
    assert!(machine(&away).held().is_empty());
    away.frame(hub_id, 1, ENTRY, &world.bytes["sn3"]);
    assert!(machine(&away).held().is_empty());
    assert_eq!(machine(&away).log().head(), before);
}

#[test]
fn a_saved_objection_of_version_one_is_a_corrupt_state_file() {
    // Control draft 65: an objection is version 2. A state file that holds one of
    // version 1 is not read in part and not migrated: the machine stops.
    use k5p_crypto::Provider;
    let world = kb(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF sn 30 t1,t2 n1 t1,t2,t3 n1,n2",
        "HUBLIST h1 h2 h3",
    ]);
    let me = world.hubs[0].1;
    let mut hub = Host::new(Role::Hub, me, disk_of(&world, Some(me), &[]));
    hub.start();
    assert!(hub.ready.is_some(), "{:?}", hub.alarms);
    let signer_peer = a_peer(&world, true);
    hub.session_up(signer_peer, 1);
    let objection = world.objection("sn", &signer("s1"));
    hub.frame(signer_peer, 1, ENTRY, &world.bytes["sn"]);
    hub.frame(signer_peer, 1, OBJECTION, &objection);
    assert_eq!(machine(&hub).objections().len(), 1);
    // The file as saved holds the objection's bytes, and a machine starts from it.
    let good = hub.files.clone();
    let state = good[&FileId::State].clone();
    let at = state
        .windows(objection.len())
        .position(|w| w == objection.as_slice())
        .expect("the saved objection");
    let mut again = Host::new(Role::Hub, me, good.clone());
    again.start();
    assert!(again.ready.is_some(), "{:?}", again.alarms);
    assert_eq!(machine(&again).objections().len(), 1);
    // The same file with that objection's version byte 1, sealed again as the node
    // seals it (version, body, then the hash of both).
    assert_eq!(state[at + 1], 2, "the objection's version byte");
    let mut old = state[..state.len() - 32].to_vec();
    old[at + 1] = 1;
    let hash = P.hash(&[&old]);
    old.extend_from_slice(&hash);
    let mut bad = good;
    bad.insert(FileId::State, old);
    let mut stopped = Host::new(Role::Hub, me, bad);
    stopped.start();
    assert!(stopped.ready.is_none());
    assert!(
        stopped.alarms[0].contains("Corrupt") && stopped.alarms[0].contains("Stopped"),
        "{:?}",
        stopped.alarms
    );
}

/// The `GET_HELD`s a member sent to each hub, each with the second it was sent in.
type Asked = BTreeMap<PeerId, Vec<(u64, [u8; 8])>>;

/// A member with a session with each of three hubs, which holds `ht` given by the
/// first, two seconds before its hold ends. The seconds of these cases count from 100
/// at the hold's end, as the reference's record does: the member is at 98.
fn two_seconds_before_the_holds_end() -> (Kb, Host, [PeerId; 3]) {
    let kb = kb(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF ht 7 t3 s1 t3,tx s1,s2",
        "HUBLIST h1 h2 h3",
    ]);
    let hubs = [kb.hubs[0].1, kb.hubs[1].1, kb.hubs[2].1];
    let mut host = member(&kb);
    for (n, hub) in hubs.iter().enumerate() {
        host.session_up(*hub, n as u32 + 1);
    }
    host.frame(hubs[0], 1, ENTRY, &kb.bytes["ht"]);
    assert_eq!(machine(&host).held(), [kb.id_of["ht"]], "{:?}", host.alarms);
    pass(&mut host, HOLD - 2);
    host.sent.clear();
    (kb, host, hubs)
}

/// Every `GET_HELD` the member has sent since the last look, stamped with `second`.
fn note(host: &mut Host, asked: &mut Asked, second: u64) {
    for (peer, ctype, body) in host.sent.drain(..) {
        if ctype != GET_HELD {
            continue;
        }
        match Frame::decode(GET_HELD, &body).expect("a GET_HELD") {
            Frame::GetHeld { nonce } => asked.entry(peer).or_default().push((second, nonce)),
            other => panic!("{other:?}"),
        }
    }
}

/// A hub's whole answer to the newest ask it was sent: the re-root it holds, its
/// `HEAD`, and the `HELD_END` that names the re-root.
fn answer_whole(kb: &Kb, host: &mut Host, asked: &Asked, hub: PeerId, session: u32) {
    let (_, nonce) = *asked[&hub].last().expect("an ask");
    let whole = End {
        held: vec![kb.id_of["ht"]],
        ..end(host)
    };
    let (head, last) = (head_of(host), held_end(nonce, &whole));
    host.frame(hub, session, ENTRY, &kb.bytes["ht"]);
    host.frame(hub, session, HEAD, &head);
    host.frame(hub, session, HELD_END, &last);
}

fn seconds(asked: &Asked, hub: PeerId) -> Vec<u64> {
    asked
        .get(&hub)
        .map(|sent| sent.iter().map(|(at, _)| *at).collect())
        .unwrap_or_default()
}

/// The reference's record `node-held-clocked` (control §8's row for `GET_HELD`, drafts
/// 97 and 102; §4.3; CN170's first case) at a real member, at the record's seconds: a
/// hold that ends at the record's 100 s, three hubs played by the test as the record
/// says (`ha` answers at once; `hb`'s answers are lost until 160 s; `hc` answers
/// nothing; a `HEAD` from `ha` and `hb` at 160 s and from `hc` at 170 and 220 s).
/// Compared: the second of every `GET_HELD` to each hub, that each carries a nonce
/// never sent to that hub before (the record numbers them), and the second the re-root
/// is applied. **By outcome:** the world, the re-root and the frames' bytes are this
/// harness's.
#[test]
fn the_references_record_of_a_holds_end_on_the_clock() {
    let record = json::vector("node/node-held-clocked");
    let (kb, mut host, [ha, hb, hc]) = two_seconds_before_the_holds_end();
    let before = machine(&host).log().head();
    let mut asked = Asked::new();
    let mut applied = None;
    for second in 99..=220u64 {
        pass(&mut host, 1);
        note(&mut host, &mut asked, second);
        match second {
            100 => answer_whole(&kb, &mut host, &asked, ha, 1),
            160 => {
                let head = head_of(&host);
                host.frame(ha, 1, HEAD, &head);
                host.frame(hb, 2, HEAD, &head);
                note(&mut host, &mut asked, second);
                // hb's frames reach the member from now on.
                assert_eq!(seconds(&asked, hb).last(), Some(&160), "asked at its HEAD");
                answer_whole(&kb, &mut host, &asked, hb, 2);
            }
            170 | 220 => {
                let head = head_of(&host);
                host.frame(hc, 3, HEAD, &head);
            }
            _ => {}
        }
        note(&mut host, &mut asked, second);
        if applied.is_none() && machine(&host).log().head() != before {
            assert_eq!(machine(&host).log().head(), kb.id_of["ht"]);
            applied = Some(second);
        }
    }
    let by_hub = record.get("GET_HELD sent (second, nonce), by hub");
    for (name, hub) in [("ha", ha), ("hb", hb), ("hc", hc)] {
        let want: Vec<(u64, u64)> = by_hub
            .get(name)
            .list()
            .iter()
            .map(|pair| (pair.list()[0].number(), pair.list()[1].number()))
            .collect();
        let want_seconds: Vec<u64> = want.iter().map(|(at, _)| *at).collect();
        assert_eq!(
            seconds(&asked, hub),
            want_seconds,
            "{name}: the seconds of its GET_HELDs"
        );
        // Each with a new nonce: the record numbers them 1, 2, 3, ... for a hub.
        let numbers: Vec<u64> = want.iter().map(|(_, n)| *n).collect();
        assert_eq!(
            numbers,
            (1..=want.len() as u64).collect::<Vec<_>>(),
            "{name}"
        );
        let got = asked.get(&hub).cloned().unwrap_or_default();
        let mut nonces: Vec<[u8; 8]> = got.iter().map(|(_, n)| *n).collect();
        nonces.sort();
        nonces.dedup();
        assert_eq!(nonces.len(), got.len(), "{name}: a nonce used twice");
    }
    assert_eq!(applied, Some(record.get("applied at").number()));
}

/// CN170 (b), control §8 (draft 102): a `HEAD` from a hub that arrives within 7 seconds
/// after a `GET_HELD` was last sent to that hub starts nothing; the first one after
/// that starts a new ask with its own repeats, to that hub alone.
#[test]
fn cn170_a_head_within_seven_seconds_of_a_get_held_starts_nothing_and_the_next_starts_a_series() {
    let (kb, mut host, [ha, hb, hc]) = two_seconds_before_the_holds_end();
    let before = machine(&host).log().head();
    let mut asked = Asked::new();
    for second in 99..=130u64 {
        pass(&mut host, 1);
        note(&mut host, &mut asked, second);
        match second {
            100 => answer_whole(&kb, &mut host, &asked, ha, 1),
            103 | 110 | 114 | 115 => {
                let head = head_of(&host);
                host.frame(hb, 2, HEAD, &head);
            }
            _ => {}
        }
        note(&mut host, &mut asked, second);
    }
    assert_eq!(seconds(&asked, ha), [100]);
    assert_eq!(
        seconds(&asked, hb),
        [100, 101, 103, 107, 115, 116, 118, 122],
        "103, 110 and 114 are within 7 s of a GET_HELD to hb; 115 is not"
    );
    assert_eq!(
        seconds(&asked, hc),
        [100, 101, 103, 107],
        "hb's HEAD asks hb"
    );
    assert_eq!(
        machine(&host).log().head(),
        before,
        "one whole answer of three"
    );
}

/// CN170 (c), control §8 (draft 102): after its repeats a hub that sends nothing is not
/// asked again, for an hour, at a member run only when it asks to be (the daemon's
/// way): the hold's end and each repeat are seconds the node asks for, and after the
/// last repeat no `GET_HELD` is sent by its clock.
#[test]
fn cn170_a_silent_hub_is_not_asked_again_by_the_clock() {
    let (kb, mut host, [ha, hb, hc]) = two_seconds_before_the_holds_end();
    let before = machine(&host).log().head();
    // The member is at 98 s of the case.
    let zero = host.ms / 1000 - 98;
    let mut asked = Asked::new();
    let end = (zero + 3_700) * 1000;
    loop {
        let ticked = host.quiet_step(end);
        let second = host.ms / 1000 - zero;
        note(&mut host, &mut asked, second);
        if second == 100 && seconds(&asked, ha) == [100] && machine(&host).log().head() == before {
            answer_whole(&kb, &mut host, &asked, ha, 1);
            note(&mut host, &mut asked, second);
        }
        if !ticked {
            break;
        }
    }
    assert_eq!(seconds(&asked, ha), [100]);
    assert_eq!(seconds(&asked, hb), [100, 101, 103, 107]);
    assert_eq!(seconds(&asked, hc), [100, 101, 103, 107]);
    assert_eq!(
        machine(&host).log().head(),
        before,
        "one whole answer of three"
    );
    assert_eq!(machine(&host).held(), [kb.id_of["ht"]]);
}

/// A heartbeat that names a held re-root comes while it is still held (control §6.2,
/// draft 121): the machine does not hold its `head` on its chain, so it is kept; when
/// the re-root is applied at its hold's end the heartbeat is judged again and accepted.
/// Mutation caught: "the kept heartbeat is not judged again when its hold ends".
#[test]
fn a_heartbeat_kept_for_a_held_re_root_is_accepted_when_its_hold_ends() {
    let kb = one_hub();
    let (mut host, hub, nonce) = at_hold_end(&kb, "ht");
    let state = machine(&host).log().state().clone();
    assert!(
        kb.states["ht"].signer_gen == state.signer_gen && kb.states["ht"].signer == state.signer,
        "the held re-root keeps the active signer key"
    );
    let epoch = SignedEntry::decode(&kb.bytes["ht"])
        .expect("the re-root")
        .body
        .epoch;
    let issued = 1 << 40;
    let mut beat = Heartbeat {
        network_id: kb.network,
        signer_gen: state.signer_gen,
        issued,
        epoch,
        head: kb.id_of["ht"],
        sig: Box::new([0; 3373]),
    };
    beat.sig = hybrid_sign(&signer("s1"), b"k5r heartbeat", &beat.signed_part());
    host.frame(hub, 1, HEARTBEAT, &beat.encode());
    assert_eq!(
        host.node.heartbeat_kept(),
        Some(issued),
        "the re-root is held, not applied: its heartbeat is kept"
    );
    assert_eq!(host.node.counts().heartbeats_accepted, 0);
    host.frame(hub, 1, HELD_END, &held_end(nonce, &end(&host)));
    assert_eq!(
        machine(&host).log().head(),
        kb.id_of["ht"],
        "the re-root is applied at its hold's end"
    );
    assert_eq!(
        host.node.time().0,
        Some(issued),
        "and the kept heartbeat accepted"
    );
    assert_eq!(host.node.counts().heartbeats_accepted, 1);
    assert_eq!(host.node.heartbeat_kept(), None);
}

// ---------------------------------------------------------------------------------------
// CN201 (control §7, draft 147): a machine with a notice in force against itself asks a
// hub what is on hold.

const SUSPENSION: u8 = 0x15;

/// A notice against `peer` by two tokens of [`one_hub`]'s world.
fn against(kb: &Kb, peer: PeerId) -> Vec<u8> {
    let mut notice = Notice {
        network_id: kb.network,
        notice_id: [9; 8],
        peer_id: peer,
        epoch: 0,
        approvals: Vec::new(),
    };
    let object = notice.signed_part();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = ["t2", "t3"]
        .iter()
        .map(|t| (key_record(t), key_sign(t, b"k5r suspend", &object)))
        .collect();
    approvals.sort();
    notice.approvals = approvals;
    notice.encode()
}

/// A file with one frame in it, given to a machine.
fn import(host: &mut Host, ctype: u8, body: &[u8]) {
    let messages = [file::Message {
        ctype,
        body: body.to_vec(),
    }];
    host.give(Input::Imported {
        id: 77,
        messages: &messages,
    });
}

/// The hub of [`one_hub`] and the member M, the notice against M in force at both, no
/// session yet, and nothing waiting to go.
fn suspended_pair() -> (Kb, Host, Host) {
    let kb = one_hub();
    let hub_id = kb.hubs[0].1;
    let mut hub = Host::new(Role::Hub, hub_id, disk_of(&kb, Some(hub_id), &[]));
    hub.start();
    let mut m = member(&kb);
    let notice = against(&kb, m.me);
    import(&mut hub, SUSPENSION, &notice);
    import(&mut m, SUSPENSION, &notice);
    assert!(m.suspended, "M knows it is suspended");
    hub.sent.clear();
    m.sent.clear();
    (kb, hub, m)
}

/// The entry on entry 0 that lifts the notice `id`: two tokens, co-signed.
fn reinstate(kb: &Kb, id: [u8; 8]) -> Vec<u8> {
    use k5control::entry::{Approval, Body, Change};
    let machine = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    let log = machine.log();
    let change = Change::Reinstate(vec![id]);
    let after = k5control::apply::apply(&P, log.state(), &change).expect("it applies");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: kb.network,
        epoch: log.head_epoch() + 1,
        prev: log.head(),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let object = body.encode();
    let mut approvals: Vec<(u8, [u8; 64])> = ["t1", "t2"]
        .iter()
        .map(|t| {
            let at = log.state().admin.iter().position(|k| *k == key_record(t));
            let at = at.expect("a token of the list") as u8;
            (at, key_sign(t, b"k5r approve", &object))
        })
        .collect();
    approvals.sort();
    let mut entry = SignedEntry {
        body,
        approvals: approvals
            .into_iter()
            .map(|(i, sig)| Approval::Indexed(i, sig))
            .collect(),
        device_sig: None,
        cosign: None,
    };
    entry.cosign = Some(hybrid_sign(
        &signer("s1"),
        b"k5r cosign",
        &entry.cosign_object(),
    ));
    entry.encode()
}

/// Session `n` between them, the door at both ends, and what each sends on it carried
/// until neither has more to say. The nonces of M's `GET_HELD`s that went.
fn door_session(hub: &mut Host, m: &mut Host, n: u32) -> Vec<[u8; 8]> {
    let (hub_id, m_id) = (hub.me, m.me);
    hub.session_up(m_id, n);
    m.session_up(hub_id, n);
    talk(hub, m, n)
}

fn talk(hub: &mut Host, m: &mut Host, n: u32) -> Vec<[u8; 8]> {
    let (hub_id, m_id) = (hub.me, m.me);
    let mut asks = Vec::new();
    loop {
        let (from_m, from_hub) = (std::mem::take(&mut m.sent), std::mem::take(&mut hub.sent));
        if from_m.is_empty() && from_hub.is_empty() {
            return asks;
        }
        for (to, ctype, body) in from_m {
            if to == hub_id {
                if let Ok(Frame::GetHeld { nonce }) = Frame::decode(ctype, &body) {
                    asks.push(nonce);
                }
                hub.frame(m_id, n, ctype, &body);
            }
        }
        for (to, ctype, body) in from_hub {
            if to == m_id {
                m.frame(hub_id, n, ctype, &body);
            }
        }
    }
}

/// CN201 (a): a re-root held at the hub before M was cut off, which M was never given: M
/// asks on its session and holds it, and asks no more on that session.
#[test]
fn cn201_a_a_suspended_machine_asks_and_is_given_what_is_on_hold() {
    let (kb, mut hub, mut m) = suspended_pair();
    import(&mut hub, ENTRY, &kb.bytes["ht"]);
    hub.sent.clear();
    assert!(machine(&m).held().is_empty());
    let asks = door_session(&mut hub, &mut m, 1);
    assert_eq!(asks.len(), 1, "one GET_HELD");
    assert_eq!(machine(&m).held(), [kb.id_of["ht"]], "{:?}", m.alarms);
    assert!(m.alarms.iter().any(|a| a.contains("a re-root is held")));
    let (hub_id, before) = (hub.me, m.node.counts().door_get_helds);
    m.tick(50);
    assert_eq!(
        asked(&mut m, hub_id),
        [] as [[u8; 8]; 0],
        "answered: no repeat"
    );
    assert_eq!(m.node.counts().door_get_helds, before);
}

/// CN201 (b): a re-root that comes to the hub while the session is up: M is not told on
/// that session (the hub gives nothing unasked at its door), and has it on the next.
#[test]
fn cn201_b_a_reroot_held_while_the_session_is_up_comes_with_the_next_session() {
    let (kb, mut hub, mut m) = suspended_pair();
    let first = door_session(&mut hub, &mut m, 1);
    import(&mut hub, ENTRY, &kb.bytes["ht"]);
    assert!(talk(&mut hub, &mut m, 1).is_empty());
    hub.tick(60);
    m.tick(60);
    assert!(talk(&mut hub, &mut m, 1).is_empty(), "a HEAD starts no ask");
    assert!(machine(&m).held().is_empty());
    let next = door_session(&mut hub, &mut m, 2);
    assert_eq!((first.len(), next.len()), (1, 1));
    assert_ne!(first, next, "a new nonce");
    assert_eq!(machine(&m).held(), [kb.id_of["ht"]]);
}

/// CN201 (c): the notice reaches M first as a file, on a session whose other end the hub
/// has erased: the ask and its repeat are lost with it. The session after it has an ask of
/// its own, which is answered, and the first one's repeats are over. The older session's
/// end at M, later, takes nothing of it.
#[test]
fn cn201_c_an_ask_lost_with_its_session_is_made_again_on_the_next() {
    let kb = one_hub();
    let hub_id = kb.hubs[0].1;
    let mut hub = Host::new(Role::Hub, hub_id, disk_of(&kb, Some(hub_id), &["ht"]));
    hub.start();
    let mut m = member(&kb);
    let notice = against(&kb, m.me);
    import(&mut hub, SUSPENSION, &notice);
    m.session_up(hub_id, 1);
    m.sent.clear();
    import(&mut m, SUSPENSION, &notice);
    // Before its own notice, which would end the hub's side if it had not.
    let order: Vec<u8> = m
        .sent
        .iter()
        .filter(|(to, ..)| *to == hub_id)
        .map(|(_, ctype, _)| *ctype)
        .collect();
    assert_eq!(order, [GET_HELD, SUSPENSION]);
    assert_eq!(asked(&mut m, hub_id).len(), 1, "at once");
    m.tick(1);
    assert_eq!(asked(&mut m, hub_id).len(), 1, "again after 1 second");
    m.tick(1);
    assert_eq!(asked(&mut m, hub_id).len(), 0);
    // 2 s: the handshake its own notice asked for is done.
    let asks = {
        hub.sent.clear();
        hub.session_up(m.me, 2);
        m.session_up(hub_id, 2);
        let sent = std::mem::take(&mut m.sent);
        assert_eq!(sent.iter().filter(|s| s.1 == GET_HELD).count(), 1);
        // The older session goes before the answer comes: the ask stands.
        m.session_down(hub_id, 1);
        assert_eq!(asked(&mut m, hub_id).len(), 0, "no second ask for it");
        m.sent = sent;
        talk(&mut hub, &mut m, 2)
    };
    assert_eq!(asks.len(), 1);
    assert_eq!(machine(&m).held(), [kb.id_of["ht"]]);
    m.tick(30);
    assert_eq!(asked(&mut m, hub_id).len(), 0, "answered");
}

/// CN201 (d): an ask that nothing answers goes again 1, 2 and 4 seconds one after the
/// other, each with a new nonce, and then not until the next session, whatever `HEAD`s
/// the hub sends.
#[test]
fn cn201_d_three_repeats_and_then_the_next_session() {
    let (_kb, hub, mut m) = suspended_pair();
    let hub_id = hub.me;
    m.session_up(hub_id, 1);
    let mut all = asked(&mut m, hub_id);
    assert_eq!(all.len(), 1);
    let mut at = Vec::new();
    for second in 1..=200u64 {
        m.tick(1);
        if second % 60 == 0 {
            let head = head_of(&m);
            m.frame(hub_id, 1, HEAD, &head);
        }
        for nonce in asked(&mut m, hub_id) {
            at.push(second);
            all.push(nonce);
        }
    }
    assert_eq!(at, [1, 3, 7]);
    m.session_up(hub_id, 2);
    all.extend(asked(&mut m, hub_id));
    assert_eq!(all.len(), 5, "and on the next session");
    let mut one_each = all.clone();
    one_each.sort_unstable();
    one_each.dedup();
    assert_eq!(one_each.len(), 5, "never a nonce twice");
}

/// CN201 (e): the notice is on the disk: a machine that restarts while it is suspended
/// asks on its first session. (f) Once a reinstate has ended the suspension it asks no
/// more: not the repeats that were due, and nothing on a new session.
#[test]
fn cn201_e_f_after_a_restart_it_asks_and_after_the_reinstate_it_does_not() {
    let (kb, mut hub, mut m) = suspended_pair();
    let hub_id = hub.me;
    import(&mut hub, ENTRY, &kb.bytes["ht"]);
    hub.sent.clear();
    m.crash();
    assert!(m.suspended, "from its disk");
    assert_eq!(door_session(&mut hub, &mut m, 1).len(), 1);
    assert_eq!(machine(&m).held(), [kb.id_of["ht"]]);
    // (f), with an ask open.
    let (kb, _, mut m) = suspended_pair();
    m.session_up(hub_id, 1);
    assert_eq!(asked(&mut m, hub_id).len(), 1);
    import(&mut m, ENTRY, &reinstate(&kb, [9; 8]));
    assert!(!m.suspended, "reinstated: {:?} {:?}", m.answers, m.alarms);
    m.sent.clear();
    m.tick(30);
    m.session_up(hub_id, 2);
    m.tick(30);
    assert_eq!(asked(&mut m, hub_id).len(), 0);
}

/// CN201 (g): what it is for. The approver's own machine is cut off with one token, and
/// that token approves a held re-root. The approver is given it at the door, and its veto
/// goes back through the door: the hub drops the re-root and passes the veto on.
#[test]
fn cn201_g_a_suspended_approver_vetoes_what_it_was_given() {
    let (kb, mut hub, mut m) = suspended_pair();
    let other = a_peer(&kb, true);
    assert_ne!(other, m.me);
    import(&mut hub, ENTRY, &kb.bytes["ht"]);
    hub.sent.clear();
    door_session(&mut hub, &mut m, 1);
    assert_eq!(machine(&m).held(), [kb.id_of["ht"]]);
    hub.session_up(other, 5);
    hub.sent.clear();
    let veto = kb.veto("t3@e0@t1");
    import(&mut m, OBJECTION, &veto);
    assert!(machine(&m).held().is_empty(), "dropped at the approver");
    let (hub_id, m_id) = (hub.me, m.me);
    for (to, ctype, body) in std::mem::take(&mut m.sent) {
        if to == hub_id {
            hub.frame(m_id, 1, ctype, &body);
        }
    }
    assert!(machine(&hub).held().is_empty(), "and at the hub");
    assert!(
        hub.sent
            .iter()
            .any(|(to, ctype, body)| *to == other && *ctype == OBJECTION && *body == veto),
        "and passed on"
    );
}

/// What a frame is called in the record.
fn named(ctype: u8, body: &[u8]) -> &'static str {
    match Frame::decode(ctype, body).expect("a frame") {
        Frame::Head { .. } => "HEAD",
        Frame::GetHeld { .. } => "GET_HELD",
        Frame::HeldEnd { .. } => "HELD_END",
        Frame::Entry(_) => "ENTRY",
        Frame::Suspension(_) => "SUSPENSION",
        Frame::Veto(_) => "OBJECTION",
        other => panic!("{other:?}"),
    }
}

/// What a case of CN201 loses.
#[derive(Clone, Copy, PartialEq)]
enum Lost {
    Nothing,
    /// The hub's end of the session is gone: all that M sends on it.
    AtTheHub,
    /// All that H sends but the `HEAD`s of 60, 120 and 180 s, which the case gives it.
    FromTheHub,
}

/// One case of CN201 run on two real nodes, in the record's tables. The record's frames
/// take 1 ms each way and this run's none, so each row has the whole second it falls in:
/// within one second first M's frames arrive at H, then H's at M, until neither has more
/// to say.
struct Tape {
    zero: u64,
    /// The record's name of each session, and the node's number for it.
    names: Vec<(u32, &'static str)>,
    from_m: Vec<String>,
    from_h: Vec<String>,
    lost: Vec<String>,
    handshakes: Vec<String>,
    nonces: Vec<[u8; 8]>,
    /// The machine `Q` of case (g).
    other: Option<PeerId>,
}

impl Tape {
    fn new(m: &Host, names: &[(u32, &'static str)]) -> Tape {
        Tape {
            zero: m.ms,
            names: names.to_vec(),
            from_m: Vec::new(),
            from_h: Vec::new(),
            lost: Vec::new(),
            handshakes: Vec::new(),
            nonces: Vec::new(),
            other: None,
        }
    }

    fn row(&self, ms: u64, n: u32, what: &str) -> String {
        let name = self.names.iter().find(|s| s.0 == n).expect("a session").1;
        format!("{} {name} {what}", (ms - self.zero) / 1000)
    }

    /// All that waits, both ways, on session `n`.
    fn carry(&mut self, hub: &mut Host, m: &mut Host, n: u32, lost: Lost) {
        let (hub_id, m_id) = (hub.me, m.me);
        loop {
            let (from_m, from_h) = (std::mem::take(&mut m.sent), std::mem::take(&mut hub.sent));
            // The handshake M starts the first time it gives H the notice against itself
            // (control §7, draft 104): its start is recorded, and no session is run from
            // it (the case names every session there is).
            for peer in std::mem::take(&mut m.handshakes) {
                assert_eq!(peer, hub_id);
                self.handshakes
                    .push(((m.ms - self.zero) / 1000).to_string());
            }
            if from_m.is_empty() && from_h.is_empty() {
                return;
            }
            for (_, ctype, body) in from_m.into_iter().filter(|f| f.0 == hub_id) {
                let row = self.row(m.ms, n, named(ctype, &body));
                if let Ok(Frame::GetHeld { nonce }) = Frame::decode(ctype, &body) {
                    self.nonces.push(nonce);
                }
                self.from_m.push(row.clone());
                if lost == Lost::AtTheHub {
                    self.lost.push(row);
                } else {
                    hub.frame(m_id, n, ctype, &body);
                }
            }
            for (to, ctype, body) in from_h {
                if Some(to) == self.other {
                    self.from_h.push(format!(
                        "{} HQ {}",
                        (m.ms - self.zero) / 1000,
                        named(ctype, &body)
                    ));
                }
                if to != m_id {
                    continue;
                }
                let row = self.row(m.ms, n, named(ctype, &body));
                self.from_h.push(row.clone());
                let second = (m.ms - self.zero) / 1000;
                let arrives = ctype == HEAD && [60, 120, 180].contains(&second);
                if lost == Lost::FromTheHub && !arrives {
                    self.lost.push(row);
                } else {
                    m.frame(hub_id, n, ctype, &body);
                }
            }
        }
    }

    fn up(&mut self, hub: &mut Host, m: &mut Host, n: u32, lost: Lost) {
        hub.session_up(m.me, n);
        m.session_up(hub.me, n);
        self.carry(hub, m, n, lost);
    }

    fn until(&mut self, hub: &mut Host, m: &mut Host, second: u64, n: u32, lost: Lost) {
        while m.ms < self.zero + second * 1000 {
            m.tick(1);
            hub.tick(1);
            if lost == Lost::FromTheHub {
                // The case names H's `HEAD`s: they are given at its instants, in place of
                // the ones H sends 60 seconds after its last on the session.
                assert!(hub.sent.iter().all(|(_, ctype, _)| *ctype == HEAD));
                hub.sent.clear();
                if [60, 120, 180].contains(&((m.ms - self.zero) / 1000)) {
                    hub.sent.push((m.me, HEAD, head_of(hub)));
                }
            }
            self.carry(hub, m, n, lost);
        }
    }

    /// One second on, session `n` takes the place of the one before it, which each end
    /// erases in that instant; then that second's `Tick`. (H erases its end first: its
    /// `HEAD` of every 60 seconds may be due on it in the same instant, as at 120 s of
    /// (b), and the record runs none.)
    fn next(&mut self, hub: &mut Host, m: &mut Host, before: u32, n: u32, lost: Lost) {
        hub.session_down(m.me, before);
        m.ms += 1000;
        hub.ms += 1000;
        hub.session_up(m.me, n);
        m.session_up(hub.me, n);
        m.session_down(hub.me, before);
        self.carry(hub, m, n, lost);
        m.give(Input::Tick);
        hub.give(Input::Tick);
        self.carry(hub, m, n, lost);
    }

    /// The run is the record's case, value by value.
    fn check(&self, kb: &Kb, case: &str, record: &json::Json, hub: &Host, m: &Host) {
        let c = record.get("cases").get(case);
        // A row's whole second, and the texts after it.
        let rows = |key: &str| -> Vec<String> {
            let rows = c.get(key).list().iter().map(json::Json::list);
            rows.map(|r| {
                let texts: Vec<&str> = r[1..].iter().map(json::Json::text).collect();
                format!("{} {}", second_of(&r[0]), texts.join(" "))
            })
            .collect()
        };
        let what = format!("CN201 {case}");
        assert_eq!(
            self.from_m,
            rows("what M sent (s, session, frame)"),
            "{what}: M sent"
        );
        assert_eq!(
            self.from_h,
            rows("what H sent (s, session, frame)"),
            "{what}: H sent"
        );
        let mut lost = rows("lost (s, session, frame)");
        let mut ours = self.lost.clone();
        lost.sort();
        ours.sort();
        assert_eq!(ours, lost, "{what}: lost");
        let started: Vec<String> = c
            .get("handshakes M started (s, why)")
            .list()
            .iter()
            .map(|h| second_of(&h.list()[0]))
            .collect();
        assert_eq!(self.handshakes, started, "{what}: handshakes");
        // One nonce for each ask, none twice, as in the record.
        let asks = c.get("M's GET_HELD (s, session, nonce)").list();
        let mut theirs: Vec<&str> = asks.iter().map(|a| a.list()[2].text()).collect();
        theirs.sort_unstable();
        theirs.dedup();
        let mut ours = self.nonces.clone();
        ours.sort_unstable();
        ours.dedup();
        assert_eq!(theirs.len(), asks.len(), "{what}: the record");
        assert_eq!(
            (self.nonces.len(), ours.len()),
            (asks.len(), asks.len()),
            "{what}: a new nonce for each ask"
        );
        let held = |host: &Host| match machine(host).held().as_slice() {
            [] => 0,
            [one] if *one == kb.id_of["ht"] => 1,
            other => panic!("{what}: {other:?}"),
        };
        assert_eq!(
            held(hub),
            c.get("H holds at the end").list().len(),
            "{what}: H holds"
        );
        // The record's (g) is wrong on this value: see the test.
        if case != "(g)" {
            assert_eq!(
                held(m),
                c.get("M holds at the end").list().len(),
                "{what}: M holds"
            );
        }
        assert_eq!(
            m.alarms.iter().any(|a| a.contains("a re-root is held")),
            !c.get("M's alarm").list().is_empty(),
            "{what}: M's alarm: {:?}",
            m.alarms
        );
    }
}

/// The whole second a record's time falls in.
fn second_of(j: &json::Json) -> String {
    let text = j.text();
    text.split_once('.').map_or(text, |(s, _)| s).to_owned()
}

/// CN201 on the reference's record (`ref/node/node-asks-behind-the-door`), each case on
/// two real nodes.
///
/// **Compared:** every frame M and H sent (its second, session and type, in order), the
/// frames lost, the handshakes M started, that each ask has a nonce of its own, what each
/// end holds at the end, and whether M raised the held re-root's alarm; in (g) what `Q`
/// was sent too.
///
/// **Not compared:** the milliseconds; the instants of the whole answers (a node does not
/// say them: no repeat follows one); the hub's `HEAD` every 60 seconds where the record
/// runs none, so (a) and (e) end at 50 s; and in **(g) what M holds at the end. There the
/// record is wrong,** and is to be corrected in the reference: it leaves M holding the
/// re-root its own operator vetoed, and control §4.3 has M drop it (while a veto is in
/// force at a machine, a held re-root the vetoed key approved is dropped there), as M does
/// here ([`cn201_g_a_suspended_approver_vetoes_what_it_was_given`]).
#[test]
fn cn201_the_references_record_of_the_asks_on_the_clock() {
    let record = json::vector("node/node-asks-behind-the-door");
    let (s1, s2) = ((1, "S1"), (2, "S2"));

    // (a) and (e): H holds R; in (e) M restarts first.
    for case in ["(a)", "(e)"] {
        let (kb, mut hub, mut m) = suspended_pair();
        import(&mut hub, ENTRY, &kb.bytes["ht"]);
        hub.sent.clear();
        if case == "(e)" {
            m.crash();
        }
        m.handshakes.clear();
        let mut tape = Tape::new(&m, &[s1]);
        tape.up(&mut hub, &mut m, 1, Lost::Nothing);
        tape.until(&mut hub, &mut m, 50, 1, Lost::Nothing);
        tape.check(&kb, case, &record, &hub, &m);
    }

    // (b): H is given R at 10 s; the next session at 120 s.
    let (kb, mut hub, mut m) = suspended_pair();
    let mut tape = Tape::new(&m, &[s1, s2]);
    tape.up(&mut hub, &mut m, 1, Lost::Nothing);
    tape.until(&mut hub, &mut m, 10, 1, Lost::Nothing);
    import(&mut hub, ENTRY, &kb.bytes["ht"]);
    tape.until(&mut hub, &mut m, 119, 1, Lost::Nothing);
    tape.next(&mut hub, &mut m, 1, 2, Lost::Nothing);
    tape.until(&mut hub, &mut m, 150, 2, Lost::Nothing);
    tape.check(&kb, "(b)", &record, &hub, &m);

    // (c): the notice reaches M as a file, on a session whose other end is gone.
    let kb = one_hub();
    let hub_id = kb.hubs[0].1;
    let mut hub = Host::new(Role::Hub, hub_id, disk_of(&kb, Some(hub_id), &["ht"]));
    hub.start();
    let mut m = member(&kb);
    let notice = against(&kb, m.me);
    import(&mut hub, SUSPENSION, &notice);
    m.session_up(hub_id, 1);
    m.sent.clear();
    m.handshakes.clear();
    let mut tape = Tape::new(&m, &[(1, "S0"), (2, "S1")]);
    import(&mut m, SUSPENSION, &notice);
    hub.sent.clear();
    hub.ms = m.ms;
    tape.carry(&mut hub, &mut m, 1, Lost::AtTheHub);
    tape.until(&mut hub, &mut m, 1, 1, Lost::AtTheHub);
    tape.next(&mut hub, &mut m, 1, 2, Lost::Nothing);
    tape.until(&mut hub, &mut m, 50, 2, Lost::Nothing);
    tape.check(&kb, "(c)", &record, &hub, &m);

    // (d): nothing of H's arrives but three HEADs; the next session at 200 s.
    let (kb, mut hub, mut m) = suspended_pair();
    import(&mut hub, ENTRY, &kb.bytes["ht"]);
    hub.sent.clear();
    let mut tape = Tape::new(&m, &[s1, s2]);
    tape.up(&mut hub, &mut m, 1, Lost::FromTheHub);
    tape.until(&mut hub, &mut m, 199, 1, Lost::FromTheHub);
    tape.next(&mut hub, &mut m, 1, 2, Lost::FromTheHub);
    tape.until(&mut hub, &mut m, 230, 2, Lost::FromTheHub);
    tape.check(&kb, "(d)", &record, &hub, &m);

    // (g): after (a), the veto at 5 s; H holds a session with Q.
    let (kb, mut hub, mut m) = suspended_pair();
    import(&mut hub, ENTRY, &kb.bytes["ht"]);
    let q = a_peer(&kb, true);
    hub.session_up(q, 5);
    hub.sent.clear();
    let mut tape = Tape::new(&m, &[s1]);
    tape.other = Some(q);
    tape.up(&mut hub, &mut m, 1, Lost::Nothing);
    tape.until(&mut hub, &mut m, 5, 1, Lost::Nothing);
    import(&mut m, OBJECTION, &kb.veto("t3@e0@t1"));
    tape.carry(&mut hub, &mut m, 1, Lost::Nothing);
    tape.until(&mut hub, &mut m, 50, 1, Lost::Nothing);
    tape.check(&kb, "(g)", &record, &hub, &m);
    let g = record.get("cases").get("(g)");
    let to_q = g.get("Q was sent (s, session, frame, what)").list();
    assert_eq!(to_q.len(), 1, "the record");
    assert_eq!(to_q[0].list()[2].text(), "OBJECTION", "the record");
}

/// CN201 (f) on the reference's record: at 0 s, after its ask, M applies a reinstate that
/// lifts the notice; nothing of H's arrives; a new session at 30 s, the door at H's end.
///
/// **Compared:** M's asks and its notice (none after 0 s), every frame of H's, the
/// handshake for the notice, and what each end holds. **Not compared:** what a machine
/// that is suspended no longer sends on a session of its own (its `HEAD`), which the
/// record's world does not run, and the handshake the end of the suspension starts, which
/// is K5P's (`k5-p`'s N78) and no effect of the node.
#[test]
fn cn201_f_the_references_record_of_a_reinstate_after_the_ask() {
    let record = json::vector("node/node-asks-behind-the-door");
    let c = record.get("cases").get("(f)");
    let (kb, mut hub, mut m) = suspended_pair();
    import(&mut hub, ENTRY, &kb.bytes["ht"]);
    hub.sent.clear();
    let mut tape = Tape::new(&m, &[(1, "S1"), (2, "S2")]);
    tape.up(&mut hub, &mut m, 1, Lost::FromTheHub);
    let hub_id = hub.me;
    import(&mut m, ENTRY, &reinstate(&kb, [9; 8]));
    assert!(!m.suspended, "reinstated: {:?} {:?}", m.answers, m.alarms);
    // K5P §2: the end of the suspension erases every session M holds. What the node had
    // for the old one goes with it.
    m.session_down(hub_id, 1);
    m.sent.clear();
    m.handshakes.clear();
    tape.until(&mut hub, &mut m, 29, 1, Lost::FromTheHub);
    tape.next(&mut hub, &mut m, 1, 2, Lost::FromTheHub);
    tape.until(&mut hub, &mut m, 50, 2, Lost::FromTheHub);
    let rows = |key: &str| -> Vec<String> {
        let rows = c.get(key).list().iter().map(json::Json::list);
        rows.map(|r| format!("{} {} {}", second_of(&r[0]), r[1].text(), r[2].text()))
            .collect()
    };
    let of_the_door: Vec<String> = tape
        .from_m
        .iter()
        .filter(|r| !r.ends_with(" HEAD"))
        .cloned()
        .collect();
    assert_eq!(of_the_door, rows("what M sent (s, session, frame)"));
    assert_eq!(tape.from_h, rows("what H sent (s, session, frame)"));
    assert_eq!(tape.nonces.len(), 1, "one ask");
    let started = c.get("handshakes M started (s, why)").list();
    assert_eq!(started.len(), 2, "the record");
    assert_eq!(tape.handshakes, [second_of(&started[0].list()[0])]);
    assert!(c.get("M holds at the end").list().is_empty(), "the record");
    assert!(machine(&m).held().is_empty());
    assert_eq!(c.get("H holds at the end").list().len(), 1, "the record");
    assert_eq!(machine(&hub).held(), [kb.id_of["ht"]]);
}
