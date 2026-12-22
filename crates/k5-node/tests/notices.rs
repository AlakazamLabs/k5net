//! Slice 3a, 3b, 3d: suspension notices on the wire and as files (control §7, §5.1).
//!
//! No node-level record of the reference stands behind these yet (it will record a
//! notice crossing three machines): each case is this crate's own reading of the spec.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::Token;
use judge::timecase::Kc;
use k5control::file;
use k5control::frames::Frame;
use k5control::objects::Notice;
use k5node::{Answer, Command, ExportKind, FileId, Input, PeerId, Role};
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const GET_ENTRIES: u8 = 0x11;
const SUSPENSION: u8 = 0x15;

/// A notice against `peer` by tokens A and B, stamped with `epoch`.
fn notice(kc: &Kc, peer: PeerId, id: u8, epoch: u64) -> Vec<u8> {
    let mut notice = Notice {
        network_id: kc.world.chain[0].body.entry_id(&P),
        notice_id: [id; 8],
        peer_id: peer,
        epoch,
        approvals: Vec::new(),
    };
    let object = notice.signed_part();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = [Token::A, Token::B]
        .iter()
        .map(|t| (t.record(), t.sign(b"k5r suspend", &object)))
        .collect();
    approvals.sort();
    notice.approvals = approvals;
    notice.encode()
}

/// `alpha`, with a session with hub `ha` (10), with `bravo` (1) and with `charlie` (2).
fn alpha(kc: &Kc) -> Host {
    let mut host = started(Role::Member, member(kc, "alpha"), disk(kc, None));
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(kc.hubs["ha"], 10);
    host.session_up(member(kc, "bravo"), 1);
    host.session_up(member(kc, "charlie"), 2);
    host.sent.clear();
    host
}

fn notices_to(host: &Host, peer: PeerId) -> Vec<Vec<u8>> {
    host.sent
        .iter()
        .filter(|(to, ctype, _)| *to == peer && *ctype == SUSPENSION)
        .map(|(_, _, body)| body.clone())
        .collect()
}

#[test]
fn a_notice_puts_its_target_out_before_the_disk_and_is_passed_on_when_it_is_saved() {
    let kc = world(&["HUBS 2"]);
    let (bravo, charlie, ha) = (member(&kc, "bravo"), member(&kc, "charlie"), kc.hubs["ha"]);
    let mut host = alpha(&kc);
    assert!(host.admits.contains_key(&bravo));
    let n = notice(&kc, bravo, 7, 0);
    // The disk is slow: nothing lands until the test says.
    host.hold_writes = true;
    host.frame(ha, 10, SUSPENSION, &n);
    // "It treats that machine as removed at once": forgotten in this call.
    assert_eq!(host.forgot, [bravo]);
    assert!(!host.admits.contains_key(&bravo));
    assert!(!host.held.is_empty(), "the state write has not landed");
    assert!(host.sent.is_empty(), "passed on only once it is saved");
    assert_eq!(host.node.counts().notices_acted, 1);
    host.hold_writes = false;
    host.land();
    // Once to every session but the one it came from.
    assert_eq!(notices_to(&host, charlie), std::slice::from_ref(&n));
    assert_eq!(notices_to(&host, bravo), std::slice::from_ref(&n));
    assert!(notices_to(&host, ha).is_empty());
    assert_eq!(host.forgot, [bravo], "said once");
    // The same notice again, from another session: held, and no signature is verified.
    host.sent.clear();
    let bucket = host.node.counts().over_bucket;
    for _ in 0..100 {
        host.frame(charlie, 2, SUSPENSION, &n);
    }
    assert_eq!(host.node.counts().notices_held, 100);
    assert_eq!(host.node.counts().notices_acted, 1);
    assert_eq!(
        host.node.counts().over_bucket,
        bucket,
        "none was counted against the session"
    );
    assert!(host.sent.is_empty());
    // It is saved: after a restart the target is still out, and a new session is given
    // the notice.
    host.crash();
    assert!(!host.admits.contains_key(&bravo));
    host.session_up(charlie, 3);
    assert_eq!(notices_to(&host, charlie), [n]);
}

#[test]
fn a_hub_keeps_the_suspended_members_one_door_and_gives_it_the_notice_against_it() {
    let kc = world(&["HUBS 2"]);
    let (alpha_id, bravo) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut hub = started(Role::Hub, kc.hubs["ha"], disk(&kc, None));
    assert!(hub.ready.is_some(), "{:?}", hub.alarms);
    hub.session_up(kc.hubs["hb"], 1);
    hub.sent.clear();
    assert_eq!(hub.admits.get(&alpha_id).map(|a| a.0), Some(false));
    let (against_alpha, against_bravo) = (notice(&kc, alpha_id, 7, 0), notice(&kc, bravo, 8, 0));
    hub.hold_writes = true;
    hub.frame(kc.hubs["hb"], 1, SUSPENSION, &against_alpha);
    // At a hub the suspended member keeps one door: said at once, as suspended.
    assert_eq!(hub.admits.get(&alpha_id).map(|a| a.0), Some(true));
    assert!(hub.forgot.is_empty());
    hub.hold_writes = false;
    hub.land();
    hub.frame(kc.hubs["hb"], 1, SUSPENSION, &against_bravo);
    hub.sent.clear();
    // The suspended member's session comes up at the door: the notice against IT, and
    // not the one against another machine.
    hub.session_up(alpha_id, 5);
    assert_eq!(
        notices_to(&hub, alpha_id),
        std::slice::from_ref(&against_alpha)
    );
    // A member that is not suspended is given both.
    hub.session_up(member(&kc, "charlie"), 6);
    assert_eq!(
        notices_to(&hub, member(&kc, "charlie")),
        [against_alpha, against_bravo]
    );
}

#[test]
fn a_notice_of_an_unknown_epoch_is_kept_its_sender_asked_and_it_is_dropped_after_600_seconds() {
    let kc = world(&["HUBS 2"]);
    let (bravo, ha) = (member(&kc, "bravo"), kc.hubs["ha"]);
    let mut host = alpha(&kc);
    // Stamped with epoch 40, above this machine's last re-root (it has none: 0).
    let n = notice(&kc, bravo, 9, 40);
    host.frame(ha, 10, SUSPENSION, &n);
    assert!(host.forgot.is_empty(), "kept, not acted on");
    assert!(host.admits.contains_key(&bravo));
    assert_eq!(host.node.counts().notices_kept, 1);
    // The sender is asked for the entry at that epoch: the re-root that opened it.
    let (_, ask) = Frame::GetEntries {
        from_epoch: 40,
        count: 1,
        want: [0; 32],
    }
    .encode();
    assert_eq!(host.sent, [(ha, GET_ENTRIES, ask)]);
    // Never passed on; and given again it is held (no second ask).
    host.sent.clear();
    host.frame(ha, 10, SUSPENSION, &n);
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().notices_held, 1);
    // 599 seconds: still kept. 600: dropped. Nothing was ever written of it.
    host.tick(599);
    assert_eq!(host.node.counts().notices_dropped, 0);
    host.tick(1);
    assert_eq!(host.node.counts().notices_dropped, 1);
    assert!(host.admits.contains_key(&bravo));
    // A kept notice is in memory only: a restart loses it (here: another, kept anew).
    let other = notice(&kc, bravo, 10, 40);
    host.frame(ha, 10, SUSPENSION, &other);
    assert_eq!(host.node.counts().notices_kept, 2);
    host.crash();
    host.session_up(ha, 11);
    host.sent.clear();
    host.frame(ha, 11, SUSPENSION, &other);
    assert_eq!(
        host.node.counts().notices_kept,
        1,
        "kept again: it was not held"
    );
}

#[test]
fn a_notice_travels_as_a_file_and_a_pass_does_not() {
    let kc = world(&["HUBS 2"]);
    let bravo = member(&kc, "bravo");
    let mut first = alpha(&kc);
    let n = notice(&kc, bravo, 7, 0);
    first.frame(kc.hubs["ha"], 10, SUSPENSION, &n);
    let export = |host: &mut Host, id: &[u8]| -> Answer {
        host.answers.clear();
        host.give(Input::Command {
            id: 5,
            cmd: Command::Export {
                kind: ExportKind::Notice,
                id,
            },
        });
        host.answers[0].1.clone()
    };
    assert!(matches!(export(&mut first, &[9; 8]), Answer::Refused(_)));
    let Answer::File { bytes, .. } = export(&mut first, &[7; 8]) else {
        panic!("a file");
    };
    let messages = file::read(&bytes).expect("the file reads");
    assert_eq!(messages.len(), 1);
    assert_eq!((messages[0].ctype, &messages[0].body), (SUSPENSION, &n));
    // Imported by a machine that has a session with nobody who could have sent it:
    // another start of alpha, the one member a rule connects with bravo (policy §2: a
    // machine has no session with a member no rule connects it to, so it is told
    // nothing of that member and has nothing to forget).
    let mut second = started(Role::Member, member(&kc, "alpha"), disk(&kc, None));
    second.session_up(bravo, 1);
    second.session_up(member(&kc, "charlie"), 2);
    second.sent.clear();
    second.give(Input::Imported {
        id: 6,
        messages: &messages,
    });
    assert_eq!(
        second.answers,
        [(
            6,
            Answer::Done("1: acted on: that machine is out from now".into())
        )]
    );
    assert_eq!(second.forgot, [bravo]);
    // From a file there is no session it came from: passed on to every session.
    assert_eq!(
        notices_to(&second, member(&kc, "charlie")),
        std::slice::from_ref(&n)
    );
    assert_eq!(notices_to(&second, bravo), [n]);
    assert!(second.files.contains_key(&FileId::State));
    // A pass travels as a file to its holder only (§10, the holder's side; `tests/holder.rs`
    // has a real pass at a machine that is not its holder). Bytes of that type that are
    // no pass are refused before any step, in words, and counted as the file's; nothing
    // is honoured.
    second.answers.clear();
    let pass = file::Message {
        ctype: 0x16,
        body: vec![0; 64],
    };
    second.give(Input::Imported {
        id: 7,
        messages: &[pass],
    });
    assert!(matches!(
        &second.answers[..],
        [(7, Answer::Done(text))] if text.contains("refused before any step")
    ));
    assert_eq!(second.node.counts().own_pass_files_refused, 1);
}

#[test]
fn the_four_kept_for_a_session_are_that_sessions_whatever_the_peers_ids_share() {
    // Control §7: "at most 4 per sending session and 16 in all". Two peers whose ids
    // share their first four bytes (a member can grind such an id), each on a session
    // of the same number: each has its own four. A node takes a session only with a
    // peer it admits, so the two are MEMBERS, added to the world by an entry each:
    // their device keys were found by a search (198,000 keys; the seeds are below), and
    // the test checks that their ids do share four bytes.
    use judge::{CoSigner, signed_entry};
    use k5control::apply::apply;
    use k5control::entry::{Body, Change};
    use k5control::sig::HybridSecret;
    use k5control::state::{HybridPublic, peer_id};
    let seed = |tag: u8, n: u32| {
        let mut s = [tag; 32];
        s[..4].copy_from_slice(&n.to_le_bytes());
        s
    };
    let key = |ed: u32, mldsa: u8| -> HybridPublic {
        let ed = HybridSecret::from_seed(&P, &seed(0xE0, ed))
            .expect("a key")
            .public()
            .ed;
        let mldsa = HybridSecret::from_seed(&P, &seed(mldsa, 0))
            .expect("a key")
            .public()
            .mldsa
            .clone();
        HybridPublic { ed, mldsa }
    };
    let mut kc = world(&["HUBS 2"]);
    let mut added = Vec::new();
    for (name, keys, device) in [
        ("delta", "kd", key(55_495, 0xB1)),
        ("xray", "kx", key(107_383, 0xB2)),
    ] {
        let mut record = kc.world.member(name, keys);
        record.peer_id = peer_id(&P, &device);
        record.device = device;
        let state = kc.world.state.clone();
        let change = Change::AddMember(Box::new(record.clone()));
        let after = apply(&P, &state, &change).expect("the member is added");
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
        let entry = signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active);
        kc.world.chain.push(entry);
        kc.world.state = after;
        added.push(record.peer_id);
    }
    let (honest, ground) = (added[0], added[1]);
    assert_ne!(honest, ground);
    assert_eq!(
        honest[..4],
        ground[..4],
        "the two ids share their first four bytes"
    );
    let bravo = member(&kc, "bravo");
    let mut host = started(Role::Member, member(&kc, "alpha"), disk(&kc, None));
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(honest, 7);
    host.session_up(ground, 7);
    // The ground peer fills its four, and a fifth of its own is not kept.
    for id in 1..=4 {
        host.frame(ground, 7, SUSPENSION, &notice(&kc, bravo, id, 40));
    }
    assert_eq!(host.node.counts().notices_kept, 4);
    host.frame(ground, 7, SUSPENSION, &notice(&kc, bravo, 5, 40));
    assert_eq!(host.node.counts().notices_kept, 4);
    assert_eq!(host.node.counts().notices_refused, 1);
    // The honest peer still has all four of its own.
    for id in 11..=14 {
        host.frame(honest, 7, SUSPENSION, &notice(&kc, bravo, id, 40));
    }
    assert_eq!(host.node.counts().notices_kept, 8);
    assert_eq!(host.node.counts().notices_refused, 1);
    // A session that ends and comes up again under the same number is another session.
    host.session_down(ground, 7);
    host.session_up(ground, 7);
    for id in 21..=24 {
        host.frame(ground, 7, SUSPENSION, &notice(&kc, bravo, id, 40));
    }
    assert_eq!(host.node.counts().notices_kept, 12);
}

#[test]
fn a_notice_is_carried_from_a_member_to_a_hub_to_a_member_each_acting_before_its_disk() {
    // CB2's order, on four real nodes: a notice against bravo is given to alpha (from a
    // file, as the admin's tool gives it). Each machine in turn puts bravo out in the
    // call the notice arrives in, saves, and only then passes the notice on; the hub
    // keeps bravo's one door and gives bravo the notice there; nobody is told twice.
    let kc = world(&["HUBS 2"]);
    let (a, b, c, h) = (
        member(&kc, "alpha"),
        member(&kc, "bravo"),
        member(&kc, "charlie"),
        kc.hubs["ha"],
    );
    let mut alpha = started(Role::Member, a, disk(&kc, None));
    let mut bravo = started(Role::Member, b, disk(&kc, None));
    let mut charlie = started(Role::Member, c, disk(&kc, None));
    let mut hub = started(Role::Hub, h, disk(&kc, None));
    // Each member has a session with the hub; the hub with each member. (The members'
    // sessions with each other are left out: the notice has to go through the hub.)
    alpha.session_up(h, 1);
    bravo.session_up(h, 1);
    charlie.session_up(h, 1);
    for peer in [a, b, c] {
        hub.session_up(peer, 1);
    }
    for host in [&mut alpha, &mut bravo, &mut charlie, &mut hub] {
        host.sent.clear();
        host.hold_writes = true;
    }
    let n = notice(&kc, b, 7, 0);
    let messages = [file::Message {
        ctype: SUSPENSION,
        body: n.clone(),
    }];
    // 1. alpha: the notice is acted on (bravo is out at once), and it is not passed on
    // before the disk has it.
    alpha.give(Input::Imported {
        id: 1,
        messages: &messages,
    });
    assert_eq!(alpha.node.counts().notices_acted, 1);
    assert!(!alpha.admits.contains_key(&b));
    assert!(alpha.sent.is_empty());
    alpha.land();
    assert_eq!(alpha.sent, [(h, SUSPENSION, n.clone())]);
    // 2. the hub: bravo keeps one door, said at once; passed on only when saved, to
    // charlie and not back to alpha, and not across the door.
    hub.frame(a, 1, SUSPENSION, &n);
    assert_eq!(hub.admits.get(&b).map(|x| x.0), Some(true));
    assert!(hub.forgot.is_empty() && hub.sent.is_empty());
    hub.land();
    assert_eq!(hub.sent, [(c, SUSPENSION, n.clone())]);
    // 3. charlie: out at once, saved, and passed back to nobody (its one session is
    // the one the notice came on).
    charlie.frame(h, 1, SUSPENSION, &n);
    assert!(!charlie.admits.contains_key(&b));
    charlie.land();
    assert!(notices_to(&charlie, h).is_empty());
    // 4. bravo's session with the hub is made again as the door (K5P does that when the
    // hub is told `suspended`): the hub gives bravo the notice against it, and bravo
    // learns it is suspended.
    hub.sent.clear();
    hub.session_down(b, 1);
    hub.session_up(b, 2);
    assert_eq!(notices_to(&hub, b), std::slice::from_ref(&n));
    assert!(!bravo.suspended);
    bravo.session_down(h, 1);
    bravo.session_up(h, 2);
    bravo.frame(h, 2, SUSPENSION, &n);
    assert!(bravo.suspended);
    // Nobody acted twice, and the notice coming round again costs nothing.
    hub.frame(c, 1, SUSPENSION, &n);
    assert_eq!(hub.node.counts().notices_acted, 1);
    assert_eq!(hub.node.counts().notices_held, 1);
    for host in [&alpha, &charlie, &hub] {
        assert_eq!(host.node.counts().notices_acted, 1);
    }
}
