//! Slice 5a: the signer's role, its start and restore. The machine it runs is the one
//! inside `k5-signer`'s `Signer`; its record and its time are files of their own
//! (interface §6.2, control §5.1 and §5.2).

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::timecase::Kc;
use judge::{CoSigner, Token, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5control::frames::Frame;
use k5control::objects::Heartbeat;
use k5node::files;
use k5node::{FileId, Input, PeerId, Role};
use k5signer::{Position, Records};
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

/// The signer's machine in the world's roster: the member whose role is 5.
fn signer_id(kc: &Kc) -> PeerId {
    kc.world
        .state
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("the roster has a signer's machine")
        .peer_id
}

/// The disk of a signer that has run before: the chain, an empty record, and its time.
fn signer_disk(kc: &Kc, time: u64) -> BTreeMap<FileId, Vec<u8>> {
    let mut disk = disk(kc, None);
    disk.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    disk.insert(FileId::SignerTime, files::signer_time(&P, time));
    disk
}

fn status(host: &mut Host) -> String {
    let before = host.answers.len();
    host.give(Input::Command {
        id: 7,
        cmd: k5node::Command::Status,
    });
    match &host.answers[before].1 {
        k5node::Answer::Done(text) => text.clone(),
        other => panic!("no status: {other:?}"),
    }
}

fn saved_time(host: &Host) -> u64 {
    files::read_signer_time(&P, &host.files[&FileId::SignerTime]).expect("the time file")
}

#[test]
fn a_signer_starts_from_its_record_and_its_time_and_signs_nothing_yet() {
    let kc = world(&["HUBS 2"]);
    let mut host = started(Role::Signer, signer_id(&kc), signer_disk(&kc, 777));
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    assert!(host.alarms.is_empty(), "{:?}", host.alarms);
    let signer = host.node.signer().expect("a signer runs on it");
    assert_eq!(signer.time(), 777);
    assert!(!signer.caught_up(), "after any start it has not caught up");
    assert_eq!(signer.records(), &Records::default());
    // The machine the rest of the node reads is the one inside the signer.
    assert_eq!(
        host.node.machine().expect("running").log().head(),
        signer.machine().log().head()
    );
    let text = status(&mut host);
    assert!(text.contains("signer time 777, caught up: false"), "{text}");
    // Nothing was sent and nothing was asked to be signed.
    assert!(host.sent.is_empty());
    assert!(
        !host.trace.iter().any(|line| line.starts_with("SignNow")),
        "{:?}",
        host.trace
    );
}

#[test]
fn signer_time_runs_on_the_clock_and_is_saved_every_minute_and_at_shutdown() {
    let kc = world(&["HUBS 2"]);
    let mut host = started(Role::Signer, signer_id(&kc), signer_disk(&kc, 777));
    assert_eq!(saved_time(&host), 777);
    // The clock starts at 0: the first multiple of 60 is 60 seconds on.
    host.tick(59);
    assert_eq!(saved_time(&host), 777, "not yet");
    host.tick(1);
    assert_eq!(saved_time(&host), 837);
    assert_eq!(host.node.signer().expect("a signer").time(), 837);
    host.tick(25);
    assert_eq!(saved_time(&host), 837);
    host.give(Input::Shutdown);
    assert_eq!(saved_time(&host), 862, "saved at shutdown (control 5.2)");
    // A restart takes the saved value.
    host.crash();
    assert_eq!(host.node.signer().expect("a signer").time(), 862);
}

#[test]
fn a_signer_without_its_record_starts_as_lost_with_the_alarm() {
    let kc = world(&["HUBS 2"]);
    let me = signer_id(&kc);
    // No record at all.
    let mut none = signer_disk(&kc, 500);
    none.remove(&FileId::SignerRecord);
    let host = started(Role::Signer, me, none);
    assert!(host.ready.is_some(), "it still starts: {:?}", host.alarms);
    assert_eq!(host.alarms.len(), 1, "{:?}", host.alarms);
    assert!(
        host.alarms[0].contains("signer-record") && host.alarms[0].contains("StartedWithout"),
        "{:?}",
        host.alarms
    );
    assert_eq!(host.node.signer().expect("a signer").time(), 500);
    // A record that is not ours: the same.
    let mut bad = signer_disk(&kc, 500);
    bad.get_mut(&FileId::SignerRecord).expect("the file")[3] ^= 1;
    let host = started(Role::Signer, me, bad);
    assert!(host.ready.is_some());
    assert!(
        host.alarms[0].contains("Corrupt") && host.alarms[0].contains("StartedWithout"),
        "{:?}",
        host.alarms
    );
    // No time file: it starts at 0, with no alarm for that file (a signer that has
    // never run has none).
    let mut none = signer_disk(&kc, 500);
    none.remove(&FileId::SignerTime);
    let host = started(Role::Signer, me, none);
    assert!(host.alarms.is_empty(), "{:?}", host.alarms);
    assert_eq!(host.node.signer().expect("a signer").time(), 0);
    // A time file that is not ours: 0, with the alarm.
    let mut bad = signer_disk(&kc, 500);
    bad.get_mut(&FileId::SignerTime).expect("the file")[2] ^= 1;
    let host = started(Role::Signer, me, bad);
    assert!(
        host.alarms[0].contains("signer-time") && host.alarms[0].contains("StartedWithout"),
        "{:?}",
        host.alarms
    );
    assert_eq!(host.node.signer().expect("a signer").time(), 0);
}

#[test]
fn a_signer_with_no_state_never_joined_and_a_member_writes_no_signer_file() {
    let kc = world(&["HUBS 2"]);
    let host = started(Role::Signer, signer_id(&kc), Default::default());
    assert!(host.ready.is_none() && host.alarms.is_empty());
    assert!(host.node.signer().is_none());
    // A member reads and writes neither of the signer's files.
    let mut host = started(
        Role::Member,
        member(&kc, "alpha"),
        disk(&kc, Some((1000, 1000))),
    );
    assert!(host.ready.is_some());
    assert!(host.node.signer().is_none());
    host.tick(120);
    host.give(Input::Shutdown);
    assert!(!host.files.contains_key(&FileId::SignerTime));
    assert!(!host.files.contains_key(&FileId::SignerRecord));
}

#[test]
fn the_signers_record_is_a_file_that_reads_back_the_same_or_not_at_all() {
    let records = Records {
        positions: vec![
            Position {
                prev: [1; 32],
                entry_id: [2; 32],
                signed: None,
                held_by: None,
                reroot: false,
            },
            Position {
                prev: [1; 32],
                entry_id: [3; 32],
                signed: Some(vec![9; 700]),
                held_by: Some(vec![
                    [4; k5control::state::KEY_RECORD_LEN],
                    [5; k5control::state::KEY_RECORD_LEN],
                ]),
                reroot: true,
            },
        ],
        removals: vec![([6; k5control::state::KEY_RECORD_LEN], 86_000)],
        bindings: vec![([7; 16], 3_000), ([8; 16], 3_001)],
        hub_bindings: vec![([9; 16], 12)],
    };
    let file = files::signer_record(&P, &records);
    assert_eq!(files::read_signer_record(&P, &file), Ok(records));
    // No key is in it: the file is the ids, the counts and the times, and the signed
    // entries, all public.
    for at in [0, 1, 40, file.len() / 2, file.len() - 1] {
        let mut bad = file.clone();
        bad[at] ^= 1;
        assert_eq!(
            files::read_signer_record(&P, &bad),
            Err(files::Corrupt),
            "byte {at}"
        );
    }
    assert_eq!(
        files::read_signer_record(&P, &file[..file.len() - 1]),
        Err(files::Corrupt)
    );
    assert_eq!(
        files::read_signer_time(&P, &files::signer_time(&P, 42)),
        Ok(42)
    );
}

#[test]
fn the_signers_machine_drops_and_counts_what_it_has_nothing_to_act_on() {
    // the authors' ruling for slice 5: the signer admits no member, so a notice, a pass, a
    // heartbeat handed back, a result, an invite and the issuer's join frames have
    // nothing to act on there. Each is dropped and counted; the session stays.
    let kc = world(&["HUBS 2"]);
    let mut host = started(Role::Signer, signer_id(&kc), signer_disk(&kc, 777));
    let hub = kc.hubs["ha"];
    host.session_up(hub, 10);
    host.sent.clear();
    let before = host.trace.len();
    // SUSPENSION, PASS, HEARTBEAT, SUBMIT_RESULT, INVITE, INVITE_SIGNED, INVITE_END,
    // JOIN_NONCE, JOIN_DECISION.
    let dropped = [0x15u8, 0x16, 0x13, 0x18, 0x19, 0x2A, 0x2C, 0x1C, 0x1E];
    for ctype in dropped {
        host.frame(hub, 10, ctype, b"anything");
    }
    assert!(host.sent.is_empty(), "nothing is answered: {:?}", host.sent);
    assert_eq!(
        host.trace.len(),
        before,
        "and nothing is done: {:?}",
        host.trace
    );
    let text = status(&mut host);
    assert!(
        text.contains(&format!("signer_dropped: {}", dropped.len())),
        "{text}"
    );
    // A member counts none of them this way.
    let mut member_host = started(
        Role::Member,
        member(&kc, "alpha"),
        disk(&kc, Some((1000, 1000))),
    );
    member_host.session_up(hub, 10);
    member_host.frame(hub, 10, 0x16, b"anything");
    let text = status(&mut member_host);
    assert!(text.contains("signer_dropped: 0"), "{text}");
}

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;
const GET_HELD: u8 = 0x25;

/// A signed entry on the world's head that removes `peer`, co-signed by the active
/// signer key (the harness's fixed TEST keys).
fn removal(kc: &Kc, peer: PeerId) -> Vec<u8> {
    let change = Change::Remove(peer);
    let after = apply(&P, &kc.world.state, &change).expect("the removal applies");
    let (change_type, bytes) = change.encode();
    let last = kc.world.chain.last().expect("a chain");
    let body = Body {
        network_id: kc.world.chain[0].body.entry_id(&P),
        epoch: last.body.epoch + 1,
        prev: last.body.entry_id(&P),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    signed_entry(&kc.world.state, body, &[Token::C], None, CoSigner::Active).encode()
}

fn id_of(entry: &[u8]) -> [u8; 32] {
    k5control::entry::SignedEntry::decode(entry)
        .expect("an entry")
        .body
        .entry_id(&P)
}

/// The world's head and its epoch.
fn head_of(kc: &Kc) -> ([u8; 32], u64) {
    let last = kc.world.chain.last().expect("a chain");
    (last.body.entry_id(&P), last.body.epoch)
}

/// A hub's `HEAD` naming this head.
fn head_frame(kc: &Kc, head: [u8; 32], epoch: u64) -> Vec<u8> {
    Frame::Head {
        epoch,
        head,
        reroot: kc.world.chain[0].body.entry_id(&P),
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1
}

/// The nonce of the last `GET_HELD` the signer sent `hub`, and that hub's empty answer.
fn held_end(host: &Host, kc: &Kc, hub: PeerId) -> Vec<u8> {
    let nonce = host
        .sent
        .iter()
        .rev()
        .find(|(peer, ctype, _)| *peer == hub && *ctype == GET_HELD)
        .map(|(_, _, body)| match Frame::decode(GET_HELD, body) {
            Ok(Frame::GetHeld { nonce }) => nonce,
            other => panic!("not a GET_HELD: {other:?}"),
        })
        .expect("the signer asked this hub what it holds");
    Frame::HeldEnd {
        nonce,
        base: kc.world.chain[0].body.entry_id(&P),
        vetoes: Vec::new(),
        objected: Vec::new(),
        held: Vec::new(),
    }
    .encode()
    .1
}

fn caught_up(host: &Host) -> bool {
    host.node.signer().expect("a signer").caught_up()
}

#[test]
fn a_signer_asks_each_hub_and_has_caught_up_when_one_has_answered_both() {
    // Control §5.1: after any start it asks every hub its head (`HEAD`) and what it
    // holds (`GET_HELD`); a hub's answer has come when it is whole; it is caught up when
    // at least one hub has answered and nothing a hub named is still waited for.
    let kc = world(&["HUBS 2"]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (head, epoch) = head_of(&kc);
    let mut host = started(Role::Signer, signer_id(&kc), signer_disk(&kc, 777));
    host.session_up(ha, 10);
    host.session_up(hb, 11);
    for hub in [ha, hb] {
        let types: Vec<u8> = host
            .sent
            .iter()
            .filter(|(peer, _, _)| *peer == hub)
            .map(|(_, ctype, _)| *ctype)
            .collect();
        assert!(
            types.contains(&HEAD) && types.contains(&GET_HELD),
            "a HEAD and a GET_HELD to each hub: {types:02x?}"
        );
    }
    assert!(!caught_up(&host));
    // A head alone is not an answer: what the hub holds has not come.
    host.frame(ha, 10, HEAD, &head_frame(&kc, head, epoch));
    assert!(!caught_up(&host), "its GET_HELD answer is not whole yet");
    // Nor is the end of the answer alone, from the other hub.
    let end = held_end(&host, &kc, hb);
    host.frame(hb, 11, 0x2B, &end);
    assert!(!caught_up(&host), "that hub has named no head yet");
    // Both from one hub: it has answered, it names nothing the signer lacks.
    let end = held_end(&host, &kc, ha);
    host.frame(ha, 10, 0x2B, &end);
    assert!(caught_up(&host));
    assert_eq!(host.node.counts().signer_caught_up, 1);
    // A restart starts the gate again.
    host.crash();
    assert!(!caught_up(&host));
}

#[test]
fn a_signer_behind_its_hubs_fetches_what_they_name_before_it_has_caught_up() {
    let kc = world(&["HUBS 2"]);
    let ha = kc.hubs["ha"];
    let (_, epoch) = head_of(&kc);
    let real = removal(&kc, member(&kc, "charlie"));
    let mut host = started(Role::Signer, signer_id(&kc), signer_disk(&kc, 777));
    host.session_up(ha, 10);
    let end = held_end(&host, &kc, ha);
    host.sent.clear();
    // The hub names an entry the signer does not hold.
    host.frame(ha, 10, HEAD, &head_frame(&kc, id_of(&real), epoch + 1));
    host.frame(ha, 10, 0x2B, &end);
    assert!(!caught_up(&host), "a head it was named is still waited for");
    assert!(
        host.sent
            .iter()
            .any(|(peer, ctype, _)| *peer == ha && *ctype == GET_ENTRIES),
        "it asks that hub for the entries above its own: {:?}",
        host.sent.iter().map(|(_, c, _)| *c).collect::<Vec<_>>()
    );
    // Delivered and valid: applied, and from there it has caught up.
    host.frame(ha, 10, ENTRY, &real);
    assert_eq!(
        host.node.machine().expect("running").log().head(),
        id_of(&real)
    );
    assert!(caught_up(&host));
    assert_eq!(host.node.counts().signer_caught_up, 1);
    // What it applied is on its disk: a restart holds the same head.
    host.crash();
    assert_eq!(
        host.node.machine().expect("running").log().head(),
        id_of(&real)
    );
}

#[test]
fn a_hub_that_names_a_head_and_never_delivers_is_ignored_at_the_third() {
    // Control §5.1: a head with no progress in 10 seconds counts against the hub that
    // named it; a hub with 3 such failures is ignored for 600 seconds.
    let kc = world(&["HUBS 2"]);
    let ha = kc.hubs["ha"];
    let (_, epoch) = head_of(&kc);
    let mut host = started(Role::Signer, signer_id(&kc), signer_disk(&kc, 777));
    host.session_up(ha, 10);
    let end = held_end(&host, &kc, ha);
    host.frame(ha, 10, 0x2B, &end);
    for round in 1..=3u64 {
        host.frame(ha, 10, HEAD, &head_frame(&kc, [0x77; 32], epoch + 1));
        assert_eq!(host.node.counts().signer_hubs_ignored, 0, "round {round}");
        host.tick(10);
        assert!(!caught_up(&host));
    }
    assert_eq!(host.node.counts().signer_hubs_ignored, 1);
    assert_eq!(
        host.node.signer().expect("a signer").ignored(),
        vec![ha],
        "ignored for 600 seconds"
    );
}

#[test]
fn cn151_a_fork_proof_from_a_hub_freezes_the_signers_log() {
    // Control §5.1 (draft 68): "The signer takes a `FORK_PROOF` from a hub as every
    // machine does (§4.1, §4.2)". Two co-signed ordinary bodies on one parent. (What it
    // then answers a submission, code 10, is the signer's own test in `k5-signer` and
    // slice 5d's through the node.)
    let kc = world(&["HUBS 2"]);
    let ha = kc.hubs["ha"];
    let one = removal(&kc, member(&kc, "charlie"));
    let other = removal(&kc, member(&kc, "bravo"));
    let (first, second) = if id_of(&one) < id_of(&other) {
        (one, other)
    } else {
        (other, one)
    };
    let mut host = started(Role::Signer, signer_id(&kc), signer_disk(&kc, 777));
    host.session_up(ha, 10);
    assert!(
        host.node
            .machine()
            .expect("running")
            .log()
            .frozen()
            .is_none()
    );
    let (ctype, body) = Frame::ForkProof(first, second).encode();
    host.frame(ha, 10, ctype, &body);
    let (parent, _) = head_of(&kc);
    assert_eq!(
        host.node.machine().expect("running").log().frozen(),
        Some(parent),
        "its log is frozen at the parent: {:?}",
        host.alarms
    );
    assert!(
        host.alarms.iter().any(|a| a.to_lowercase().contains("fork")
            || a.to_lowercase().contains("frozen")
            || a.to_lowercase().contains("froze")),
        "and it shows the alarm: {:?}",
        host.alarms
    );
    assert_eq!(
        host.node.counts().signer_dropped,
        0,
        "a proof is taken, not dropped"
    );
}

#[test]
fn a_hub_that_names_a_last_re_root_the_signer_has_not_seen_is_asked_for_it_by_name() {
    // Control §8.1: a `HEAD` names its sender's last re-root. The signer judges that
    // naming as every machine does: one it has not seen
    // is asked for by name, and one it was given and does not follow raises the
    // conflict alarm at its console.
    let kc = world(&["HUBS 2"]);
    let ha = kc.hubs["ha"];
    let (head, epoch) = head_of(&kc);
    let mut host = started(Role::Signer, signer_id(&kc), signer_disk(&kc, 777));
    host.session_up(ha, 10);
    host.sent.clear();
    let unseen = [0x5A; 32];
    let frame = Frame::Head {
        epoch,
        head,
        reroot: unseen,
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    host.frame(ha, 10, HEAD, &frame);
    assert_eq!(host.node.counts().reroot_asks, 1);
    let asked = host.sent.iter().any(|(peer, ctype, body)| {
        *peer == ha
            && *ctype == GET_ENTRIES
            && matches!(
                Frame::decode(GET_ENTRIES, body),
                Ok(Frame::GetEntries { want, .. }) if want == unseen
            )
    });
    assert!(asked, "it asks that hub for the re-root by name");
    // The same naming again asks nothing more.
    host.frame(ha, 10, HEAD, &frame);
    assert_eq!(host.node.counts().reroot_asks, 1);
}

const HEARTBEAT: u8 = 0x13;
const TIME: u8 = 0x1F;

/// A signer of a two-hub world with a session with each hub, caught up (hub `ha` has
/// named the signer's own head and its `GET_HELD` answer is whole).
fn caught_up_signer(kc: &Kc, time: u64) -> Host {
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (head, epoch) = head_of(kc);
    let mut host = started(Role::Signer, signer_id(kc), signer_disk(kc, time));
    host.session_up(ha, 10);
    host.session_up(hb, 11);
    let end = held_end(&host, kc, ha);
    host.frame(ha, 10, HEAD, &head_frame(kc, head, epoch));
    host.frame(ha, 10, 0x2B, &end);
    assert!(caught_up(&host));
    host
}

/// The `issued` of every heartbeat sent to `hub` since the list was last cleared.
fn beats(host: &Host, hub: PeerId) -> Vec<u64> {
    host.sent
        .iter()
        .filter(|(peer, ctype, _)| *peer == hub && *ctype == HEARTBEAT)
        .map(|(_, _, body)| Heartbeat::decode(body).expect("a heartbeat").issued)
        .collect()
}

fn asks(host: &Host, hub: PeerId) -> usize {
    host.sent
        .iter()
        .filter(|(peer, ctype, body)| *peer == hub && *ctype == TIME && body[..] == [0])
        .count()
}

#[test]
fn a_heartbeat_every_minute_once_caught_up_each_issued_already_on_the_disk() {
    // Control §5.1: "The first is due at the first second after its catch-up is done;
    // each later one 60 seconds after the last one signed." Write-first:
    // its `issued` is in the `SignerTime` file before the key is asked for.
    let kc = world(&["HUBS 2"]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    // Before the catch-up: none, however long.
    let mut waiting = started(Role::Signer, signer_id(&kc), signer_disk(&kc, 777));
    waiting.session_up(ha, 10);
    waiting.tick(130);
    assert!(beats(&waiting, ha).is_empty());
    assert_eq!(waiting.node.counts().heartbeats_signed, 0);

    let mut host = caught_up_signer(&kc, 777);
    host.sent.clear();
    host.tick(1);
    assert_eq!(beats(&host, ha), [778], "to each hub");
    assert_eq!(beats(&host, hb), [778]);
    assert_eq!(
        saved_time(&host),
        778,
        "what it signed is what the file holds"
    );
    // The order of that second: the write of the time, then the key is asked for, then
    // the sends.
    let key = host
        .trace
        .iter()
        .rposition(|line| line.starts_with("SignNow"))
        .expect("the key was asked for");
    let wrote = host.trace[..key]
        .iter()
        .rposition(|line| line.starts_with("Write") && line.contains("signer-time"))
        .expect("the time was written before the key was asked for");
    let sent = host.trace[key..]
        .iter()
        .position(|line| line.starts_with("Send"))
        .expect("the heartbeat was sent after the key was lent");
    assert!(wrote < key && sent > 0, "{:?}", &host.trace[wrote..]);
    assert!(
        !host.trace[..wrote]
            .iter()
            .any(|line| line.starts_with("SignNow")),
        "no key was asked for before that write"
    );
    host.tick(59);
    assert_eq!(beats(&host, ha), [778]);
    host.tick(1);
    assert_eq!(beats(&host, ha), [778, 838]);
    assert_eq!(host.node.counts().heartbeats_signed, 2);
    // It verifies under the roster's active signer key: a hub accepts it.
    let mut hub = started(Role::Hub, ha, disk(&kc, None));
    hub.session_up(host.me, 3);
    let body = host
        .sent
        .iter()
        .rev()
        .find(|(peer, ctype, _)| *peer == ha && *ctype == HEARTBEAT)
        .map(|(_, _, body)| body.clone())
        .expect("the newest heartbeat");
    hub.frame(host.me, 3, HEARTBEAT, &body);
    assert_eq!(hub.node.time().0, Some(838), "{:?}", hub.alarms);
}

#[test]
fn a_crash_at_any_point_never_brings_an_issued_at_or_below_one_it_sent() {
    // Control §5.2 with write-first: the signer restarts at its saved time, which is at
    // or above every `issued` it sent, and its first heartbeat is at least a second on.
    let kc = world(&["HUBS 2"]);
    let ha = kc.hubs["ha"];
    // (a) The crash falls after the heartbeat fell due and before its write landed:
    // nothing was signed, nothing was sent.
    let mut host = caught_up_signer(&kc, 777);
    host.sent.clear();
    host.hold_writes = true;
    host.tick(1);
    assert!(beats(&host, ha).is_empty(), "not before the disk has it");
    assert!(
        !host.trace.iter().any(|line| line.starts_with("SignNow")),
        "and the key is not asked for"
    );
    host.crash();
    assert_eq!(host.node.signer().expect("a signer").time(), 777);
    // (b) The write landed and the key was not there: nothing was sent.
    let mut host = caught_up_signer(&kc, 777);
    host.sent.clear();
    host.signer_seed = None;
    host.tick(1);
    assert!(beats(&host, ha).is_empty());
    assert_eq!(saved_time(&host), 778);
    // (c) Sent, then the crash at once: it starts at the `issued` it sent, and the
    // first heartbeat after its catch-up is above it.
    let mut host = caught_up_signer(&kc, 777);
    host.sent.clear();
    host.tick(1);
    assert_eq!(beats(&host, ha), [778]);
    host.crash();
    assert_eq!(host.node.signer().expect("a signer").time(), 778);
    let (head, epoch) = head_of(&kc);
    host.session_up(ha, 20);
    let end = held_end(&host, &kc, ha);
    host.frame(ha, 20, HEAD, &head_frame(&kc, head, epoch));
    host.frame(ha, 20, 0x2B, &end);
    host.sent.clear();
    host.tick(1);
    let after = beats(&host, ha);
    assert_eq!(after.len(), 1);
    assert!(after[0] > 778, "{after:?}");
    // (d) A crash 30 seconds after one was sent, with nothing saved since: the same.
    let mut host = caught_up_signer(&kc, 777);
    host.tick(1);
    host.hold_writes = true;
    host.tick(30);
    host.crash();
    host.hold_writes = false;
    assert_eq!(host.node.signer().expect("a signer").time(), 778);
}

#[test]
fn a_heartbeat_with_no_key_is_skipped_with_the_alarm_and_the_next_is_tried() {
    let kc = world(&["HUBS 2"]);
    let ha = kc.hubs["ha"];
    let mut host = caught_up_signer(&kc, 777);
    host.sent.clear();
    host.signer_seed = None;
    host.tick(1);
    assert!(beats(&host, ha).is_empty());
    assert_eq!(host.node.counts().heartbeats_skipped, 1);
    assert!(
        host.alarms
            .iter()
            .any(|a| a.contains("heartbeat was skipped")),
        "{:?}",
        host.alarms
    );
    // Not tried again each second: the next is 60 seconds on.
    host.tick(59);
    assert_eq!(host.node.counts().heartbeats_skipped, 1);
    host.signer_seed = Some([0x24; 32]);
    host.tick(1);
    assert_eq!(beats(&host, ha), [838]);
}

#[test]
fn cn152_the_time_ask_at_the_start_and_a_heartbeat_at_once_when_the_time_moves() {
    // Control §5.2 (draft 69), row CN152 (i): the ask goes to each hub when its session
    // is up; the evaluation is when every hub in the list has answered, without waiting
    // 10 seconds; the first heartbeat does not wait for it; when the evaluation moves
    // the time forward and the signer is caught up, it signs one at once.
    let kc = world(&["HUBS 2", "HB h1250 s1 1250 0 on"]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let mut host = caught_up_signer(&kc, 1000);
    assert_eq!(
        (asks(&host, ha), asks(&host, hb)),
        (1, 1),
        "an ask to each hub"
    );
    host.sent.clear();
    host.tick(1);
    assert_eq!(
        beats(&host, ha),
        [1001],
        "from the saved time, not held back"
    );
    let report = |est: u64| {
        Frame::TimeReport {
            heartbeat: kc.objects["h1250"].0.clone(),
            est,
        }
        .encode()
        .1
    };
    host.frame(ha, 10, TIME, &report(1310));
    assert_eq!(
        host.node.counts().time_evals,
        0,
        "one hub of two has answered"
    );
    host.frame(hb, 11, TIME, &report(1300));
    assert_eq!(host.node.counts().time_evals, 1, "both have: no 10 seconds");
    assert_eq!(host.node.counts().time_sets, 1);
    assert_eq!(
        host.node.signer().expect("a signer").time(),
        1300,
        "the lowest"
    );
    assert_eq!(saved_time(&host), 1300);
    assert_eq!(beats(&host, ha), [1001, 1300], "at once, with the new time");
    // That one counts as the last: the next is 60 seconds after it.
    host.tick(59);
    assert_eq!(beats(&host, ha), [1001, 1300]);
    host.tick(1);
    assert_eq!(beats(&host, ha), [1001, 1300, 1360]);
}

#[test]
fn cn152_with_too_few_answers_nothing_moves_and_it_asks_again_a_minute_after() {
    // Row CN152 (ii) and CQ-69-1: one hub never answers. The evaluation comes 10 seconds
    // after the first ask and moves nothing (one candidate of two hubs is not more than
    // half); 60 seconds after THAT evaluation it asks again, a round of its own.
    let kc = world(&["HUBS 2", "HB h1250 s1 1250 0 on"]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let mut host = caught_up_signer(&kc, 1000);
    host.sent.clear();
    let (_, report) = Frame::TimeReport {
        heartbeat: kc.objects["h1250"].0.clone(),
        est: 1310,
    }
    .encode();
    host.frame(ha, 10, TIME, &report);
    host.tick(9);
    assert_eq!(host.node.counts().time_evals, 0);
    host.tick(1);
    assert_eq!(
        host.node.counts().time_evals,
        1,
        "10 seconds after the first ask"
    );
    assert_eq!(host.node.counts().time_sets, 0, "too few: nothing moves");
    assert_eq!(host.node.signer().expect("a signer").time(), 1010);
    host.tick(59);
    assert_eq!((asks(&host, ha), asks(&host, hb)), (0, 0), "not yet");
    host.tick(1);
    assert_eq!(
        (asks(&host, ha), asks(&host, hb)),
        (1, 1),
        "a round of its own"
    );
    // That round too ends at all answers or 10 seconds.
    host.tick(10);
    assert_eq!(host.node.counts().time_evals, 2);
    // No heartbeat's `issued` is at or below one before it.
    let issued = beats(&host, ha);
    assert!(issued.windows(2).all(|w| w[0] < w[1]), "{issued:?}");
    assert!(!issued.is_empty());
}

// ---------------------------------------------------------------------------------
// Slice 5d: a submission, in the order that keeps a crash safe.
// ---------------------------------------------------------------------------------

const SUBMIT: u8 = 0x17;
const SUBMIT_RESULT: u8 = 0x18;

/// A removal as it is submitted: with no co-signature.
fn submission(kc: &Kc, name: &str) -> Vec<u8> {
    let mut entry =
        k5control::entry::SignedEntry::decode(&removal(kc, member(kc, name))).expect("an entry");
    entry.cosign = None;
    entry.encode()
}

/// A signer that has run before, with its session with `ha` up and its catch-up done.
fn signer_with_ha(kc: &Kc) -> Host {
    let ha = kc.hubs["ha"];
    let (head, epoch) = head_of(kc);
    let mut host = started(Role::Signer, signer_id(kc), signer_disk(kc, 777));
    catch_up(&mut host, kc, head, epoch);
    assert_eq!(host.node.counts().signer_caught_up, 1);
    let _ = ha;
    host
}

/// The session with `ha` comes up and `ha` answers the signer's `HEAD` and `GET_HELD`.
fn catch_up(host: &mut Host, kc: &Kc, head: [u8; 32], epoch: u64) {
    let ha = kc.hubs["ha"];
    host.session_up(ha, 10);
    let end = held_end(host, kc, ha);
    host.frame(ha, 10, HEAD, &head_frame(kc, head, epoch));
    host.frame(ha, 10, 0x2B, &end);
    assert!(caught_up(host));
    host.sent.clear();
}

fn submit(host: &mut Host, kc: &Kc, body: &[u8]) {
    let frame = Frame::Submit(body.to_vec()).encode().1;
    host.frame(kc.hubs["ha"], 10, SUBMIT, &frame);
}

/// The `SUBMIT_RESULT`s sent so far, as (entry_id, code).
fn results(host: &Host) -> Vec<([u8; 32], u8)> {
    host.sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == SUBMIT_RESULT)
        .map(|(_, _, body)| match Frame::decode(SUBMIT_RESULT, body) {
            Ok(Frame::SubmitResult { entry_id, code }) => (entry_id, code),
            other => panic!("not a result: {other:?}"),
        })
        .collect()
}

/// The entries sent so far.
fn entries(host: &Host) -> Vec<Vec<u8>> {
    host.sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == ENTRY)
        .map(|(_, _, body)| body.clone())
        .collect()
}

fn held_files(host: &Host) -> Vec<FileId> {
    host.held.iter().map(|(_, file, _)| *file).collect()
}

#[test]
fn a_submission_is_recorded_then_signed_then_written_and_only_then_published() {
    // Interface §6.1 rule 3 and §9.1; control §5.1.
    let kc = world(&["HUBS 2"]);
    let mut host = signer_with_ha(&kc);
    let body = submission(&kc, "charlie");
    let id = id_of(&body);
    host.hold_writes = true;
    submit(&mut host, &kc, &body);
    // Judged; its position is being written. No key yet, nothing sent.
    assert_eq!(held_files(&host), [FileId::SignerRecord]);
    assert!(host.sent.is_empty());
    assert!(!host.trace.iter().any(|t| t.contains("SignNow")));
    // The record lands: the key is asked for, it signs, and the signed entry and the
    // state are written. Still nothing is sent.
    host.land();
    assert!(host.trace.iter().any(|t| t.contains("SignNow")));
    assert_eq!(held_files(&host), [FileId::SignerRecord, FileId::State]);
    assert!(
        host.sent.is_empty(),
        "nothing leaves before it is on the disk"
    );
    assert_eq!(host.node.counts().submissions_cosigned, 0);
    // They land: the entry to the hub, then the result the way the request came.
    host.land();
    let types: Vec<u8> = host.sent.iter().map(|(_, ctype, _)| *ctype).collect();
    assert_eq!(types, [ENTRY, SUBMIT_RESULT]);
    assert_eq!(results(&host), [(id, 0)]);
    let published = entries(&host).remove(0);
    assert_eq!(id_of(&published), id);
    assert!(
        k5control::entry::SignedEntry::decode(&published)
            .expect("an entry")
            .cosign
            .is_some()
    );
    assert_eq!(host.node.counts().submissions_cosigned, 1);
    assert_eq!(host.node.machine().expect("running").log().head(), id);
    // The same body again: the stored co-signature, byte for byte.
    host.sent.clear();
    submit(&mut host, &kc, &body);
    assert_eq!(entries(&host), [published]);
    assert_eq!(results(&host), [(id, 0)]);
    assert_eq!(host.node.counts().submissions_again, 1);
}

#[test]
fn with_no_key_a_submission_is_answered_again_later_and_its_position_is_kept_across_a_crash() {
    // The reference's case of a crash after the record's write and before the
    // signature (T2-KS-10), through the node: the record holds the body's position, so
    // after a restart the same body is signed and another body for that parent is
    // refused.
    let kc = world(&["HUBS 2"]);
    let (head, epoch) = head_of(&kc);
    let mut host = signer_with_ha(&kc);
    let (body, other) = (submission(&kc, "charlie"), submission(&kc, "bravo"));
    assert_ne!(id_of(&body), id_of(&other));
    host.signer_seed = None;
    submit(&mut host, &kc, &body);
    assert_eq!(results(&host), [(id_of(&body), 8)], "again later");
    assert!(entries(&host).is_empty());
    assert!(
        host.alarms.iter().any(|a| a.contains("key")),
        "{:?}",
        host.alarms
    );
    assert_eq!(host.node.counts().submissions_refused, 1);
    // It crashes there and starts again with its key.
    host.crash();
    host.signer_seed = Some([0x24; 32]);
    catch_up(&mut host, &kc, head, epoch);
    submit(&mut host, &kc, &other);
    assert_eq!(
        results(&host),
        [(id_of(&other), 4)],
        "the position is taken"
    );
    host.sent.clear();
    submit(&mut host, &kc, &body);
    assert_eq!(results(&host), [(id_of(&body), 0)]);
    assert_eq!(entries(&host).len(), 1);
}

#[test]
fn a_crash_after_the_signature_and_before_publishing_gives_the_stored_co_signature_again() {
    let kc = world(&["HUBS 2"]);
    let (head, epoch) = head_of(&kc);
    let mut host = signer_with_ha(&kc);
    let body = submission(&kc, "charlie");
    host.hold_writes = true;
    submit(&mut host, &kc, &body);
    host.land();
    // Signed; the record's write lands and the state's is lost with the crash.
    assert_eq!(held_files(&host), [FileId::SignerRecord, FileId::State]);
    host.held
        .retain(|(_, file, _)| *file == FileId::SignerRecord);
    host.land();
    assert!(
        host.sent.is_empty(),
        "the state is not on the disk: not published"
    );
    host.hold_writes = false;
    host.crash();
    let stored = host
        .node
        .signer()
        .expect("a signer")
        .records()
        .positions
        .iter()
        .find_map(|pos| pos.signed.clone())
        .expect("the co-signed entry is in the record it restarted from");
    // Every hub is down. Its own log has the entry all the same: the record held it
    // co-signed, so it applied it at the start and saved the state (a crash must not
    // leave its head behind its own signature).
    assert!(host.sent.is_empty());
    assert_eq!(
        host.node.machine().expect("running").log().head(),
        id_of(&body),
        "its head includes what it co-signed"
    );
    let on_disk = started(Role::Signer, signer_id(&kc), host.files.clone());
    assert_eq!(
        on_disk.node.machine().expect("running").log().head(),
        id_of(&body),
        "and the state on the disk has it now"
    );
    // A hub comes: the entry is published to it before anything else is answered.
    let ha = kc.hubs["ha"];
    host.session_up(ha, 10);
    assert_eq!(entries(&host), std::slice::from_ref(&stored));
    let end = held_end(&host, &kc, ha);
    host.frame(ha, 10, HEAD, &head_frame(&kc, head, epoch));
    host.frame(ha, 10, 0x2B, &end);
    assert!(caught_up(&host));
    host.sent.clear();
    submit(&mut host, &kc, &body);
    assert_eq!(entries(&host), [stored], "byte for byte");
    assert_eq!(results(&host), [(id_of(&body), 0)]);
    assert_eq!(host.node.counts().submissions_again, 1);
    assert_eq!(host.node.counts().submissions_cosigned, 0);
}

#[test]
fn a_failed_record_write_answers_again_later_and_nothing_is_signed_until_a_write_succeeds() {
    let kc = world(&["HUBS 2"]);
    let mut host = signer_with_ha(&kc);
    let body = submission(&kc, "charlie");
    host.fail.insert(FileId::SignerRecord);
    submit(&mut host, &kc, &body);
    assert_eq!(results(&host), [(id_of(&body), 8)]);
    assert!(!host.trace.iter().any(|t| t.contains("SignNow")));
    // While the record cannot be written, the next one is refused at once.
    host.sent.clear();
    submit(&mut host, &kc, &body);
    assert_eq!(results(&host), [(id_of(&body), 8)]);
    assert!(entries(&host).is_empty());
    // The disk is well again: the record is written again within 10 seconds, and
    // from there a submission goes through.
    host.fail.clear();
    host.signer_seed = None; // no heartbeat's signature in these seconds
    host.tick(10);
    host.signer_seed = Some([0x24; 32]);
    host.sent.clear();
    let frame = head_frame(&kc, head_of(&kc).0, head_of(&kc).1);
    host.frame(kc.hubs["ha"], 10, HEAD, &frame);
    submit(&mut host, &kc, &body);
    assert_eq!(results(&host), [(id_of(&body), 0)]);
    assert_eq!(entries(&host).len(), 1);
}

#[test]
fn a_second_submission_waits_while_the_first_is_on_its_way_to_the_disk() {
    let kc = world(&["HUBS 2"]);
    let mut host = signer_with_ha(&kc);
    let (first, second) = (submission(&kc, "charlie"), submission(&kc, "bravo"));
    host.hold_writes = true;
    submit(&mut host, &kc, &first);
    submit(&mut host, &kc, &second);
    // Only the first has moved: one record write, nothing answered.
    assert_eq!(held_files(&host), [FileId::SignerRecord]);
    assert!(host.sent.is_empty());
    host.land();
    host.land();
    // The first is co-signed and published; then the second is judged: its position
    // is signed already.
    assert_eq!(
        results(&host),
        [(id_of(&first), 0), (id_of(&second), 4)],
        "in the order they came"
    );
    assert_eq!(entries(&host).len(), 1);
}

#[test]
fn the_console_submits_only_the_body_it_showed_and_needs_no_fresh_head() {
    // Control §5.1: the console "skips the catch-up and the 150-second `HEAD` rule and
    // nothing else".
    let kc = world(&["HUBS 2"]);
    let mut host = started(Role::Signer, signer_id(&kc), signer_disk(&kc, 777));
    host.session_up(kc.hubs["ha"], 10);
    assert!(!caught_up(&host));
    host.sent.clear();
    let body = submission(&kc, "charlie");
    // Another id than the one shown: nothing is submitted.
    host.give(Input::Command {
        id: 1,
        cmd: k5node::Command::Submit {
            body: &body,
            confirm: Some([9; 32]),
            hub_guard: false,
        },
    });
    assert!(matches!(&host.answers[0].1, k5node::Answer::Refused(_)));
    assert!(host.sent.is_empty());
    host.give(Input::Command {
        id: 2,
        cmd: k5node::Command::Submit {
            body: &body,
            confirm: Some(id_of(&body)),
            hub_guard: false,
        },
    });
    assert!(matches!(&host.answers[1].1, k5node::Answer::Done(_)));
    // Published to the hub; the result is the console's, in the status.
    assert_eq!(entries(&host).len(), 1);
    assert!(results(&host).is_empty());
    assert!(status(&mut host).contains("SUBMIT_RESULT code 0"));
}

// ---------------------------------------------------------------------------------
// Slice 5f: the console's first answer, and an invite to co-sign.
// ---------------------------------------------------------------------------------

const INVITE_SIGN: u8 = 0x29;
const INVITE_SIGNED: u8 = 0x2A;

/// An invite with its one approval (token A), issued by the world's admin member: its
/// bytes 0..234, as `INVITE_SIGN` carries them.
fn approved_invite(kc: &Kc, n: u8, change: impl Fn(&mut k5control::objects::Invite)) -> Vec<u8> {
    use k5p_crypto::Provider;
    let state = &kc.world.state;
    let issuer = state
        .members
        .iter()
        .find(|m| m.role == 1)
        .expect("an admin member")
        .peer_id;
    let mut name = [0u8; 32];
    name[..6].copy_from_slice(format!("guest{n}").as_bytes());
    let mut v6 = [0u8; 16];
    v6[..6].copy_from_slice(&[0x20, 0x01, 0x00, 0x02, 0x00, 0x00]);
    v6[6] = 0x40;
    v6[7] = n;
    v6[15] = 1;
    let mut invite = k5control::objects::Invite {
        network_id: kc.world.chain[0].body.entry_id(&P),
        invite_id: [n; 8],
        psk_commit: P.hash(&[b"k5p join commit", &[n; 32][..]]),
        name,
        role: 2,
        v4: [198, 18, 0, 100 + n],
        v6,
        life: 600,
        epoch: 0,
        nonce: [n; 16],
        issuer,
        approval: (0, [0; 64]),
        signer_sig: Box::new([0; 3373]),
    };
    change(&mut invite);
    let index = state
        .admin
        .iter()
        .position(|record| record == &Token::A.record())
        .expect("token A is in the admin list");
    invite.approval = (
        index as u8,
        Token::A.sign(b"k5r invite", &invite.approved_part()),
    );
    let approved = invite.signed_part();
    assert_eq!(approved.len(), 234);
    approved
}

/// A change to an invite before it is approved.
type InviteChange = Box<dyn Fn(&mut k5control::objects::Invite)>;

/// The `INVITE_SIGNED`s sent so far, as (invite_id, code, the invite).
fn invite_results(host: &Host) -> Vec<([u8; 8], u8, Option<Vec<u8>>)> {
    host.sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == INVITE_SIGNED)
        .map(|(_, _, body)| match Frame::decode(INVITE_SIGNED, body) {
            Ok(Frame::InviteSigned {
                invite_id,
                code,
                invite,
            }) => (invite_id, code, invite),
            other => panic!("not a result: {other:?}"),
        })
        .collect()
}

fn invite_sign(host: &mut Host, kc: &Kc, approved: &[u8]) {
    let frame = Frame::InviteSign(approved.to_vec()).encode().1;
    host.frame(kc.hubs["ha"], 10, INVITE_SIGN, &frame);
}

#[test]
fn the_console_first_shows_what_the_body_is_and_each_hubs_last_head() {
    // Control §5.1: "after the console shows the last head each hub was seen with and
    // when, and the operator confirms explicitly".
    let kc = world(&["HUBS 2"]);
    let mut host = signer_with_ha(&kc);
    host.signer_seed = None; // no heartbeat's signature in these seconds
    host.tick(7);
    let body = submission(&kc, "charlie");
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    host.give(Input::Command {
        id: 1,
        cmd: k5node::Command::Submit {
            body: &body,
            confirm: None,
            hub_guard: false,
        },
    });
    let k5node::Answer::Done(text) = &host.answers[0].1 else {
        panic!("not shown: {:?}", host.answers[0].1);
    };
    assert!(
        text.contains(&format!("entry_id {}", hex(&id_of(&body)))),
        "{text}"
    );
    assert!(
        text.contains(&format!("remove {}", hex(&member(&kc, "charlie")))),
        "{text}"
    );
    assert!(
        text.contains("the next entry after the signer's head"),
        "{text}"
    );
    // ha's HEAD came 7 seconds ago; hb has sent none.
    assert!(
        text.contains(&format!("hub {}: head", hex(&kc.hubs["ha"][..4])))
            && text.contains("seen 7 s ago"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "hub {}: no HEAD since the start",
            hex(&kc.hubs["hb"][..4])
        )),
        "{text}"
    );
    // Showing it judged and saved nothing, and sent nothing.
    assert!(host.sent.is_empty());
    assert!(
        host.node
            .signer()
            .expect("a signer")
            .records()
            .positions
            .is_empty()
    );
    // The body changed between the two calls: the id shown is not this body's.
    let other = submission(&kc, "bravo");
    host.give(Input::Command {
        id: 2,
        cmd: k5node::Command::Submit {
            body: &other,
            confirm: Some(id_of(&body)),
            hub_guard: false,
        },
    });
    assert!(matches!(&host.answers[1].1, k5node::Answer::Refused(_)));
    assert!(host.sent.is_empty());
    // The second yes, for a hub's binding inside the guard (interface v2.14), given
    // for a body the guard does not hold: refused in words, nothing saved or signed.
    let signs = host.trace.iter().filter(|t| t.contains("SignNow")).count();
    host.give(Input::Command {
        id: 3,
        cmd: k5node::Command::Submit {
            body: &body,
            confirm: Some(id_of(&body)),
            hub_guard: true,
        },
    });
    assert!(
        matches!(&host.answers[2].1, k5node::Answer::Refused(text) if text.contains("not one the guard holds")),
        "{:?}",
        host.answers[2].1
    );
    assert!(host.sent.is_empty());
    assert!(
        host.node
            .signer()
            .expect("a signer")
            .records()
            .positions
            .is_empty()
    );
    assert_eq!(
        host.trace.iter().filter(|t| t.contains("SignNow")).count(),
        signs,
        "no key is asked for"
    );
}

#[test]
fn an_invite_from_a_hub_is_co_signed_with_the_key_and_goes_back_to_that_hub() {
    let kc = world(&["HUBS 2"]);
    let mut host = signer_with_ha(&kc);
    let approved = approved_invite(&kc, 7, |_| {});
    invite_sign(&mut host, &kc, &approved);
    let results = invite_results(&host);
    assert_eq!(results.len(), 1);
    let (invite_id, code, invite) = &results[0];
    assert_eq!((*invite_id, *code), ([7; 8], 0));
    let whole = invite.as_ref().expect("code 0 carries the whole invite");
    assert_eq!(whole.len(), 3607);
    assert_eq!(&whole[..234], &approved[..], "what was approved, unchanged");
    assert!(host.trace.iter().any(|t| t.contains("SignNow")));
    assert_eq!(host.node.counts().invites_cosigned, 1);
    // It verifies under the signer key of the roster: a hub takes it as an invite.
    let invite = k5control::objects::Invite::decode(whole).expect("an invite");
    assert_eq!(invite.invite_id, [7; 8]);
}

#[test]
fn each_refusal_of_an_invite_has_its_code_and_asks_for_no_key() {
    let kc = world(&["HUBS 2"]);
    // Before its catch-up: code 1.
    let mut early = started(Role::Signer, signer_id(&kc), signer_disk(&kc, 777));
    early.session_up(kc.hubs["ha"], 10);
    early.sent.clear();
    invite_sign(&mut early, &kc, &approved_invite(&kc, 1, |_| {}));
    assert_eq!(invite_results(&early), [([1; 8], 1, None)]);
    assert!(!early.trace.iter().any(|t| t.contains("SignNow")));
    // Caught up: each cause its own code (control §8.1's row for INVITE_SIGNED).
    let mut host = signer_with_ha(&kc);
    let bravo = member(&kc, "bravo");
    let taken = kc.world.state.members[0].name;
    let cases: Vec<(u8, u8, InviteChange)> = vec![
        (2, 3, Box::new(move |i| i.issuer = bravo)),
        (3, 4, Box::new(move |i| i.name = taken)),
        (4, 5, Box::new(|i| i.network_id = [9; 32])),
        (5, 5, Box::new(|i| i.epoch = 1_000)),
    ];
    for (n, code, change) in cases {
        host.sent.clear();
        invite_sign(&mut host, &kc, &approved_invite(&kc, n, change));
        assert_eq!(invite_results(&host), [([n; 8], code, None)], "case {n}");
    }
    // An approval that does not verify: code 2.
    host.sent.clear();
    let mut bad = approved_invite(&kc, 6, |_| {});
    let last = bad.len() - 1;
    bad[last] ^= 1;
    invite_sign(&mut host, &kc, &bad);
    assert_eq!(invite_results(&host), [([6; 8], 2, None)]);
    assert!(!host.trace.iter().any(|t| t.contains("SignNow")));
    assert_eq!(host.node.counts().invites_not_cosigned, 5);
    assert_eq!(host.node.counts().invites_cosigned, 0);
}

#[test]
fn an_invite_with_no_key_is_refused_with_the_alarm() {
    let kc = world(&["HUBS 2"]);
    let mut host = signer_with_ha(&kc);
    host.signer_seed = None;
    invite_sign(&mut host, &kc, &approved_invite(&kc, 7, |_| {}));
    assert_eq!(invite_results(&host), [([7; 8], 1, None)]);
    assert!(
        host.alarms.iter().any(|a| a.contains("key")),
        "{:?}",
        host.alarms
    );
    // With the key back, the same invite is co-signed.
    host.signer_seed = Some([0x24; 32]);
    host.sent.clear();
    invite_sign(&mut host, &kc, &approved_invite(&kc, 7, |_| {}));
    assert_eq!(invite_results(&host)[0].1, 0);
}

#[test]
fn at_the_console_the_whole_invite_is_the_commands_answer() {
    // Control §9.1: "At the signer's console the same 234 bytes are taken from a file
    // and the whole invite is written to one."
    let kc = world(&["HUBS 2"]);
    let mut host = signer_with_ha(&kc);
    let approved = approved_invite(&kc, 7, |_| {});
    host.give(Input::Command {
        id: 5,
        cmd: k5node::Command::CosignInvite {
            approved: &approved,
        },
    });
    assert_eq!(host.answers.len(), 1, "one answer, when the key has signed");
    let (id, answer) = &host.answers[0];
    assert_eq!(*id, 5);
    let k5node::Answer::File { bytes, .. } = answer else {
        panic!("not a file: {answer:?}");
    };
    assert_eq!(bytes.len(), 3607);
    assert_eq!(&bytes[..234], &approved[..]);
    assert!(invite_results(&host).is_empty(), "nothing goes to a hub");
    // Refused: answered at once, with the code.
    let bravo = member(&kc, "bravo");
    let refused = approved_invite(&kc, 8, move |i| i.issuer = bravo);
    host.give(Input::Command {
        id: 6,
        cmd: k5node::Command::CosignInvite { approved: &refused },
    });
    let (id, answer) = &host.answers[1];
    assert_eq!(*id, 6);
    assert!(
        matches!(answer, k5node::Answer::Refused(text) if text.contains("code 3")),
        "{answer:?}"
    );
}

// ---------------------------------------------------------------------------------
// A veto at the signer's machine (found by slice 5g's driver, case T2-KS-08).
// ---------------------------------------------------------------------------------

#[test]
fn a_veto_a_hub_gives_the_signers_machine_is_held_and_passed_on() {
    // Control §4.3: the signer co-signs a re-root only if it lists every veto the signer
    // holds in force, and a veto drops a held re-root; so it must hold what it is given.
    const OBJECTION: u8 = 0x1A;
    let kc = world(&["HUBS 2"]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let mut host = signer_with_ha(&kc);
    host.session_up(hb, 11);
    host.sent.clear();
    let mut veto = k5control::objects::Veto {
        network_id: kc.world.chain[0].body.entry_id(&P),
        base: host.node.machine().expect("running").log().last_reroot(),
        vetoed: Token::C.record(),
        by: Token::B.record(),
        sig: [0; 64],
    };
    veto.sig = Token::B.sign(b"k5r object", &veto.signed_part());
    let frame = Frame::Veto(veto.encode()).encode().1;
    let dropped = host.node.counts().signer_dropped;
    host.frame(ha, 10, OBJECTION, &frame);
    assert_eq!(host.node.counts().objections_kept, 1, "the signer holds it");
    assert_eq!(
        host.node.counts().signer_dropped,
        dropped,
        "it is not dropped"
    );
    assert_eq!(host.node.machine().expect("running").vetoes().len(), 1);
    // Passed on once to every session but the one it came on (control §8.2).
    let to: Vec<PeerId> = host
        .sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == OBJECTION)
        .map(|(to, _, _)| *to)
        .collect();
    assert_eq!(to, [hb]);
    // It is on the disk: a restart holds it.
    host.crash();
    assert_eq!(host.node.machine().expect("running").vetoes().len(), 1);
}

#[test]
fn an_objection_given_to_the_signers_machine_is_held_across_a_restart_and_its_re_root_is_refused() {
    // Control §5.4: an objection is valid "at a machine" and is "kept and carried as a
    // veto is", the signer's machine like any other. The world
    // is a re-root case's: `sn` names a brand-new signer key and is approved by t1 and
    // t2; the base's signer key s1 objects to it.
    use judge::rerootcase::{Kb, key_record, signer};
    const OBJECTION: u8 = 0x1A;
    let definitions: Vec<String> = [
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF sn 30 t1,t2 n1 t1,t2,t3 n1,n2",
    ]
    .iter()
    .map(|d| d.to_string())
    .collect();
    let kb = Kb::new(&definitions);
    let machine = k5roster::reroot::Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    let me = machine
        .log()
        .state()
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("the roster has a signer's machine")
        .peer_id;
    let (hub, head) = (kb.hubs[0].1, machine.log().head());
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    disk.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    disk.insert(FileId::SignerTime, files::signer_time(&P, 1000));
    let mut host = started(Role::Signer, me, disk);
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(hub, 10);
    host.sent.clear();
    let objection = kb.objection("sn", &signer("s1"));
    let dropped = host.node.counts().signer_dropped;
    host.frame(hub, 10, OBJECTION, &Frame::Objection(objection).encode().1);
    let marked = |host: &Host| host.node.machine().expect("running").objected();
    assert_eq!(host.node.counts().objections_kept, 1, "held");
    assert_eq!(
        host.node.counts().signer_dropped,
        dropped,
        "it is not dropped"
    );
    let mut want = vec![key_record("t1"), key_record("t2")];
    want.sort_unstable();
    assert_eq!(marked(&host), want, "its two keys are objected here");
    // It is on the disk: a restart holds it.
    host.crash();
    assert_eq!(marked(&host), want);
    // The re-root those keys approve arrives from a hub: refused, as one dropped for
    // good. Nothing is held and the head has not moved.
    host.session_up(hub, 10);
    host.frame(hub, 10, ENTRY, &kb.bytes["sn"]);
    let machine = host.node.machine().expect("running");
    assert!(machine.held().is_empty(), "the re-root is not held");
    assert_eq!(machine.log().head(), head);
}
