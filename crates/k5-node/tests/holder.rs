//! The holder's side of a pass (control §10, "The holder's side", drafts 88 and 108;
//! rows CN161 and CN174), at a real node. These are this crate's own reading of the row; the
//! reference's record of it is replayed in `tests/noterec.rs`.
//!
//! The world is CV2's e1. alpha (role 1) is the holder: the world's rule connects it
//! with bravo and with charlie, and it has its hub.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::timecase::Kc;
use judge::{Token, hybrid, hybrid_sign, two_token_reroot};
use k5control::file::Message;
use k5control::frames::Frame;
use k5control::objects::{Heartbeat, Notice, Pass};
use k5node::files;
use k5node::{Answer, FileId, Input, Lease, PeerId, Role, SessionKind};
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const ENTRY: u8 = 0x12;
const SUSPENSION: u8 = 0x15;
const PASS: u8 = 0x16;
const HEARTBEAT: u8 = 0x13;

/// No lease holds: a session, and no data on either kind of path.
const OUT: (bool, Lease) = (
    false,
    Lease {
        direct: false,
        relayed: false,
    },
);

/// Passed (control §6.4): data on direct paths, and the relayed lease still out.
const PASSED: (bool, Lease) = (
    false,
    Lease {
        direct: true,
        relayed: false,
    },
);

/// A pass for `holder`, naming `targets`, for `dur` seconds, approved by tokA and tokB.
fn pass(kc: &Kc, id: u8, holder: PeerId, targets: &[PeerId], dur: u32) -> Vec<u8> {
    pass_with(kc, id, holder, targets, dur, 1000, |_| {})
}

/// That pass with its heartbeat `issued` then, and with `change` made to it before
/// tokA and tokB approve it: every such pass is one the two tokens signed.
fn pass_with(
    kc: &Kc,
    id: u8,
    holder: PeerId,
    targets: &[PeerId],
    dur: u32,
    issued: u64,
    change: impl FnOnce(&mut Pass),
) -> Vec<u8> {
    let last = kc.world.chain.last().expect("a chain");
    let (network_id, head) = (kc.world.chain[0].body.entry_id(&P), last.body.entry_id(&P));
    let mut beat = Heartbeat {
        network_id,
        signer_gen: 1,
        issued,
        epoch: last.body.epoch,
        head,
        sig: Box::new([0; 3373]),
    };
    beat.sig = hybrid_sign(&hybrid(0x24), b"k5r heartbeat", &beat.signed_part());
    let mut targets = targets.to_vec();
    targets.sort_unstable();
    let mut pass = Pass {
        network_id,
        pass_id: [id; 8],
        epoch: 0,
        head,
        holder,
        dur,
        targets,
        heartbeat: beat,
        approvals: [(0, [0; 64]); 2],
    };
    change(&mut pass);
    let object = pass.signed_part();
    let admin = &kc.world.state.admin;
    let mut approvals: Vec<(u8, [u8; 64])> = [Token::A, Token::B]
        .iter()
        .map(|t| {
            let index = admin
                .iter()
                .position(|r| r == &t.record())
                .expect("a token");
            (index as u8, t.sign(b"k5r pass", &object))
        })
        .collect();
    approvals.sort_by_key(|(index, _)| *index);
    pass.approvals = [approvals[0], approvals[1]];
    pass.encode()
}

/// A notice against `peer` by tokens A and B, of the epoch of no re-root (0).
fn notice(kc: &Kc, peer: PeerId) -> Vec<u8> {
    let mut notice = Notice {
        network_id: kc.world.chain[0].body.entry_id(&P),
        notice_id: [0x55; 8],
        peer_id: peer,
        epoch: 0,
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

/// The file is given to the node; the words of its answer.
fn import(host: &mut Host, bytes: &[u8]) -> String {
    let before = host.answers.len();
    let messages = [Message {
        ctype: PASS,
        body: bytes.to_vec(),
    }];
    host.give(Input::Imported {
        id: 9,
        messages: &messages,
    });
    match &host.answers[before].1 {
        Answer::Done(text) => text.clone(),
        other => panic!("no answer in words: {other:?}"),
    }
}

/// The `PASS` frames the node sent since it was last looked at: to whom, and which.
fn presented(host: &mut Host) -> Vec<(PeerId, [u8; 8])> {
    std::mem::take(&mut host.sent)
        .into_iter()
        .filter(|(_, ctype, _)| *ctype == PASS)
        .map(|(to, _, body)| (to, Pass::decode(&body).expect("a pass").pass_id))
        .collect()
}

fn held(host: &Host) -> Vec<[u8; 8]> {
    host.node
        .machine()
        .expect("running")
        .own_passes()
        .into_iter()
        .map(|(id, _, _)| id)
        .collect()
}

fn on_disk(host: &Host) -> usize {
    files::read_state(&P, &host.files[&FileId::State])
        .expect("the state file reads")
        .own_passes
        .len()
}

/// The process is stopped and started again at once, as a real one is: the daemon's
/// clock is "the continuous clock in milliseconds since the process started" (`Now`),
/// so it begins at zero again, and with it the minute on which the node saves.
/// ([`Host::crash`] alone lets the host's clock run on, which puts the next save a
/// whole minute of the old clock on, not a minute after the start.)
fn restart(host: &mut Host) {
    host.ms = 0;
    host.crash();
}

/// The time of each pass on the node's disk: how much of it has run, as saved.
fn saved_time(host: &Host) -> Vec<u64> {
    files::read_state(&P, &host.files[&FileId::State])
        .expect("the state file reads")
        .own_passes
        .iter()
        .map(|own| own.ran)
        .collect()
}

#[test]
fn cn161_a_holder_presents_its_pass_to_its_targets_once_a_session_and_keeps_it_for_its_seconds() {
    let kc = world(&["HUBS 1"]);
    let (alpha, bravo, charlie) = (
        member(&kc, "alpha"),
        member(&kc, "bravo"),
        member(&kc, "charlie"),
    );
    let hub = kc.world.state.hubs[0].peer_id;
    let mut host = started(Role::Member, alpha, disk(&kc, Some((1000, 1000))));
    host.session_up(hub, 1);
    host.session_up(bravo, 2);
    host.sent.clear();
    // The pass names bravo and charlie; it has sessions with bravo and with its hub.
    let p = pass(&kc, 0x71, alpha, &[bravo, charlie], 300);
    assert!(import(&mut host, &p).contains("taken"));
    // To its target, and to no one else.
    assert_eq!(presented(&mut host), [(bravo, [0x71; 8])]);
    assert_eq!(held(&host), [[0x71; 8]]);
    assert_eq!(on_disk(&host), 1, "saved when it takes the file");
    // The same file again: it holds it already, and nothing is presented again. It is
    // step 8's refusal (the id is in its list), and counted as every refusal is.
    let said = import(&mut host, &p);
    assert!(
        said.contains("refused at step 8") && said.contains("holds that pass already"),
        "{said}"
    );
    assert!(presented(&mut host).is_empty());
    assert_eq!(host.node.counts().own_passes_refused, 1, "counted");
    // charlie's session comes up later: presented then, once.
    host.tick(100);
    host.session_up(charlie, 3);
    assert_eq!(presented(&mut host), [(charlie, [0x71; 8])]);
    // A second session with bravo: once on it, and nothing again on a session that
    // has had it.
    host.session_up(bravo, 4);
    assert_eq!(presented(&mut host), [(bravo, [0x71; 8])]);
    host.tick(10);
    assert!(
        presented(&mut host).is_empty(),
        "never twice on one session"
    );
    // A restricted session with a target carries no PASS (control §8.1's table).
    host.give(Input::SessionUp {
        peer: charlie,
        session: 5,
        kind: SessionKind::Restricted,
        roster: (0, [0; 8]),
        join: None,
    });
    assert!(
        presented(&mut host).is_empty(),
        "not on a restricted session"
    );
    // A restart: it still holds the pass, with what was saved of its time (at the
    // 60th second: 60 of the 110 that ran) and the start counted as 60 seconds from
    // that save (draft 109), and the sessions that come up are new.
    assert_eq!(saved_time(&host), [60]);
    host.crash();
    assert_eq!(held(&host), [[0x71; 8]]);
    assert_eq!(saved_time(&host), [120], "the sum is saved at the start");
    host.session_up(bravo, 2);
    assert_eq!(presented(&mut host), [(bravo, [0x71; 8])]);
    // 179 more seconds: 299 of its 300. Still held.
    host.tick(179);
    assert_eq!(held(&host), [[0x71; 8]]);
    // One more: its seconds have run. Gone, from its disk too, and a new session
    // with a target is presented nothing.
    host.tick(1);
    assert!(held(&host).is_empty());
    assert_eq!(on_disk(&host), 0, "gone from its disk");
    host.session_up(charlie, 6);
    assert!(presented(&mut host).is_empty());
    let counts = host.node.counts();
    assert_eq!(
        (counts.own_passes_taken, counts.own_passes_gone),
        (0, 1),
        "since the restart: none taken, one gone"
    );
}

#[test]
fn a_pass_in_a_file_is_taken_by_its_holder_only_and_a_re_root_drops_it() {
    let kc = world(&["HUBS 1"]);
    let (alpha, bravo, charlie) = (
        member(&kc, "alpha"),
        member(&kc, "bravo"),
        member(&kc, "charlie"),
    );
    let hub = kc.world.state.hubs[0].peer_id;
    let p = pass(&kc, 0x71, alpha, &[bravo, charlie], 3600);
    // At a target, and at a member the pass does not name: refused, nothing presented.
    for (who, me) in [("a target", bravo), ("a member it does not name", charlie)] {
        let mut host = started(Role::Member, me, disk(&kc, Some((1000, 1000))));
        host.session_up(alpha, 1);
        host.sent.clear();
        let said = import(&mut host, &p);
        assert!(
            said.contains("never from a file") && said.contains("not its holder"),
            "{who}: {said}"
        );
        assert!(presented(&mut host).is_empty(), "{who}");
        assert!(held(&host).is_empty(), "{who}");
        assert_eq!(
            host.node.counts().passes_accepted,
            0,
            "{who}: a file honours nothing"
        );
    }
    // Bytes that are no pass.
    let mut host = started(Role::Member, alpha, disk(&kc, Some((1000, 1000))));
    assert!(import(&mut host, &p[..p.len() - 1]).contains("refused before any step"));
    assert_eq!(
        host.node.counts().own_pass_files_refused,
        1,
        "counted as the file's"
    );
    // The holder takes it with no session up, and then accepts a re-root: dropped,
    // and a session with a target that comes up after is presented nothing.
    host.session_up(hub, 1);
    host.sent.clear();
    assert!(import(&mut host, &p).contains("taken"));
    assert!(
        presented(&mut host).is_empty(),
        "no session with a target is up"
    );
    let last = kc.world.chain.last().expect("a chain");
    let (reroot, _) = two_token_reroot(
        kc.world.chain[0].body.entry_id(&P),
        last.body.entry_id(&P),
        last.body.epoch + 5,
        &kc.world.state,
    );
    host.frame(hub, 1, ENTRY, &Frame::Entry(reroot).encode().1);
    assert!(
        held(&host).is_empty(),
        "a re-root drops it: {:?}",
        host.alarms
    );
    assert_eq!(on_disk(&host), 0);
    host.session_up(bravo, 2);
    assert!(presented(&mut host).is_empty());
    // After the re-root a pass of the epoch before it is refused by its holder at
    // step 6 (draft 108: "the holder judges the pass before it holds it"), and is
    // neither held nor presented.
    let said = import(&mut host, &pass(&kc, 0x7F, alpha, &[bravo], 3600));
    assert!(said.contains("refused at step 6"), "{said}");
    assert!(held(&host).is_empty());
    assert!(presented(&mut host).is_empty());
    assert_eq!(host.node.counts().own_passes_refused, 1);
    // Sixteen passes are held; a seventeenth is refused in words. At a holder that has
    // accepted no re-root: the passes carry the epoch of none.
    let mut host = started(Role::Member, alpha, disk(&kc, Some((1000, 1000))));
    host.session_up(bravo, 2);
    host.sent.clear();
    for n in 0..16u8 {
        assert!(
            import(&mut host, &pass(&kc, 0x80 + n, alpha, &[bravo], 3600)).contains("taken"),
            "pass {n}"
        );
    }
    assert_eq!(
        presented(&mut host).len(),
        16,
        "each presented once to bravo"
    );
    assert_eq!(host.node.counts().own_passes_refused, 0);
    let said = import(&mut host, &pass(&kc, 0x90, alpha, &[bravo], 3600));
    assert!(
        said.contains("refused at step 8") && said.contains("holds 16 passes"),
        "the 16 are judged with step 8: {said}"
    );
    assert_eq!(held(&host).len(), 16);
    assert!(presented(&mut host).is_empty());
    assert_eq!(
        host.node.counts().own_passes_refused,
        1,
        "the 17th file is a refusal at step 8, and counted"
    );
}

/// §10: a holder holds its pass "until `dur` seconds of its own clock have run". At a
/// node to which nothing arrives, run only when it asks to be: the pass is gone, and
/// off the disk, in that second (the file is taken 7 seconds in, so that the second is
/// on no 60-second mark of the node's).
#[test]
fn a_holders_pass_runs_out_at_a_quiet_node_in_its_own_second() {
    let kc = world(&["HUBS 1"]);
    let (alpha, bravo) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let hub = kc.world.state.hubs[0].peer_id;
    let mut host = started(Role::Member, alpha, disk(&kc, Some((1000, 1000))));
    host.session_up(hub, 1);
    host.session_up(bravo, 2);
    host.quiet(7);
    let p = pass(&kc, 0x72, alpha, &[bravo], 300);
    assert!(import(&mut host, &p).contains("taken"));
    assert_eq!(held(&host), [[0x72; 8]]);
    assert_eq!(on_disk(&host), 1);
    let end = host.ms + 400_000;
    while !held(&host).is_empty() {
        assert!(host.quiet_step(end), "the pass never ran out");
    }
    assert_eq!(host.ms, (7 + 300) * 1000);
    assert_eq!(on_disk(&host), 0, "and it is off the disk");
    assert_eq!(host.node.counts().own_passes_gone, 1);
}

/// CN174 (a), (d), (e) and (f): "The holder's own side is open while it holds the
/// pass." alpha is the holder and bravo its one target; each has started and accepted
/// no heartbeat since, so at each both leases for the other are out.
#[test]
fn cn174_a_pass_at_its_holder_opens_the_holders_side() {
    let kc = world(&["HUBS 1"]);
    let (alpha, bravo, charlie) = (
        member(&kc, "alpha"),
        member(&kc, "bravo"),
        member(&kc, "charlie"),
    );
    let mut holder = started(Role::Member, alpha, disk(&kc, Some((1000, 1000))));
    let mut target = started(Role::Member, bravo, disk(&kc, Some((1000, 1000))));
    holder.session_up(bravo, 1);
    holder.session_up(charlie, 2);
    target.session_up(alpha, 1);
    holder.sent.clear();
    assert_eq!(
        holder.admits[&bravo], OUT,
        "the holder's lease for its target is out"
    );
    assert_eq!(
        target.admits[&alpha], OUT,
        "and the target's for the holder"
    );
    // (a) The holder takes the file: Passed for the target, on direct paths, at once.
    let p = pass(&kc, 0x71, alpha, &[bravo], 3600);
    assert!(import(&mut holder, &p).contains("taken"));
    assert_eq!(
        holder.admits[&bravo], PASSED,
        "the holder's own side is open"
    );
    assert_eq!(
        holder.admits[&charlie], OUT,
        "nothing toward a machine it does not name"
    );
    // It presents the pass; the target accepts it: Passed at that end too, so data
    // moves both ways on a direct path.
    assert_eq!(presented(&mut holder), [(bravo, [0x71; 8])]);
    target.frame(alpha, 1, PASS, &p);
    assert_eq!(target.node.counts().passes_accepted, 1);
    assert_eq!(target.admits[&alpha], PASSED);
    // (d) The same file again while it is held: refused "as seen (step 8)" and
    // counted, nothing presented again.
    let said = import(&mut holder, &p);
    assert!(
        said.contains("refused at step 8") && said.contains("holds that pass already"),
        "{said}"
    );
    assert!(presented(&mut holder).is_empty());
    assert_eq!(holder.node.counts().own_passes_refused, 1);
    // (e) A restart 630 seconds in: it still holds the pass, "it starts from the 600
    // seconds it saved and counts 60 against the pass for the start, and 660 is on its
    // disk before it presents" (draft 109); its state for the target is Passed again.
    holder.tick(630);
    assert_eq!(saved_time(&holder), [600]);
    restart(&mut holder);
    assert_eq!(held(&holder), [[0x71; 8]]);
    assert_eq!(saved_time(&holder), [660]);
    assert_eq!(holder.admits[&bravo], PASSED, "a restart keeps it");
    assert_eq!(holder.admits[&charlie], OUT);
    holder.session_up(bravo, 2);
    assert_eq!(presented(&mut holder), [(bravo, [0x71; 8])]);
    // The target refuses the repeat at step 8, and its own state runs on.
    target.session_up(alpha, 2);
    target.frame(alpha, 2, PASS, &p);
    assert_eq!(
        target.node.counts().passes_accepted,
        1,
        "step 8 at the target"
    );
    assert_eq!(target.admits[&alpha], PASSED);
    // "For 2,940 seconds more": 2,939 and it is held, one more and the holder deletes
    // it, 3,570 seconds after it took the file: its state for the target is Expired
    // again.
    holder.tick(2_939);
    assert_eq!(held(&holder), [[0x71; 8]]);
    assert_eq!(holder.admits[&bravo], PASSED);
    holder.tick(1);
    assert!(held(&holder).is_empty());
    assert_eq!(
        holder.admits[&bravo], OUT,
        "the holder's side closes with the pass"
    );
    // (d) The file once more, after it is gone: refused at step 8, and the time is not
    // renewed.
    let said = import(&mut holder, &p);
    assert!(said.contains("refused at step 8"), "{said}");
    assert!(held(&holder).is_empty());
    assert!(presented(&mut holder).is_empty());
    assert_eq!(holder.admits[&bravo], OUT);
    assert_eq!(holder.node.counts().own_passes_refused, 1);
    // (f) A second pass is held, and a notice against its target comes into force at
    // the holder: `admit` is no, pass or no pass; the pass stays held and opens nothing.
    let q = pass(&kc, 0x72, alpha, &[bravo], 3600);
    assert!(import(&mut holder, &q).contains("taken"));
    assert_eq!(holder.admits[&bravo], PASSED);
    let messages = [Message {
        ctype: SUSPENSION,
        body: notice(&kc, bravo),
    }];
    holder.give(Input::Imported {
        id: 10,
        messages: &messages,
    });
    assert_eq!(
        holder.node.counts().notices_acted,
        1,
        "{:?}",
        holder.answers
    );
    assert!(
        !holder.admits.contains_key(&bravo),
        "admit is no: forgotten"
    );
    assert!(holder.forgot.contains(&bravo));
    assert_eq!(held(&holder), [[0x72; 8]], "the pass stays held");
}

/// CN174 (e), the order of a start: "Before it presents anything and before any `admit`
/// is answered, it adds 60 to the saved time of each pass, saves the sum" (§10, draft
/// 109). While the write of the sum has not landed the pass opens nothing and is
/// presented to nobody; a start whose write is lost counts from the same saved number,
/// and that pass was never used between the two.
#[test]
fn cn174_nothing_is_presented_and_no_side_is_open_before_the_starts_sum_is_on_the_disk() {
    let kc = world(&["HUBS 1"]);
    let (alpha, bravo) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut holder = started(Role::Member, alpha, disk(&kc, Some((1000, 1000))));
    holder.session_up(bravo, 1);
    let p = pass(&kc, 0x71, alpha, &[bravo], 3600);
    assert!(import(&mut holder, &p).contains("taken"));
    assert_eq!(holder.admits[&bravo], PASSED);
    holder.tick(630);
    assert_eq!(saved_time(&holder), [600]);
    // The start's writes do not land yet.
    holder.hold_writes = true;
    restart(&mut holder);
    assert_eq!(saved_time(&holder), [600], "the sum is not on the disk yet");
    assert!(
        holder
            .held
            .iter()
            .any(|(_, file, _)| *file == FileId::State),
        "the start asked for the state to be written"
    );
    assert_eq!(
        holder.admits[&bravo], OUT,
        "no side is open before the save"
    );
    holder.session_up(bravo, 2);
    assert!(
        presented(&mut holder).is_empty(),
        "nothing is presented before the save"
    );
    holder.tick(5);
    assert_eq!(holder.admits[&bravo], OUT);
    assert!(presented(&mut holder).is_empty());
    // Stopped again before the write landed: the write is lost, and the next start
    // counts from the same 600.
    restart(&mut holder);
    assert_eq!(saved_time(&holder), [600]);
    assert_eq!(holder.admits[&bravo], OUT);
    holder.session_up(bravo, 3);
    assert!(presented(&mut holder).is_empty());
    // The write lands: 660 is on the disk, and only now is the side open and the pass
    // presented.
    holder.land();
    assert_eq!(saved_time(&holder), [660]);
    assert_eq!(holder.admits[&bravo], PASSED, "open once the sum is saved");
    assert_eq!(presented(&mut holder), [(bravo, [0x71; 8])]);
    holder.hold_writes = false;
    // And it is held for what is left: 2,940 seconds from the start.
    holder.tick(2_939);
    assert_eq!(holder.admits[&bravo], PASSED);
    holder.tick(1);
    assert_eq!(
        holder.admits[&bravo], OUT,
        "the holder's side closes with the pass"
    );
    assert_eq!(on_disk(&holder), 0);
}

/// CN175 (a): "a holder in a crash loop". Ten restarts 30 seconds apart: "each start
/// adds 60 seconds to the pass's saved time and saves the sum before anything else; no
/// other save falls in a run of 30 seconds, so the saved time is 60 after the first
/// start, 120 after the second, and 600 after the tenth, 300 seconds after H took the
/// file". Left running, it deletes the pass 3,000 seconds after the tenth start.
#[test]
fn cn175_a_crash_loop_uses_a_pass_up_and_never_stretches_it() {
    let kc = world(&["HUBS 1"]);
    let (alpha, bravo) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut holder = started(Role::Member, alpha, disk(&kc, Some((1000, 1000))));
    holder.session_up(bravo, 1);
    let p = pass(&kc, 0x71, alpha, &[bravo], 3600);
    assert!(import(&mut holder, &p).contains("taken"));
    assert_eq!(presented(&mut holder), [(bravo, [0x71; 8])]);
    assert_eq!(saved_time(&holder), [0]);
    // The seconds H has run since it took the file.
    let mut ran = 0_u64;
    for start in 1..=10_u64 {
        holder.tick(30);
        ran += 30;
        assert_eq!(
            saved_time(&holder),
            [60 * (start - 1)],
            "no other save falls in a run of 30 seconds"
        );
        restart(&mut holder);
        assert_eq!(saved_time(&holder), [60 * start], "after start {start}");
        assert_eq!(held(&holder), [[0x71; 8]], "after start {start}");
        assert_eq!(holder.admits[&bravo], PASSED, "after start {start}");
        holder.session_up(bravo, 1 + u32::try_from(start).expect("ten"));
        assert_eq!(
            presented(&mut holder),
            [(bravo, [0x71; 8])],
            "after start {start}"
        );
    }
    assert_eq!(ran, 300, "300 seconds after it took the file");
    // 600 of its 3,600 are counted: 2,999 more and it is held, one more and it is gone.
    holder.tick(2_999);
    assert_eq!(held(&holder), [[0x71; 8]]);
    assert_eq!(holder.admits[&bravo], PASSED);
    holder.tick(1);
    ran += 3_000;
    assert!(held(&holder).is_empty());
    assert_eq!(holder.admits[&bravo], OUT);
    assert_eq!(on_disk(&holder), 0);
    assert_eq!(
        ran, 3_300,
        "3,300 seconds after it took the file, and in no case later than 3,600"
    );
}

/// CN175 (b): the same with a pass of `dur` = 600. "The saved time is 540 after the
/// ninth start; the tenth start makes it 600: H deletes the pass at that start, before
/// it presents anything. Its state for T is Expired, the new session is presented
/// nothing, and the pass is gone from its disk."
#[test]
fn cn175_a_start_that_uses_a_pass_up_deletes_it_before_anything_is_presented() {
    let kc = world(&["HUBS 1"]);
    let (alpha, bravo) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut holder = started(Role::Member, alpha, disk(&kc, Some((1000, 1000))));
    holder.session_up(bravo, 1);
    let p = pass(&kc, 0x71, alpha, &[bravo], 600);
    assert!(import(&mut holder, &p).contains("taken"));
    assert_eq!(presented(&mut holder), [(bravo, [0x71; 8])]);
    for start in 1..=9_u64 {
        holder.tick(30);
        restart(&mut holder);
        assert_eq!(saved_time(&holder), [60 * start], "after start {start}");
        assert_eq!(held(&holder), [[0x71; 8]], "after start {start}");
        assert_eq!(holder.admits[&bravo], PASSED, "after start {start}");
    }
    assert_eq!(saved_time(&holder), [540]);
    // The tenth start, with its writes held: the pass is gone before any write lands.
    holder.tick(30);
    holder.hold_writes = true;
    restart(&mut holder);
    assert!(held(&holder).is_empty(), "deleted at that start");
    assert_eq!(holder.admits[&bravo], OUT, "its state for T is Expired");
    holder.session_up(bravo, 11);
    assert!(
        presented(&mut holder).is_empty(),
        "the new session is presented nothing"
    );
    holder.land();
    holder.hold_writes = false;
    assert_eq!(on_disk(&holder), 0, "gone from its disk");
    assert!(held(&holder).is_empty());
    assert_eq!(holder.admits[&bravo], OUT);
    assert!(presented(&mut holder).is_empty());
    assert_eq!(
        holder.node.counts().own_passes_gone,
        1,
        "since the restart: one gone"
    );
    // The file again: refused as seen (step 8); a pass that is still needed is made
    // again.
    let said = import(&mut holder, &p);
    assert!(said.contains("refused at step 8"), "{said}");
}

/// CN174 (b) and (c): "A pass it refuses is neither held nor presented, the refusal is
/// counted", and no id is saved for it.
#[test]
fn cn174_a_pass_its_holder_refuses_is_neither_held_nor_presented() {
    let kc = world(&["HUBS 1"]);
    let (alpha, bravo, charlie) = (
        member(&kc, "alpha"),
        member(&kc, "bravo"),
        member(&kc, "charlie"),
    );
    // Its `top` is 700,000: a heartbeat issued at 95,200 is 604,800 below it.
    let mut host = started(Role::Member, alpha, disk(&kc, Some((700_000, 700_000))));
    host.session_up(bravo, 1);
    host.sent.clear();
    let good = |id: u8| pass_with(&kc, id, alpha, &[bravo], 3600, 699_000, |_| {});
    // One approval: the second signature is not that token's.
    let mut one_approval = good(0x61);
    let last = one_approval.len() - 1;
    one_approval[last] ^= 1;
    // Two approvals by one token: its form says two different ones, ascending.
    let mut one_token = Pass::decode(&good(0x62)).expect("a pass");
    one_token.approvals[1] = one_token.approvals[0];
    let refused = [
        ("one approval", one_approval, "refused at step 3"),
        (
            "two approvals by one token",
            one_token.encode(),
            "refused before any step",
        ),
        (
            "a head not on its chain",
            pass_with(&kc, 0x63, alpha, &[bravo], 3600, 699_000, |p| {
                p.head = [0x99; 32];
            }),
            "refused at step 2",
        ),
        (
            "an epoch that is not its last re-root's",
            pass_with(&kc, 0x64, alpha, &[bravo], 3600, 699_000, |p| p.epoch = 7),
            "refused at step 6",
        ),
        (
            "targets out of order",
            pass_with(&kc, 0x65, alpha, &[bravo, charlie], 3600, 699_000, |p| {
                p.targets.reverse();
            }),
            "refused before any step",
        ),
        (
            "an old pass: its heartbeat 604,801 below top",
            pass_with(&kc, 0x66, alpha, &[bravo], 3600, 95_199, |_| {}),
            "refused at step 7",
        ),
    ];
    // Counted: by the step that refused the file, or as the file's where it is not a
    // pass that decodes.
    let (mut counted, mut files) = (0, 0);
    for (what, bytes, words) in &refused {
        let said = import(&mut host, bytes);
        assert!(said.contains(words), "{what}: {said}");
        if words.starts_with("refused at step") {
            counted += 1;
        } else {
            files += 1;
        }
        assert_eq!(
            host.node.counts().own_pass_files_refused,
            files,
            "{what}: the files that do not decode"
        );
        assert!(held(&host).is_empty(), "{what}: held");
        assert_eq!(on_disk(&host), 0, "{what}: on its disk");
        assert!(presented(&mut host).is_empty(), "{what}: presented");
        assert_eq!(host.admits[&bravo], OUT, "{what}: its state stays Expired");
        assert_eq!(host.node.counts().own_passes_refused, counted, "{what}");
        assert_eq!(host.node.counts().own_passes_taken, 0, "{what}");
    }
    assert_eq!(counted, 4, "the four that a step refused");
    // No id was saved for a refused pass: each id, on a pass that is good, is taken.
    // The first of them is the old pass's other side: 604,800 below top.
    let at_the_edge = pass_with(&kc, 0x66, alpha, &[bravo], 3600, 95_200, |_| {});
    assert!(import(&mut host, &at_the_edge).contains("taken"));
    assert_eq!(host.admits[&bravo], PASSED);
    assert_eq!(presented(&mut host), [(bravo, [0x66; 8])]);
    for id in [0x61, 0x63, 0x64] {
        let said = import(&mut host, &good(id));
        assert!(said.contains("taken"), "{id:#x}: {said}");
    }
    assert_eq!(held(&host).len(), 4);
    // Step 4, read for itself: "no notice against it is in force". A holder that holds
    // the notice against itself refuses a pass that is good in every other way.
    let mut suspended = started(Role::Member, alpha, disk(&kc, Some((700_000, 700_000))));
    let messages = [Message {
        ctype: SUSPENSION,
        body: notice(&kc, alpha),
    }];
    suspended.give(Input::Imported {
        id: 11,
        messages: &messages,
    });
    assert_eq!(
        suspended.node.counts().notices_acted,
        1,
        "{:?}",
        suspended.answers
    );
    let said = import(&mut suspended, &good(0x67));
    assert!(said.contains("refused at step 4"), "{said}");
    assert!(held(&suspended).is_empty());
    assert_eq!(suspended.node.counts().own_passes_refused, 1);
}

/// §6.3 rule 4 (draft 108; CN173) at a node: charlie is of role 4, whose lease is 900
/// seconds, and alpha and bravo of roles 1 and 2. Each end of a pair says the same of
/// the other at the same second.
#[test]
fn cn173_a_node_of_the_shorter_role_loses_its_direct_lease_when_its_peer_does() {
    let kc = world(&["HUBS 1", "HB h2000 s1 2000 0 on"]);
    let (alpha, bravo, charlie) = (
        member(&kc, "alpha"),
        member(&kc, "bravo"),
        member(&kc, "charlie"),
    );
    let hub = kc.hubs["ha"];
    let fresh = (
        false,
        Lease {
            direct: true,
            relayed: true,
        },
    );
    let direct_out = (
        false,
        Lease {
            direct: false,
            relayed: true,
        },
    );
    // Each machine accepts the same heartbeat from its hub, issued above what it had
    // saved: `est` = `top` = 2000 at each, and the two clocks agree from there.
    let mut hosts: Vec<Host> = [charlie, alpha]
        .iter()
        .map(|me| {
            let mut host = started(Role::Member, *me, disk(&kc, Some((1000, 1000))));
            host.session_up(hub, 10);
            host.frame(hub, 10, HEARTBEAT, &kc.objects["h2000"].0);
            assert_eq!(
                host.node.time(),
                (Some(2000), Some(2000)),
                "{:?}",
                host.alarms
            );
            host
        })
        .collect();
    let (short, long) = (0, 1);
    assert_eq!(
        hosts[short].admits[&alpha], fresh,
        "{:?}",
        hosts[short].alarms
    );
    assert_eq!(hosts[long].admits[&charlie], fresh);
    assert_eq!(hosts[long].admits[&bravo], fresh);
    for host in &mut hosts {
        host.tick(900);
    }
    assert_eq!(hosts[short].admits[&alpha], fresh, "at 900");
    assert_eq!(hosts[long].admits[&charlie], fresh, "at 900");
    for host in &mut hosts {
        host.tick(1);
    }
    assert_eq!(
        hosts[short].admits[&alpha], direct_out,
        "at 901 charlie's lease for alpha is out, though alpha's role has 86,400"
    );
    assert_eq!(
        hosts[long].admits[&charlie], direct_out,
        "exactly as alpha's for it"
    );
    assert_eq!(
        hosts[long].admits[&bravo], fresh,
        "two of the longer roles: to 86,400"
    );
    assert_eq!(
        hosts[short].admits[&hub], fresh,
        "a hub's session is never leased"
    );
}
