//! Slice 4: a hub's duties (control §6.1's push, §5.2's `TIME`).
//!
//! No node-level record of the reference stands behind these yet (it will record a
//! hub's push): each case is this crate's own reading of the spec.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::Token;
use judge::json::{self, Json};
use judge::timecase::Kc;
use k5control::frames::Frame;
use k5control::objects::Notice;
use k5node::{Answer, Command, Input, PeerId, Role};
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const HEARTBEAT: u8 = 0x13;
const SUSPENSION: u8 = 0x15;
const TIME: u8 = 0x1F;
const SUBMIT: u8 = 0x17;
const SUBMIT_RESULT: u8 = 0x18;
const INVITE_SIGN: u8 = 0x29;
const INVITE_SIGNED: u8 = 0x2A;

const H1000: &str = "HB h1000 s1 1000 0 on";
const H1200: &str = "HB h1200 s1 1200 0 on";

fn hub(kc: &Kc, time: Option<(u64, u64)>) -> Host {
    hub_named(kc, "ha", time)
}

fn hub_named(kc: &Kc, name: &str, time: Option<(u64, u64)>) -> Host {
    let host = started(Role::Hub, kc.hubs[name], disk(kc, time));
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host
}

/// The member whose role is signer, in the state the hub holds.
fn signer_of(host: &Host) -> PeerId {
    host.node
        .machine()
        .expect("a running node")
        .log()
        .state()
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("a member whose role is signer")
        .peer_id
}

fn beats_to(host: &Host, peer: PeerId) -> Vec<Vec<u8>> {
    host.sent
        .iter()
        .filter(|(to, ctype, _)| *to == peer && *ctype == HEARTBEAT)
        .map(|(_, _, body)| body.clone())
        .collect()
}

#[test]
fn a_hub_pushes_each_new_heartbeat_to_every_peer_at_once_and_not_across_the_door() {
    // Control §6.1: "hubs push each new one to every peer".
    let kc = world(&["HUBS 3", H1000, H1200]);
    let mut host = hub(&kc, Some((1000, 1000)));
    let (alpha, bravo, charlie, hb) = (
        member(&kc, "alpha"),
        member(&kc, "bravo"),
        member(&kc, "charlie"),
        kc.hubs["hb"],
    );
    for (peer, session) in [(alpha, 1), (bravo, 2), (charlie, 3), (hb, 4)] {
        host.session_up(peer, session);
    }
    // charlie is suspended: at this hub it keeps one door, and no heartbeat crosses it.
    let mut notice = Notice {
        network_id: kc.world.chain[0].body.entry_id(&P),
        notice_id: [7; 8],
        peer_id: charlie,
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
    host.frame(hb, 4, SUSPENSION, &notice.encode());
    assert_eq!(host.admits.get(&charlie).map(|a| a.0), Some(true));
    host.sent.clear();
    // A new heartbeat arrives from the other hub, and the disk is slow.
    host.hold_writes = true;
    let new = kc.objects["h1200"].0.clone();
    host.frame(hb, 4, HEARTBEAT, &new);
    assert_eq!(host.node.counts().heartbeats_accepted, 1);
    assert!(!host.held.is_empty(), "the top write has not landed");
    // Pushed in that same call: to every peer, the one it came from too, and not
    // across the door.
    assert_eq!(beats_to(&host, alpha), std::slice::from_ref(&new));
    assert_eq!(beats_to(&host, bravo), std::slice::from_ref(&new));
    assert_eq!(beats_to(&host, hb), std::slice::from_ref(&new));
    assert!(beats_to(&host, charlie).is_empty());
    // The same one again, from a member: it is not new, and nothing is pushed.
    host.sent.clear();
    host.frame(alpha, 1, HEARTBEAT, &new);
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().heartbeats_accepted, 1);
}

#[test]
fn a_hub_that_learns_a_heartbeat_from_a_restarted_member_hands_it_back_and_the_member_re_arms() {
    // Control §6.1 "to every peer" and §6.3 rule 7. Two hubs; the signer is silent.
    // The member restarted holding the newest heartbeat; `hb` never held it. `ha` hands
    // the member its copy: one hub of two. The member hands `hb` what it saved; it is
    // `hb`'s newest now, and `hb` gives it back on that session: both hubs, re-armed.
    let kc = world(&["HUBS 2", H1000]);
    let (alpha, ha, hb) = (member(&kc, "alpha"), kc.hubs["ha"], kc.hubs["hb"]);
    let beat = disk_heartbeat(&kc, 1000);
    let mut m = started(Role::Member, alpha, disk(&kc, Some((1000, 1000))));
    let mut hub_b = hub_named(&kc, "hb", None);
    m.session_up(ha, 1);
    m.frame(ha, 1, HEARTBEAT, &beat);
    assert_eq!(m.node.counts().rearms, 0, "one hub of two");
    // The session with hb comes up at both ends: hb has nothing to hand; the member
    // hands what it saved.
    m.sent.clear();
    hub_b.session_up(alpha, 1);
    assert!(beats_to(&hub_b, alpha).is_empty(), "hb holds no heartbeat");
    m.session_up(hb, 2);
    assert_eq!(beats_to(&m, hb), std::slice::from_ref(&beat));
    hub_b.frame(alpha, 1, HEARTBEAT, &beat);
    assert_eq!(hub_b.node.counts().heartbeats_accepted, 1);
    // hb hands it back to the member it came from.
    assert_eq!(beats_to(&hub_b, alpha), std::slice::from_ref(&beat));
    m.frame(hb, 2, HEARTBEAT, &beat);
    assert_eq!(m.node.counts().rearms, 1);
    assert_eq!(m.node.counts().heartbeats_accepted, 0);
    // A hub whose `top` is not below the heartbeat's refuses the member's as not newer
    // and hands nothing back (so CN136's hub that lost its record still hands nothing).
    let mut ahead = hub_named(&kc, "hb", Some((1000, 1000)));
    ahead.session_up(alpha, 1);
    ahead.sent.clear();
    ahead.frame(alpha, 1, HEARTBEAT, &beat);
    assert!(ahead.sent.is_empty());
    assert_eq!(ahead.node.counts().heartbeats_accepted, 0);
}

#[test]
fn a_machine_that_is_no_hub_pushes_nothing_and_hands_its_newest_to_each_new_session() {
    // Control §6.1: "peers pass the newest one they hold to each new session". A
    // member's peers get every heartbeat from their hubs: it does not push.
    let kc = world(&["HUBS 3", H1000, H1200]);
    let (bravo, charlie, ha) = (member(&kc, "bravo"), member(&kc, "charlie"), kc.hubs["ha"]);
    let mut host = started(
        Role::Member,
        member(&kc, "alpha"),
        disk(&kc, Some((1000, 1000))),
    );
    host.session_up(ha, 1);
    host.session_up(bravo, 2);
    host.sent.clear();
    let new = kc.objects["h1200"].0.clone();
    host.frame(ha, 1, HEARTBEAT, &new);
    assert_eq!(host.node.counts().heartbeats_accepted, 1);
    assert!(
        beats_to(&host, bravo).is_empty(),
        "not pushed to a session it already has"
    );
    assert!(beats_to(&host, ha).is_empty());
    // A new session is handed the newest one it holds.
    host.session_up(charlie, 3);
    assert_eq!(beats_to(&host, charlie), std::slice::from_ref(&new));
}

#[test]
fn a_hub_answers_the_signers_time_ask_with_its_newest_heartbeat_and_its_est() {
    // Control §5.2: "Each hub answers with a `TIME` report: the heartbeat with the
    // highest `issued` the hub holds, and the hub's own `est`".
    let kc = world(&["HUBS 3", H1000, H1200]);
    let mut host = hub(&kc, Some((1000, 1040)));
    let signer = signer_of(&host);
    let alpha = member(&kc, "alpha");
    host.session_up(signer, 1);
    host.session_up(alpha, 2);
    host.sent.clear();
    let (_, ask) = Frame::TimeAsk.encode();
    host.frame(signer, 1, TIME, &ask);
    assert_eq!(host.sent.len(), 1);
    let (to, ctype, body) = &host.sent[0];
    assert_eq!((*to, *ctype), (signer, TIME));
    let held = disk_heartbeat(&kc, 1000);
    assert_eq!(
        Frame::decode(TIME, body),
        Ok(Frame::TimeReport {
            heartbeat: held,
            est: 1040
        })
    );
    assert_eq!(host.node.counts().time_reports, 1);
    // After a newer heartbeat it reports that one.
    host.frame(alpha, 2, HEARTBEAT, &kc.objects["h1200"].0);
    host.sent.clear();
    host.frame(signer, 1, TIME, &ask);
    assert!(matches!(
        Frame::decode(TIME, &host.sent[0].2),
        Ok(Frame::TimeReport { heartbeat, est }) if heartbeat == kc.objects["h1200"].0 && est >= 1200
    ));
    // An ask from a member that is not the signer's machine, a report sent to a hub,
    // and a body that is neither: each dropped and counted, nothing sent.
    host.sent.clear();
    host.frame(alpha, 2, TIME, &ask);
    let (_, report) = Frame::TimeReport {
        heartbeat: kc.objects["h1200"].0.clone(),
        est: 9,
    }
    .encode();
    host.frame(signer, 1, TIME, &report);
    assert_eq!(host.node.counts().time_dropped, 2);
    let malformed = host.node.counts().malformed;
    host.frame(signer, 1, TIME, &[7]);
    assert_eq!(host.node.counts().malformed, malformed + 1);
    assert!(host.sent.is_empty());
    // A hub that holds no heartbeat does not answer: a report carries one.
    let mut bare = hub(&kc, None);
    bare.session_up(signer, 1);
    bare.sent.clear();
    bare.frame(signer, 1, TIME, &ask);
    assert!(bare.sent.is_empty());
    assert_eq!(bare.node.counts().time_dropped, 1);
    // A machine that is no hub does not answer either.
    let mut alpha_host = started(Role::Member, alpha, disk(&kc, Some((1000, 1040))));
    alpha_host.session_up(kc.hubs["ha"], 1);
    alpha_host.sent.clear();
    alpha_host.frame(kc.hubs["ha"], 1, TIME, &ask);
    assert!(alpha_host.sent.is_empty());
}

/// The heartbeat `sim::setup::disk` saves with a `top` of `issued` (by `s1`).
fn disk_heartbeat(kc: &Kc, issued: u64) -> Vec<u8> {
    let hubs = format!("HUBS {}", kc.hubs.len().max(1));
    let held = world(&[&hubs, &format!("HB held s1 {issued} 0 on")]);
    held.objects["held"].0.clone()
}

// --------------------------------------------------------------------------------
// 4b: toward the signer and back (control §8.1, draft 62; rows CN141 to CN144)
// --------------------------------------------------------------------------------

/// A body the hub can read (the world's last entry, signed), and its `entry_id`.
fn submission(kc: &Kc) -> (Vec<u8>, [u8; 32]) {
    let entry = kc.world.chain.last().expect("a chain");
    (entry.encode(), entry.body.entry_id(&P))
}

fn result(entry_id: [u8; 32], code: u8) -> Vec<u8> {
    Frame::SubmitResult { entry_id, code }.encode().1
}

/// An `INVITE_SIGN` body with this `invite_id` (its other bytes are nothing: a hub
/// judges none of them), and the `INVITE_SIGNED` that refuses it.
fn invite(invite_id: [u8; 8]) -> (Vec<u8>, Vec<u8>) {
    let mut body = vec![0u8; 234];
    body[34..42].copy_from_slice(&invite_id);
    let (_, signed) = Frame::InviteSigned {
        invite_id,
        code: 1,
        invite: None,
    }
    .encode();
    (body, signed)
}

/// A hub with a session with alpha (1), bravo (2), charlie (3) and, if asked, the
/// signer's machine (4). Returns it with those four ids.
fn carrying_hub(kc: &Kc, with_signer: bool) -> (Host, [PeerId; 4]) {
    let mut host = hub(kc, Some((1000, 1000)));
    let ids = [
        member(kc, "alpha"),
        member(kc, "bravo"),
        member(kc, "charlie"),
        signer_of(&host),
    ];
    for (n, peer) in ids.iter().enumerate() {
        if n < 3 || with_signer {
            host.session_up(*peer, n as u32 + 1);
        }
    }
    host.sent.clear();
    (host, ids)
}

/// `secs` seconds pass on a running daemon; what it sent meanwhile is put aside.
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
    host.sent.clear();
}

#[test]
fn cn141_a_result_comes_back_to_the_member_that_asked_and_to_no_other() {
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, [alpha, _, _, signer]) = carrying_hub(&kc, true);
    let (body, id) = submission(&kc);
    // A member's SUBMIT is passed to the signer's machine, and to nobody else.
    host.frame(alpha, 1, SUBMIT, &body);
    assert_eq!(host.sent, [(signer, SUBMIT, body.clone())]);
    host.sent.clear();
    // The signer's result goes to that member alone.
    host.frame(signer, 4, SUBMIT_RESULT, &result(id, 0));
    assert_eq!(host.sent, [(alpha, SUBMIT_RESULT, result(id, 0))]);
    host.sent.clear();
    // The same for an invite to co-sign, matched by its invite_id.
    let (ask, signed) = invite([5; 8]);
    host.frame(alpha, 1, INVITE_SIGN, &ask);
    assert_eq!(host.sent, [(signer, INVITE_SIGN, ask.clone())]);
    host.sent.clear();
    host.frame(signer, 4, INVITE_SIGNED, &signed);
    assert_eq!(host.sent, [(alpha, INVITE_SIGNED, signed)]);
    host.sent.clear();
    // A result 61 seconds after its request: dropped and counted.
    host.frame(alpha, 1, SUBMIT, &body);
    pass(&mut host, 61);
    let dropped = host.node.counts().results_dropped;
    host.frame(signer, 4, SUBMIT_RESULT, &result(id, 0));
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().results_dropped, dropped + 1);
    // A resend renews the 60 seconds: 59 after the resend the result still finds it.
    host.frame(alpha, 1, SUBMIT, &body);
    pass(&mut host, 30);
    host.frame(alpha, 1, SUBMIT, &body);
    pass(&mut host, 59);
    host.frame(signer, 4, SUBMIT_RESULT, &result(id, 0));
    assert_eq!(host.sent, [(alpha, SUBMIT_RESULT, result(id, 0))]);
    host.sent.clear();
    // 65 requests with different ids inside 60 seconds: the first pair is forgotten and
    // counted; its result is dropped, and the second's still comes back.
    let invites: Vec<(Vec<u8>, Vec<u8>)> = (1..=65u8).map(|n| invite([n; 8])).collect();
    for (ask, _) in &invites {
        host.frame(alpha, 1, INVITE_SIGN, ask);
    }
    assert_eq!(host.node.counts().pairs_forgotten, 1);
    host.sent.clear();
    host.frame(signer, 4, INVITE_SIGNED, &invites[0].1);
    assert!(host.sent.is_empty());
    host.frame(signer, 4, INVITE_SIGNED, &invites[1].1);
    assert_eq!(host.sent, [(alpha, INVITE_SIGNED, invites[1].1.clone())]);
}

#[test]
fn cn142_two_members_that_send_one_body_both_get_its_result() {
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, [alpha, bravo, charlie, signer]) = carrying_hub(&kc, true);
    let (body, id) = submission(&kc);
    host.frame(alpha, 1, SUBMIT, &body);
    host.frame(bravo, 2, SUBMIT, &body);
    host.sent.clear();
    host.frame(signer, 4, SUBMIT_RESULT, &result(id, 0));
    let to: Vec<PeerId> = host.sent.iter().map(|(peer, _, _)| *peer).collect();
    assert_eq!(to, [alpha, bravo]);
    assert!(!to.contains(&charlie));
    // A second result for that id finds no pair.
    host.sent.clear();
    let dropped = host.node.counts().results_dropped;
    host.frame(signer, 4, SUBMIT_RESULT, &result(id, 0));
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().results_dropped, dropped + 1);
}

#[test]
fn cn143_a_result_nobody_asked_for_and_one_from_a_peer_that_is_not_the_signer() {
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, [alpha, bravo, _, signer]) = carrying_hub(&kc, true);
    let (body, id) = submission(&kc);
    // Ids the hub never passed on: dropped, sent to no session.
    host.frame(signer, 4, SUBMIT_RESULT, &result([9; 32], 0));
    host.frame(signer, 4, INVITE_SIGNED, &invite([9; 8]).1);
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().results_dropped, 2);
    // A pending id, and a member that is not the signer's machine sends a false
    // refusal for it: dropped and counted, sent on to nobody, and the pair stays.
    host.frame(alpha, 1, SUBMIT, &body);
    host.sent.clear();
    host.frame(bravo, 2, SUBMIT_RESULT, &result(id, 7));
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().results_dropped, 3);
    // The signer's own result that follows reaches the sender.
    host.frame(signer, 4, SUBMIT_RESULT, &result(id, 0));
    assert_eq!(host.sent, [(alpha, SUBMIT_RESULT, result(id, 0))]);
}

#[test]
fn cn144_a_request_a_hub_cannot_pass_on_is_dropped_and_the_resend_goes_through() {
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, [alpha, _, _, signer]) = carrying_hub(&kc, false);
    let (body, id) = submission(&kc);
    // No session with the signer's machine: dropped and counted, nothing remembered.
    host.frame(alpha, 1, SUBMIT, &body);
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().requests_dropped, 1);
    // The session comes back; a result now would find no pair.
    host.session_up(signer, 4);
    host.sent.clear();
    host.frame(signer, 4, SUBMIT_RESULT, &result(id, 0));
    assert!(host.sent.is_empty());
    // The member's resend is passed on, and its result returns to the member.
    host.frame(alpha, 1, SUBMIT, &body);
    assert_eq!(host.sent, [(signer, SUBMIT, body.clone())]);
    host.sent.clear();
    host.frame(signer, 4, SUBMIT_RESULT, &result(id, 0));
    assert_eq!(host.sent, [(alpha, SUBMIT_RESULT, result(id, 0))]);
}

#[test]
fn a_machine_that_is_no_hub_passes_a_request_to_its_hubs_and_the_result_back() {
    // Control §8.1, draft 62: "a machine that is no hub, to the hubs it has a session
    // with", and it takes a result "only from a hub".
    let kc = world(&["HUBS 3", H1000]);
    let (bravo, charlie, ha, hb) = (
        member(&kc, "bravo"),
        member(&kc, "charlie"),
        kc.hubs["ha"],
        kc.hubs["hb"],
    );
    let mut host = started(
        Role::Member,
        member(&kc, "alpha"),
        disk(&kc, Some((1000, 1000))),
    );
    for (peer, session) in [(ha, 1), (hb, 2), (bravo, 3), (charlie, 4)] {
        host.session_up(peer, session);
    }
    host.sent.clear();
    let (body, id) = submission(&kc);
    // From a peer: to both hubs, and not to the other member.
    host.frame(bravo, 3, SUBMIT, &body);
    assert_eq!(
        host.sent,
        [(ha, SUBMIT, body.clone()), (hb, SUBMIT, body.clone())]
    );
    host.sent.clear();
    // A result from a member that is no hub: dropped, the pair stays.
    host.frame(charlie, 4, SUBMIT_RESULT, &result(id, 7));
    assert!(host.sent.is_empty());
    // From a hub: back to the peer that asked, alone. The other hub's copy of the same
    // result finds no pair.
    host.frame(ha, 1, SUBMIT_RESULT, &result(id, 0));
    assert_eq!(host.sent, [(bravo, SUBMIT_RESULT, result(id, 0))]);
    host.sent.clear();
    host.frame(hb, 2, SUBMIT_RESULT, &result(id, 0));
    assert!(host.sent.is_empty());
    // The operator's own request: sent to the hubs, and its result is in the status.
    host.give(Input::Command {
        id: 1,
        cmd: Command::Publish {
            ctype: SUBMIT,
            body: &body,
        },
    });
    assert!(matches!(&host.answers[..], [(1, Answer::Done(_))]));
    assert_eq!(
        host.sent,
        [(ha, SUBMIT, body.clone()), (hb, SUBMIT, body.clone())]
    );
    host.sent.clear();
    host.frame(hb, 2, SUBMIT_RESULT, &result(id, 4));
    assert!(host.sent.is_empty(), "the result is this machine's own");
    host.answers.clear();
    host.give(Input::Command {
        id: 2,
        cmd: Command::Status,
    });
    assert!(matches!(
        &host.answers[..],
        [(2, Answer::Done(text))] if text.contains("SUBMIT_RESULT code 4")
    ));
    // With no session with any hub, the operator is told so, and nothing is kept.
    let mut alone = started(
        Role::Member,
        member(&kc, "alpha"),
        disk(&kc, Some((1000, 1000))),
    );
    alone.give(Input::Command {
        id: 3,
        cmd: Command::Publish {
            ctype: SUBMIT,
            body: &body,
        },
    });
    assert!(matches!(&alone.answers[..], [(3, Answer::Refused(_))]));
    assert_eq!(alone.node.counts().requests_dropped, 1);
}

#[test]
fn a_result_with_a_code_the_table_does_not_list_is_a_refusal_passed_on_and_counted() {
    // Control draft 67, §8.1: such a code is not a malformed frame. The member that
    // asked is told no, with the code as it came.
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, [alpha, _, _, signer]) = carrying_hub(&kc, true);
    let (body, id) = submission(&kc);
    for (n, code) in [5u8, 6, 11, 255].into_iter().enumerate() {
        host.frame(alpha, 1, SUBMIT, &body);
        host.sent.clear();
        let before = host.node.counts();
        host.frame(signer, 4, SUBMIT_RESULT, &result(id, code));
        assert_eq!(host.sent, [(alpha, SUBMIT_RESULT, result(id, code))]);
        host.sent.clear();
        let after = host.node.counts();
        assert_eq!(after.malformed, before.malformed, "code {code}");
        assert_eq!(after.results_passed, before.results_passed + 1);
        assert_eq!(after.result_codes_unlisted, n as u64 + 1);
    }
    // A listed code is not counted so: 3, and 10 (the log is forked, §8.1).
    for code in [3u8, 10] {
        host.frame(alpha, 1, SUBMIT, &body);
        host.sent.clear();
        host.frame(signer, 4, SUBMIT_RESULT, &result(id, code));
        assert_eq!(host.sent, [(alpha, SUBMIT_RESULT, result(id, code))]);
        assert_eq!(host.node.counts().result_codes_unlisted, 4, "code {code}");
    }
    // One from a peer that is not the signer's machine is dropped as before, and not
    // counted as an unlisted code.
    host.frame(alpha, 1, SUBMIT, &body);
    host.sent.clear();
    host.frame(alpha, 1, SUBMIT_RESULT, &result(id, 200));
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().result_codes_unlisted, 4);
}

/// Control §8 (draft 97): a `SUBMIT` of this machine's own is sent again by it 1, 2 and
/// 4 seconds one after the other while no `SUBMIT_RESULT` has come, to each hub, and
/// then let go; a result from one hub ends it for both; and a request it only PASSES ON
/// for a peer is never sent again by it ("the sender's own retry carries it").
#[test]
fn a_request_of_its_own_is_sent_again_and_one_it_passes_on_is_not() {
    let kc = world(&["HUBS 3", H1000]);
    let (bravo, ha, hb) = (member(&kc, "bravo"), kc.hubs["ha"], kc.hubs["hb"]);
    let begin = || {
        let mut host = started(
            Role::Member,
            member(&kc, "alpha"),
            disk(&kc, Some((1000, 1000))),
        );
        for (peer, session) in [(ha, 1), (hb, 2), (bravo, 3)] {
            host.session_up(peer, session);
        }
        host.sent.clear();
        host
    };
    let (body, id) = submission(&kc);
    let both = [(ha, SUBMIT, body.clone()), (hb, SUBMIT, body.clone())];
    let publish = |host: &mut Host| {
        host.give(Input::Command {
            id: 1,
            cmd: Command::Publish {
                ctype: SUBMIT,
                body: &body,
            },
        });
        assert_eq!(host.sent, both, "sent to both hubs");
        host.sent.clear();
    };
    // Nothing answers: again at 1, 3 and 7 seconds, and then no more.
    let mut host = begin();
    publish(&mut host);
    for (second, again) in [
        (1, true),
        (2, false),
        (3, true),
        (4, false),
        (5, false),
        (6, false),
        (7, true),
        (8, false),
    ] {
        host.tick(1);
        if again {
            assert_eq!(host.sent, both, "again {second} s after it was sent");
        } else {
            assert!(host.sent.is_empty(), "nothing at {second} s");
        }
        host.sent.clear();
    }
    host.tick(60);
    assert!(
        !host.sent.iter().any(|(_, ctype, _)| *ctype == SUBMIT),
        "let go after the third: {:?}",
        host.sent.iter().map(|(_, c, _)| *c).collect::<Vec<_>>()
    );
    assert_eq!(host.node.counts().requests_again, 6);
    // A result from one hub after the first resend: no more, to either.
    let mut host = begin();
    publish(&mut host);
    host.tick(1);
    assert_eq!(host.sent, both);
    host.sent.clear();
    host.frame(hb, 2, SUBMIT_RESULT, &result(id, 0));
    host.tick(10);
    assert!(host.sent.is_empty(), "answered: not sent again");
    // A request passed on for bravo: to both hubs once, and never again by this machine.
    let mut host = begin();
    host.frame(bravo, 3, SUBMIT, &body);
    assert_eq!(host.sent, both);
    host.sent.clear();
    host.tick(10);
    assert!(host.sent.is_empty(), "the sender's own retry carries it");
    assert_eq!(host.node.counts().requests_again, 0);
}

/// What one case of the reference's record `node-makers` gave here.
struct Made {
    m_sent: Vec<u64>,
    at_signer: Vec<u64>,
    got: Vec<u64>,
    dropped: u64,
}

/// One case of `node-makers`: alpha's own request with alpha and its hub real nodes and
/// the signer's machine played by the test (it answers each request the hub passes to
/// it with `answer`). The hub has a session with the signer's machine from `signer_from`
/// s; alpha's frames to the hub are lost at the seconds `lost_in`, the hub's results to
/// alpha at `lost_back`. Thirty seconds, each machine run every second.
fn makers_case(
    kc: &Kc,
    ctype: u8,
    body: &[u8],
    answer: (u8, &[u8]),
    signer_from: u64,
    lost_in: &[u64],
    lost_back: &[u64],
) -> Made {
    let (mut hub, [alpha, _, _, signer]) = carrying_hub(kc, false);
    let ha = hub.me;
    let mut m = started(Role::Member, alpha, disk(kc, Some((1000, 1000))));
    m.session_up(ha, 1);
    m.sent.clear();
    let mut made = Made {
        m_sent: Vec::new(),
        at_signer: Vec::new(),
        got: Vec::new(),
        dropped: 0,
    };
    for t in 0..=30u64 {
        if t == 0 {
            m.give(Input::Command {
                id: 1,
                cmd: Command::Publish { ctype, body },
            });
        } else {
            m.tick(1);
            hub.tick(1);
        }
        if t == signer_from {
            hub.session_up(signer, 4);
        }
        hub.sent.clear();
        let asks: Vec<Vec<u8>> = m
            .sent
            .drain(..)
            .filter(|(to, sent, _)| *to == ha && *sent == ctype)
            .map(|(_, _, body)| body)
            .collect();
        for ask in asks {
            assert_eq!(ask, body, "the same request again");
            made.m_sent.push(t);
            if lost_in.contains(&t) {
                continue;
            }
            hub.frame(alpha, 1, ctype, &ask);
            let on = std::mem::take(&mut hub.sent);
            for (to, sent, passed) in on {
                assert_eq!((to, sent), (signer, ctype), "passed to the signer only");
                assert_eq!(passed, ask);
                made.at_signer.push(t);
                hub.frame(signer, 4, answer.0, answer.1);
            }
            let back = std::mem::take(&mut hub.sent);
            for (to, sent, result) in back {
                assert_eq!(
                    (to, sent),
                    (alpha, answer.0),
                    "the result to its asker only"
                );
                if !lost_back.contains(&t) {
                    m.frame(ha, 1, sent, &result);
                    made.got.push(t);
                }
            }
        }
    }
    made.dropped = hub.node.counts().requests_dropped;
    made
}

/// The reference's record `node-makers` (control §8's rows for `SUBMIT` and
/// `INVITE_SIGN`, draft 97), cases (a) to (d), with the maker and its hub real nodes:
/// the seconds the maker sends its request, the seconds it reaches the signer's
/// machine, the second the maker has its result, and what the hub counts when it
/// cannot pass a request on. **By outcome:** the world and the `SUBMIT`'s body are this
/// harness's; (d)'s `INVITE_SIGNED` is the record's own frame. The signer's side of
/// the record (the same co-signature for a repeat) is k5-signer's to show, and
/// (e) is `join_ref`'s, with the invite's hub real.
#[test]
fn the_references_makers_record_at_a_real_maker_and_a_real_hub() {
    let record = json::vector("node/node-makers");
    let kc = world(&["HUBS 3", H1000]);
    let seconds = |case: &Json, key: &str| -> Vec<u64> {
        case.get(key).list().iter().map(|n| n.number()).collect()
    };
    let got_at = |case: &Json| -> Vec<u64> {
        case.get("results M got")
            .list()
            .iter()
            .map(|r| r.list()[0].number())
            .collect()
    };
    let (body, id) = submission(&kc);
    let accepted = result(id, 0);

    let case = record.get("(a) SUBMIT, its first result lost");
    let made = makers_case(&kc, SUBMIT, &body, (SUBMIT_RESULT, &accepted), 0, &[], &[0]);
    assert_eq!(made.m_sent, seconds(case, "M sent (t)"), "(a)");
    assert_eq!(made.at_signer, seconds(case, "at the signer (t)"), "(a)");
    assert_eq!(made.got, got_at(case), "(a)");

    let case = record.get("(b) SUBMIT, the signer out of reach until 20 s");
    let made = makers_case(&kc, SUBMIT, &body, (SUBMIT_RESULT, &accepted), 20, &[], &[]);
    assert_eq!(made.m_sent, seconds(case, "M sent (t)"), "(b)");
    assert_eq!(made.at_signer, seconds(case, "at the signer (t)"), "(b)");
    assert!(made.got.is_empty(), "(b)");
    assert_eq!(
        made.dropped,
        case.get("the hub counted")
            .get("a request it cannot pass on")
            .number(),
        "(b): dropped and counted, nothing remembered"
    );

    let case = record.get("(c) SUBMIT, lost on the way in at 0 and 1 s");
    let made = makers_case(
        &kc,
        SUBMIT,
        &body,
        (SUBMIT_RESULT, &accepted),
        0,
        &[0, 1],
        &[],
    );
    assert_eq!(made.m_sent, seconds(case, "M sent (t)"), "(c)");
    assert_eq!(made.at_signer, seconds(case, "at the signer (t)"), "(c)");
    assert_eq!(made.got, got_at(case), "(c)");

    let case = record.get("(d) INVITE_SIGN, its first result lost");
    let signed = case.get("results M got").list()[0].list()[2].bytes();
    let invite_id: [u8; 8] = signed[..8].try_into().expect("an invite_id");
    let (ask, _) = invite(invite_id);
    let made = makers_case(
        &kc,
        INVITE_SIGN,
        &ask,
        (INVITE_SIGNED, &signed),
        0,
        &[],
        &[0],
    );
    assert_eq!(made.m_sent, seconds(case, "M sent (t)"), "(d)");
    assert_eq!(made.at_signer, seconds(case, "at the signer (t)"), "(d)");
    assert_eq!(made.got, got_at(case), "(d)");
}

/// The resends are the clock's own work (control §8), so the node asks for their
/// seconds: a maker to which nothing arrives, run only when it asks, sends its `SUBMIT`
/// again 1, 3 and 7 seconds after the first, as one run every second does.
#[test]
fn a_request_of_its_own_is_sent_again_at_a_quiet_node_in_its_own_seconds() {
    let kc = world(&["HUBS 3", H1000]);
    let ha = kc.hubs["ha"];
    let (body, _) = submission(&kc);
    let mut host = started(
        Role::Member,
        member(&kc, "alpha"),
        disk(&kc, Some((1000, 1000))),
    );
    host.session_up(ha, 1);
    host.sent.clear();
    host.give(Input::Command {
        id: 1,
        cmd: Command::Publish {
            ctype: SUBMIT,
            body: &body,
        },
    });
    assert_eq!(host.sent, [(ha, SUBMIT, body.clone())]);
    host.sent.clear();
    let (begin, end) = (host.ms, host.ms + 30_000);
    let mut again = Vec::new();
    loop {
        let ticked = host.quiet_step(end);
        for (to, ctype, sent) in host.sent.drain(..) {
            if (to, ctype) == (ha, SUBMIT) {
                assert_eq!(sent, body);
                again.push(host.ms - begin);
            }
        }
        if !ticked {
            break;
        }
    }
    assert_eq!(again, [1000, 3000, 7000]);
}
