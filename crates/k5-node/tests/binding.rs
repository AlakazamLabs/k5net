//! A machine's own binding (control §3.4, change `0x03`; draft 133; interface v2.19):
//! built on the head, signed with the device key, saved, submitted, and submitted again
//! by each answer; ended only by being applied, by the operator's withdrawal, or by
//! the machine's removal. CN192 and CN193, and the node's own rules around them.
//!
//! One real node, member `alpha` as M, with a session with its hub. The test is the hub
//! and the signer: it reads the `SUBMIT`s M sends, answers with `SUBMIT_RESULT`s, and
//! gives M the entries (co-signed by the world's active signer key) that move its head.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::timecase::Kc;
use judge::{CoSigner, Token, hybrid, hybrid_sign, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change, SignedEntry};
use k5control::file::Message;
use k5control::frames::Frame;
use std::collections::BTreeMap;

use k5node::{Answer, Command, FileId, Input, PeerId, Role, files};
use k5roster::reroot::Machine;
use k5signer::Records;
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const ENTRY: u8 = 0x12;
const SUBMIT: u8 = 0x17;

/// alpha's device key's seed in the test world.
const ALPHA_DEVICE: [u8; 32] = [0x26; 32];

struct T {
    kc: Kc,
    m: Host,
    hub: PeerId,
    me: PeerId,
    /// The new static keys: `kd`.
    s: [u8; 32],
    ek_s: Box<[u8; 1184]>,
    next_id: u64,
}

impl T {
    /// M started with `top` and `est` 1,000 and a session with its hub. Nothing sent yet
    /// is kept.
    fn new() -> T {
        T::with(&["HUBS 1"])
    }

    /// The same, in the world of these definitions.
    fn with(definitions: &[&str]) -> T {
        let kc = world(definitions);
        let (hub, me) = (kc.hubs["ha"], member(&kc, "alpha"));
        let mut m = started(Role::Member, me, disk(&kc, Some((1_000, 1_000))));
        m.device_seed = Some(ALPHA_DEVICE);
        m.session_up(hub, 1);
        m.sent.clear();
        let (s, ek_s) = kc.world.key("kd");
        T {
            kc,
            m,
            hub,
            me,
            s,
            ek_s,
            next_id: 1,
        }
    }

    fn command(&mut self, cmd: Command<'_>) -> Answer {
        self.next_id += 1;
        let id = self.next_id;
        self.m.give(Input::Command { id, cmd });
        let (got, answer) = self.m.answers.last().expect("an answer").clone();
        assert_eq!(got, id, "the command's own answer");
        answer
    }

    fn rotate(&mut self) -> Answer {
        let (s, ek_s) = (self.s, self.ek_s.clone());
        self.command(Command::Rotate { s: &s, ek_s: &ek_s })
    }

    /// The `SUBMIT`s M sent since the last look, as entries; every other frame is
    /// left where it is.
    fn submits(&mut self) -> Vec<SignedEntry> {
        let (ours, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.m.sent)
            .into_iter()
            .partition(|(_, ctype, _)| *ctype == SUBMIT);
        self.m.sent = rest;
        ours.into_iter()
            .map(|(to, _, body)| {
                assert_eq!(to, self.hub, "a submission goes to the hub");
                match Frame::decode(SUBMIT, &body) {
                    Ok(Frame::Submit(bytes)) => SignedEntry::decode(&bytes).expect("an entry"),
                    other => panic!("not a SUBMIT: {other:?}"),
                }
            })
            .collect()
    }

    /// Exactly one `SUBMIT` since the last look.
    fn one_submit(&mut self, what: &str) -> SignedEntry {
        let mut got = self.submits();
        assert_eq!(
            got.len(),
            1,
            "{what}: one SUBMIT; alarms {:?}",
            self.m.alarms
        );
        got.remove(0)
    }

    fn no_submit(&mut self, what: &str) {
        let got = self.submits();
        assert!(got.is_empty(), "{what}: no SUBMIT, and {} came", got.len());
    }

    /// The hub passes on the signer's answer to this body.
    fn answer(&mut self, entry: &SignedEntry, code: u8) {
        let id = entry.body.entry_id(&P);
        let (ctype, body) = Frame::SubmitResult { entry_id: id, code }.encode();
        let hub = self.hub;
        self.m.frame(hub, 1, ctype, &body);
    }

    /// An entry given to M as from a file (control §4.1).
    fn give_entry(&mut self, bytes: &[u8]) {
        let messages = [Message {
            ctype: ENTRY,
            body: bytes.to_vec(),
        }];
        self.next_id += 1;
        self.m.give(Input::Imported {
            id: self.next_id,
            messages: &messages,
        });
    }

    /// An ordinary entry of `change` on the world's head, approved by two tokens and
    /// co-signed; the world moves on to it.
    fn entry(&mut self, change: &Change) -> Vec<u8> {
        let state = self.kc.world.state.clone();
        let after = apply(&P, &state, change).expect("the change applies");
        let last = self.kc.world.chain.last().expect("a chain");
        let (change_type, bytes) = change.encode();
        let body = Body {
            network_id: self.kc.world.chain[0].body.entry_id(&P),
            epoch: last.body.epoch + 1,
            prev: last.body.entry_id(&P),
            change_type,
            change: bytes,
            state_hash: after.hash(&P),
        };
        let signed = signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active);
        let bytes = signed.encode();
        self.kc.world.chain.push(signed);
        self.kc.world.state = after;
        bytes
    }

    /// The head moves by one entry that changes nothing M's binding touches.
    fn move_head(&mut self) {
        let mut leases = self.kc.world.state.leases;
        leases[3] = leases[3].saturating_add(1);
        let bytes = self.entry(&Change::SetLeases(leases));
        self.give_entry(&bytes);
        assert_eq!(
            self.head().1,
            self.kc.world.chain.last().unwrap().body.entry_id(&P)
        );
    }

    /// The signer co-signs M's binding and the world moves on to it.
    fn cosigned(&mut self, entry: &SignedEntry) -> Vec<u8> {
        let mut entry = entry.clone();
        entry.cosign = Some(hybrid_sign(
            &hybrid(0x24),
            b"k5r cosign",
            &entry.cosign_object(),
        ));
        let change = entry.body.change(&P).expect("a change");
        self.kc.world.state = apply(&P, &self.kc.world.state, &change).expect("it applies");
        self.kc.world.chain.push(entry.clone());
        entry.encode()
    }

    fn head(&self) -> (u64, [u8; 32]) {
        let log = self.m.node.machine().expect("a running node").log();
        (log.head_epoch(), log.head())
    }

    /// alpha's `counter` and `suites` in the world.
    fn record(&self) -> (u64, u8) {
        let m = self
            .kc
            .world
            .state
            .members
            .iter()
            .find(|m| m.peer_id == self.me)
            .expect("alpha");
        (m.counter, m.suites)
    }

    fn own_binding_said(&self) -> Vec<&String> {
        self.m
            .trace
            .iter()
            .filter(|t| t.starts_with("OwnBinding"))
            .collect()
    }

    fn kept(&self) -> bool {
        self.m.files.contains_key(&FileId::Binding)
    }

    /// The `OwnBindingOver`s said, as the trace writes them.
    fn over_said(&self) -> Vec<&String> {
        self.m
            .trace
            .iter()
            .filter(|t| t.starts_with("OwnBindingOver"))
            .collect()
    }

    fn over_line(&self) -> String {
        format!("OwnBindingOver {{ s: {} }}", hex8(&self.s))
    }

    /// A second rotation, with the keys `kx`.
    fn second_rotation(&mut self) -> Answer {
        let (s, ek_s) = self.kc.world.key("kx");
        self.command(Command::Rotate { s: &s, ek_s: &ek_s })
    }
}

/// What a binding body must be: on M's head, the next epoch, M's keys and counter, and
/// signed by M's device key.
fn check_body(t: &T, entry: &SignedEntry, counter: u64) {
    let (epoch, head) = t.head();
    assert_eq!(entry.body.prev, head, "built on M's head");
    assert_eq!(entry.body.epoch, epoch + 1, "the next epoch");
    let suites = t.record().1;
    match entry.body.change(&P).expect("a change") {
        Change::Binding {
            peer_id,
            counter: c,
            s,
            ek_s,
            suites: listed,
        } => {
            assert_eq!(peer_id, t.me, "M's own");
            assert_eq!(c, counter, "the counter");
            assert_eq!(s, t.s, "the new S");
            assert_eq!(ek_s, t.ek_s, "the new ekS");
            assert_eq!(listed, suites, "the suites its record lists");
        }
        other => panic!("not a binding: {other:?}"),
    }
    assert!(entry.approvals.is_empty(), "no token approves a binding");
    assert!(entry.cosign.is_none(), "not co-signed by M");
    entry
        .verify_device(hybrid(0x26).public())
        .expect("signed with M's device key");
}

#[test]
fn a_rotation_is_built_on_the_head_signed_saved_and_submitted() {
    let mut t = T::new();
    let counter = t.record().0 + 1;
    let answer = t.rotate();
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    let b = t.one_submit("at once");
    check_body(&t, &b, counter);
    assert!(t.kept(), "the binding file is on the disk");
}

#[test]
fn the_binding_is_on_the_disk_before_it_is_submitted() {
    let mut t = T::new();
    t.m.hold_writes = true;
    t.rotate();
    t.no_submit("its file has not landed");
    t.m.hold_writes = false;
    t.m.land();
    t.one_submit("once it has");
}

#[test]
fn one_binding_at_a_time() {
    let mut t = T::new();
    t.rotate();
    let b = t.one_submit("the first");
    t.answer(&b, 7);
    let (s, ek_s) = t.kc.world.key("kx");
    let second = t.command(Command::Rotate { s: &s, ek_s: &ek_s });
    assert!(
        matches!(&second, Answer::Refused(why) if why.contains("one at a time")),
        "{second:?}"
    );
    t.no_submit("nothing of the second");
}

/// CN192 (a): code 1, and a hub then gives M the head the signer has. M builds B again
/// on it, with the same keys and counter, signs it again, and submits it; co-signed, M
/// applies it and says so with its epoch.
#[test]
fn cn192a_code_1_builds_again_on_the_head_that_moved_and_it_is_applied() {
    let mut t = T::new();
    let counter = t.record().0 + 1;
    t.rotate();
    let b = t.one_submit("B");
    t.answer(&b, 1);
    t.m.quiet(30);
    t.no_submit("the head has not moved, and 60 seconds have not passed");
    t.move_head();
    let b2 = t.one_submit("built again on E6");
    check_body(&t, &b2, counter);
    assert_ne!(b2.body.prev, b.body.prev, "on the new head");
    assert!(t.own_binding_said().is_empty(), "not applied yet");
    let bytes = t.cosigned(&b2);
    t.answer(&b2, 0);
    t.give_entry(&bytes);
    assert_eq!(
        t.own_binding_said(),
        vec![&format!(
            "OwnBinding {{ epoch: {}, s: {} }}",
            b2.body.epoch,
            hex8(&t.s)
        )],
        "applied, with the entry's epoch"
    );
    assert!(!t.kept(), "the binding file is gone");
    assert!(
        first(&t.m, "OwnBinding") < first(&t.m, "Delete {"),
        "said before the file goes: {:?}",
        t.m.trace
    );
    t.m.quiet(3_700);
    t.no_submit("nothing more");
}

/// Code 1 with a head that does not move: built again on the same head and submitted 60
/// seconds after the answer.
#[test]
fn code_1_with_a_head_that_does_not_move_builds_again_after_60_seconds() {
    let mut t = T::new();
    t.rotate();
    let b = t.one_submit("B");
    let signs = signs_of(&t.m);
    t.answer(&b, 1);
    t.m.quiet(59);
    t.no_submit("before 60 seconds");
    t.m.quiet(1);
    let again = t.one_submit("at 60 seconds");
    assert_eq!(again.body.prev, b.body.prev, "on the same head");
    assert_eq!(signs_of(&t.m), signs + 1, "signed again");
}

/// CN192 (b): code 7. The same body 3,600 seconds after the answer, and nothing between.
#[test]
fn cn192b_code_7_submits_the_same_body_after_3600_seconds_and_nothing_between() {
    let mut t = T::new();
    t.rotate();
    let b = t.one_submit("B");
    t.answer(&b, 7);
    let status = t.command(Command::Status);
    assert!(
        matches!(&status, Answer::Done(text) if text.contains("waits on a limit (code 7)")),
        "{status:?}"
    );
    t.m.quiet(3_599);
    t.no_submit("inside the signer's hour");
    t.m.quiet(1);
    assert_eq!(t.one_submit("at 3,600 seconds"), b, "the same body");
}

/// CN192 (c): code 8. The same body again 60 seconds after the answer.
#[test]
fn cn192c_code_8_submits_the_same_body_again_after_60_seconds() {
    let mut t = T::new();
    t.rotate();
    let b = t.one_submit("B");
    t.answer(&b, 8);
    t.m.quiet(59);
    t.no_submit("before 60 seconds");
    t.m.quiet(1);
    assert_eq!(t.one_submit("at 60 seconds"), b, "the same body");
    t.answer(&b, 8);
    t.m.quiet(60);
    assert_eq!(t.one_submit("and every 60 seconds"), b, "the same body");
}

#[test]
fn codes_9_and_10_submit_again_after_3600_seconds() {
    for code in [9, 10] {
        let mut t = T::new();
        t.rotate();
        let b = t.one_submit("B");
        t.answer(&b, code);
        t.m.quiet(3_599);
        t.no_submit(&format!("code {code}: before 3,600 seconds"));
        t.m.quiet(1);
        assert_eq!(t.one_submit("at 3,600 seconds"), b, "code {code}");
        assert_eq!(
            t.m.node.counts().result_codes_unlisted,
            0,
            "code {code} is one control 8.1 lists"
        );
    }
}

/// Codes 2, 3 and 4: an alarm; those bytes are not sent again; built again when the
/// head moves.
#[test]
fn codes_2_3_and_4_raise_an_alarm_and_wait_for_the_head() {
    for code in [2, 3, 4] {
        let mut t = T::new();
        t.rotate();
        let b = t.one_submit("B");
        t.answer(&b, code);
        assert!(
            t.m.alarms
                .iter()
                .any(|a| a.contains(&format!("refused with code {code}"))),
            "code {code}: {:?}",
            t.m.alarms
        );
        t.m.quiet(7_300);
        t.no_submit(&format!("code {code}: not sent again"));
        t.move_head();
        let again = t.one_submit("built again on the new head");
        assert_ne!(again.body.prev, b.body.prev, "code {code}: on the new head");
    }
}

/// No answer at all: control §8's repeats at 1, 3 and 7 seconds, then the body again 60
/// seconds after the last of them.
#[test]
fn no_answer_after_the_repeats_submits_again_60_seconds_later() {
    let mut t = T::new();
    t.rotate();
    let b = t.one_submit("B");
    t.m.quiet(7);
    let repeats = t.submits();
    assert_eq!(repeats.len(), 3, "§8's three repeats");
    t.m.quiet(59);
    t.no_submit("60 seconds have not run after the last repeat");
    t.m.quiet(1);
    assert_eq!(t.one_submit("at 67 seconds"), b, "the same body");
}

/// CN193 (a): a restart 3,000 seconds after a code 7, the machine off for 100 seconds:
/// the body and the wait are kept, and it submits 600 seconds after its start.
///
/// The answer comes 30 seconds into a minute, so that the restart is not at one of the
/// minutes the wait is saved at: what is kept is what the stop saved.
#[test]
fn cn193a_a_restart_keeps_the_body_and_what_ran_of_its_wait() {
    let mut t = T::new();
    t.m.quiet(30);
    t.rotate();
    let b = t.one_submit("B");
    t.answer(&b, 7);
    t.m.quiet(3_000);
    t.no_submit("the hour has not run");
    t.m.give(Input::Shutdown);
    t.m.ms += 100_000;
    t.m.crash();
    let hub = t.hub;
    t.m.session_up(hub, 2);
    let status = t.command(Command::Status);
    assert!(
        matches!(&status, Answer::Done(text) if text.contains("binding counter")),
        "still pending after the restart: {status:?}"
    );
    t.m.quiet(599);
    t.no_submit("600 seconds have not run since the start");
    t.m.quiet(1);
    assert_eq!(
        t.one_submit("600 seconds after the start"),
        b,
        "the same body"
    );
}

/// A process that dies without stopping keeps the wait as it was saved at its last
/// minute: 3,000 seconds after a code 7 that came 30 seconds into a minute, the file
/// saved at the minute before says 630 are left.
#[test]
fn a_crash_keeps_the_wait_as_saved_at_its_last_minute() {
    let mut t = T::new();
    t.m.quiet(30);
    t.rotate();
    let b = t.one_submit("B");
    t.answer(&b, 7);
    t.m.quiet(3_000);
    t.m.ms += 100_000;
    t.m.crash();
    let hub = t.hub;
    t.m.session_up(hub, 2);
    t.m.quiet(629);
    t.no_submit("630 seconds have not run since the start");
    t.m.quiet(1);
    assert_eq!(
        t.one_submit("630 seconds after the start"),
        b,
        "the same body"
    );
}

/// Whenever the head has moved since the body was built, the next submission is built
/// on the new head and signed again, whatever the last answer was: here, code 8.
#[test]
fn a_head_that_moved_during_a_wait_gives_a_new_body_at_its_end() {
    let mut t = T::new();
    let counter = t.record().0 + 1;
    t.rotate();
    let b = t.one_submit("B");
    t.answer(&b, 8);
    t.m.quiet(20);
    t.move_head();
    t.no_submit("the wait has not ended");
    t.m.quiet(40);
    let again = t.one_submit("at 60 seconds");
    assert_ne!(again.body.prev, b.body.prev, "built on the new head");
    check_body(&t, &again, counter);
}

/// CN193 (b), draft 134: withdrawn 100 seconds after a code 7, the head still the one
/// the body was built on. Nothing more is submitted and a new rotation is refused; the
/// keys are kept until the head moves to another machine's entry, and erased then; a
/// new rotation can then begin.
#[test]
fn cn193b_a_withdrawn_binding_keeps_its_keys_until_the_head_moves() {
    let mut t = T::new();
    let counter = t.record().0 + 1;
    t.rotate();
    let b = t.one_submit("B");
    t.answer(&b, 7);
    t.m.quiet(100);
    let answer = t.command(Command::RotateCancel);
    assert!(
        matches!(&answer, Answer::Done(text) if text.contains("kept until")),
        "{answer:?}"
    );
    assert!(t.over_said().is_empty(), "the body can still be co-signed");
    assert!(t.kept(), "the body is kept, marked");
    let again = t.command(Command::RotateCancel);
    assert!(
        matches!(again, Answer::Refused(_)),
        "withdrawn already: {again:?}"
    );
    assert!(
        matches!(t.second_rotation(), Answer::Refused(_)),
        "the first has not ended"
    );
    t.m.quiet(100);
    t.no_submit("nothing more");
    t.move_head();
    assert_eq!(
        t.over_said(),
        vec![&t.over_line()],
        "over when the head moved"
    );
    assert!(
        first(&t.m, "OwnBindingOver") < first(&t.m, "Delete {"),
        "said before the file goes: {:?}",
        t.m.trace
    );
    assert!(!t.kept(), "the kept body is dropped");
    t.m.quiet(3_700);
    t.no_submit("nothing more");
    let (s, ek_s) = t.kc.world.key("kx");
    t.s = s;
    t.ek_s = ek_s;
    assert!(matches!(t.rotate(), Answer::Done(_)), "a new one may begin");
    let b2 = t.one_submit("the new rotation");
    check_body(&t, &b2, counter);
}

/// CN194 (a): no body was signed or sent: the withdrawal ends it at once, in the
/// command's own step, and a new rotation can begin at once.
#[test]
fn cn194a_nothing_sent_ends_at_once() {
    let mut t = T::new();
    t.m.device_seed = None;
    t.rotate();
    t.no_submit("no body signed");
    let answer = t.command(Command::RotateCancel);
    assert!(
        matches!(&answer, Answer::Done(text) if text.contains("erased now")),
        "{answer:?}"
    );
    assert_eq!(t.over_said(), vec![&t.over_line()], "over at once");
    assert!(!t.kept(), "dropped");
    t.m.device_seed = Some(ALPHA_DEVICE);
    assert!(
        matches!(t.second_rotation(), Answer::Done(_)),
        "a new one at once"
    );
}

/// CN194 (b): the signer co-signed B and no answer reached M; withdrawn 30 seconds
/// after the submission, and 10 seconds later B arrives. M sends nothing after the
/// withdrawal, applies B, and the withdrawal erases nothing.
#[test]
fn cn194b_applied_first_the_rotation_has_happened() {
    let mut t = T::new();
    t.rotate();
    let b = t.one_submit("B");
    t.m.quiet(30);
    t.submits();
    assert!(matches!(t.command(Command::RotateCancel), Answer::Done(_)));
    t.m.quiet(10);
    t.no_submit("nothing after the withdrawal, repeats included");
    let bytes = t.cosigned(&b);
    t.give_entry(&bytes);
    assert_eq!(
        t.own_binding_said().len(),
        1,
        "applied: the rotation happened"
    );
    assert!(t.over_said().is_empty(), "nothing erased by the withdrawal");
    assert!(!t.kept());
    assert!(
        matches!(t.second_rotation(), Answer::Done(_)),
        "a new one may begin"
    );
}

/// The withdrawal is answered only when its mark is on the disk: a stop before that
/// finds the binding as it was, and the operator has read no `Done`. With nothing live
/// sent, its end (`OwnBindingOver`) comes in that same step.
#[test]
fn a_withdrawal_is_answered_when_its_mark_is_on_the_disk() {
    for live in [true, false] {
        let mut t = T::new();
        if !live {
            t.m.device_seed = None;
        }
        t.rotate();
        if live {
            t.one_submit("B");
        }
        t.m.hold_writes = true;
        t.m.give(Input::Command {
            id: 99,
            cmd: Command::RotateCancel,
        });
        assert!(
            t.m.answers.iter().all(|(id, _)| *id != 99),
            "live {live}: no answer while the mark is not on the disk"
        );
        assert!(t.over_said().is_empty(), "live {live}: nothing over yet");
        t.m.hold_writes = false;
        t.m.land();
        assert!(
            matches!(t.m.answers.last(), Some((99, Answer::Done(_)))),
            "live {live}: {:?}",
            t.m.answers
        );
        assert_eq!(t.over_said().len(), usize::from(!live), "live {live}");
    }
}

/// The binding ends another way while the withdrawal's mark is still being written:
/// applied (the co-signed entry, its state write issued before the withdrawal's) or the
/// machine removed. The withdrawal is answered once, in that step: after `OwnBinding`
/// when applied, and nothing is over.
#[test]
fn a_withdrawal_owed_an_answer_is_answered_when_the_binding_ends_another_way() {
    for applied in [true, false] {
        let mut t = T::new();
        t.rotate();
        let b = t.one_submit("B");
        let bytes = if applied {
            t.cosigned(&b)
        } else {
            let me = t.me;
            t.entry(&Change::Remove(me))
        };
        t.m.hold_writes = true;
        t.give_entry(&bytes);
        t.m.give(Input::Command {
            id: 77,
            cmd: Command::RotateCancel,
        });
        assert!(
            t.m.answers.iter().all(|(id, _)| *id != 77),
            "not answered yet"
        );
        t.m.hold_writes = false;
        t.m.land();
        let answers: Vec<&Answer> =
            t.m.answers
                .iter()
                .filter(|(id, _)| *id == 77)
                .map(|(_, a)| a)
                .collect();
        assert_eq!(
            answers.len(),
            1,
            "applied {applied}: one answer: {answers:?}"
        );
        assert!(matches!(answers[0], Answer::Done(_)), "applied {applied}");
        assert_eq!(
            t.own_binding_said().len(),
            usize::from(applied),
            "applied {applied}"
        );
        if applied {
            assert!(
                first(&t.m, "OwnBinding {") < first(&t.m, "Answer { 77"),
                "OwnBinding first: {:?}",
                t.m.trace
            );
        }
        assert!(t.over_said().is_empty(), "applied {applied}: nothing over");
    }
}

/// A withdrawal in the second of the submission: §8's repeats are let go with it.
#[test]
fn a_withdrawal_lets_the_repeats_go() {
    let mut t = T::new();
    t.rotate();
    t.one_submit("B");
    assert!(matches!(t.command(Command::RotateCancel), Answer::Done(_)));
    t.m.quiet(10);
    t.no_submit("no repeat after the withdrawal");
}

/// CN194 (c): before anything reaches M a second rotation is asked for: refused.
#[test]
fn cn194c_a_second_rotation_waits_for_the_withdrawn_one() {
    let mut t = T::new();
    t.rotate();
    t.one_submit("B");
    t.m.quiet(30);
    assert!(matches!(t.command(Command::RotateCancel), Answer::Done(_)));
    let second = t.second_rotation();
    assert!(
        matches!(&second, Answer::Refused(why) if why.contains("pending")),
        "{second:?}"
    );
    assert!(t.over_said().is_empty());
}

/// CN194 (d): withdrawn, then a restart with the head unchanged: the mark is kept, so M
/// submits nothing, keeps its keys and refuses a new rotation.
#[test]
fn cn194d_a_restart_keeps_the_withdrawn_mark() {
    let mut t = T::new();
    t.rotate();
    t.one_submit("B");
    t.m.quiet(30);
    assert!(matches!(t.command(Command::RotateCancel), Answer::Done(_)));
    t.m.crash();
    let hub = t.hub;
    t.m.session_up(hub, 2);
    let status = t.command(Command::Status);
    assert!(
        matches!(&status, Answer::Done(text) if text.contains("withdrawn")),
        "{status:?}"
    );
    t.m.quiet(3_700);
    t.no_submit("nothing after the restart");
    assert!(t.over_said().is_empty(), "the keys are kept");
    assert!(t.kept());
    assert!(matches!(t.second_rotation(), Answer::Refused(_)));
}

/// A machine removed in the second its binding was submitted: §8's repeats of that
/// submission go with the binding, and nothing more is sent.
#[test]
fn a_removed_machine_sends_no_more_repeats_of_its_binding() {
    let mut t = T::new();
    t.rotate();
    t.one_submit("B");
    let me = t.me;
    let removal = t.entry(&Change::Remove(me));
    t.give_entry(&removal);
    assert!(!t.kept(), "the binding is dropped");
    t.m.quiet(10);
    t.no_submit("no repeat after the removal");
}

/// CN193 (c): an entry removes M. Its binding ends there and nothing is submitted.
#[test]
fn cn193c_a_removed_machine_drops_its_binding() {
    let mut t = T::new();
    t.rotate();
    let b = t.one_submit("B");
    t.answer(&b, 7);
    let me = t.me;
    let removal = t.entry(&Change::Remove(me));
    t.give_entry(&removal);
    assert!(!t.kept(), "the kept body is dropped");
    t.m.quiet(3_700);
    t.no_submit("a removed machine submits nothing");
}

/// CN195: a hub answers 0 and never passes the `SUBMIT` on (an answer carries no
/// signature). Until the head moves M sends nothing; when it applies another machine's
/// entry it builds B again on it, which is co-signed and applied.
#[test]
fn cn195_a_code_0_that_no_entry_follows_is_built_again_when_the_head_moves() {
    let mut t = T::new();
    let counter = t.record().0 + 1;
    t.rotate();
    let b = t.one_submit("B");
    t.answer(&b, 0);
    t.m.quiet(100);
    t.no_submit("nothing while the head stands");
    t.move_head();
    let b2 = t.one_submit("built again on E6");
    check_body(&t, &b2, counter);
    assert_ne!(b2.body.prev, b.body.prev);
    let bytes = t.cosigned(&b2);
    t.give_entry(&bytes);
    assert_eq!(t.own_binding_said().len(), 1, "applied");
}

/// A re-root after a code 0 closes the position the body was built on: the body is
/// built again on the re-root.
#[test]
fn a_reroot_after_code_0_builds_again_on_its_head() {
    let mut t = T::with(&["HUBS 1", "RR rr 5 2000 0 s2"]);
    t.rotate();
    let b = t.one_submit("B");
    t.answer(&b, 0);
    let rr = t.kc.objects["rr"].0.clone();
    t.give_entry(&rr);
    let rr_id = SignedEntry::decode(&rr)
        .expect("an entry")
        .body
        .entry_id(&P);
    assert_eq!(
        t.head().1,
        rr_id,
        "the re-root is M's head: {:?}",
        t.m.alarms
    );
    let again = t.one_submit("built again on the re-root");
    assert_eq!(again.body.prev, rr_id, "on the re-root");
}

/// The signer's machine's own binding goes in as any machine's does (control §5.1):
/// a signer that has not caught up answers it code 8, and it goes again in 60 seconds.
#[test]
fn a_signer_that_is_behind_answers_its_own_binding_code_8() {
    let kc = world(&["HUBS 1"]);
    let machine = Machine::start(&P, kc.world.chain.clone(), None).expect("a machine");
    let record = kc
        .world
        .state
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("a signer's machine")
        .clone();
    let seed = (0u8..=0xFF)
        .find(|b| hybrid(*b).public() == &record.device)
        .expect("the signer machine's device key is a TEST seed");
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    disk.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    disk.insert(FileId::SignerTime, files::signer_time(&P, 5_000));
    let mut host = Host::new(Role::Signer, record.peer_id, disk);
    host.signer_seed = Some([0x24; 32]);
    host.device_seed = Some([seed; 32]);
    host.start();
    let (s, ek_s) = kc.world.key("kd");
    host.give(Input::Command {
        id: 5,
        cmd: Command::Rotate { s: &s, ek_s: &ek_s },
    });
    assert!(
        matches!(host.answers.last(), Some((5, Answer::Done(_)))),
        "{:?}",
        host.answers
    );
    host.give(Input::Command {
        id: 6,
        cmd: Command::Status,
    });
    let Some((6, Answer::Done(status))) = host.answers.last() else {
        panic!("a status");
    };
    assert!(
        status.contains("last answer 8") && status.contains("again in 60 s"),
        "{status}"
    );
}

/// A key another record names is refused at once, and nothing begins.
#[test]
fn a_key_another_record_names_is_refused_at_once() {
    let mut t = T::new();
    let bravo_id = member(&t.kc, "bravo");
    let bravo =
        t.kc.world
            .state
            .members
            .iter()
            .find(|m| m.peer_id == bravo_id)
            .map(|m| (m.s, m.ek_s.clone()))
            .expect("bravo");
    let answer = t.command(Command::Rotate {
        s: &bravo.0,
        ek_s: &bravo.1,
    });
    assert!(matches!(answer, Answer::Refused(_)), "{answer:?}");
    assert!(!t.kept(), "nothing kept");
    t.no_submit("nothing submitted");
}

/// With no hub reachable the binding is tried every 60 seconds, and "not submitted" is
/// said once, not each time.
#[test]
fn not_submitted_is_said_once_while_no_hub_is_reachable() {
    let mut t = T::new();
    let hub = t.hub;
    t.m.session_down(hub, 1);
    t.rotate();
    t.m.quiet(300);
    let said =
        t.m.alarms
            .iter()
            .filter(|a| a.contains("was not submitted"))
            .count();
    assert_eq!(said, 1, "{:?}", t.m.alarms);
    assert!(
        t.m.node.counts().bindings_submitted >= 5,
        "tried each minute"
    );
}

/// A start that finds the kept binding applied in its roster says so, and the file goes.
#[test]
fn a_start_that_finds_its_binding_applied_says_so() {
    let mut t = T::new();
    t.rotate();
    let b = t.one_submit("B");
    let kept = t.m.files[&FileId::Binding].clone();
    let bytes = t.cosigned(&b);
    t.give_entry(&bytes);
    assert_eq!(t.own_binding_said().len(), 1, "applied");
    // As if the machine had stopped after the state was saved and before the file went.
    t.m.files.insert(FileId::Binding, kept);
    t.m.trace.clear();
    t.m.crash();
    assert_eq!(
        t.own_binding_said(),
        vec![&format!(
            "OwnBinding {{ epoch: {}, s: {} }}",
            b.body.epoch,
            hex8(&t.s)
        )],
        "said at the start"
    );
    assert!(!t.kept(), "the file is gone");
    assert!(
        first(&t.m, "OwnBinding") < first(&t.m, "Admit {"),
        "before the start's Admits: {:?}",
        t.m.trace
    );
}

/// A device key that is not M's own signs nothing: the alarm, and again 60 seconds on.
#[test]
fn a_device_key_that_is_not_its_own_signs_nothing() {
    let mut t = T::new();
    t.m.device_seed = Some([0x27; 32]);
    t.rotate();
    t.no_submit("nothing signed");
    assert!(
        t.m.alarms
            .iter()
            .any(|a| a.contains("not the one this machine's record names")),
        "{:?}",
        t.m.alarms
    );
    t.m.device_seed = Some(ALPHA_DEVICE);
    t.m.quiet(59);
    t.no_submit("before 60 seconds");
    t.m.quiet(1);
    let counter = t.record().0 + 1;
    let b = t.one_submit("signed and submitted");
    check_body(&t, &b, counter);
}

/// A key the roster already names for M begins nothing.
#[test]
fn a_rotation_to_the_key_in_the_roster_begins_nothing() {
    let mut t = T::new();
    let current =
        t.kc.world
            .state
            .members
            .iter()
            .find(|m| m.peer_id == t.me)
            .map(|m| (m.s, m.ek_s.clone()))
            .expect("alpha");
    let answer = t.command(Command::Rotate {
        s: &current.0,
        ek_s: &current.1,
    });
    assert!(matches!(answer, Answer::Refused(_)), "{answer:?}");
    assert!(!t.kept(), "nothing kept");
    t.no_submit("nothing submitted");
}

/// A kept binding that cannot be built on the head (its `counter` is no longer the
/// record's plus one) raises one alarm, and is tried again only when the head moves:
/// never again and again on the same head.
#[test]
fn a_binding_that_cannot_be_built_waits_for_the_next_head() {
    let mut t = T::new();
    let (counter, suites) = t.record();
    let stale = files::Binding {
        peer_id: t.me,
        counter,
        s: t.s,
        ek_s: t.ek_s.clone(),
        suites,
        built: None,
        code: None,
        wait: files::Wait::Now,
        sent_on: None,
        withdrawn: false,
    };
    t.m.files
        .insert(FileId::Binding, files::binding(&P, &stale));
    t.m.crash();
    let hub = t.hub;
    t.m.session_up(hub, 2);
    let cannot = |t: &T| {
        t.m.alarms
            .iter()
            .filter(|a| a.contains("cannot be built on its head"))
            .count()
    };
    assert_eq!(cannot(&t), 1, "one alarm: {:?}", t.m.alarms);
    t.m.quiet(7_300);
    assert_eq!(cannot(&t), 1, "not tried again on the same head");
    t.no_submit("nothing to submit");
    t.move_head();
    assert_eq!(cannot(&t), 2, "tried again on the new head");
    assert!(
        t.kept(),
        "still kept: only the operator or a removal ends it"
    );
}

/// The trace's first line that starts with `what`.
fn first(host: &Host, what: &str) -> usize {
    host.trace
        .iter()
        .position(|t| t.starts_with(what))
        .unwrap_or_else(|| panic!("no {what} in {:?}", host.trace))
}

fn signs_of(host: &Host) -> usize {
    host.trace
        .iter()
        .filter(|t| t.as_str() == "SignNow { Device }")
        .count()
}

fn hex8(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// A `Binding` file in the form interface v2.19 wrote (no `peer_id`), made from a v2.20
/// one: its body without the first 16 bytes, sealed again (`version ‖ body ‖ HASH`).
fn v2_19_form(bytes: &[u8]) -> Vec<u8> {
    use k5p_crypto::Provider as _;
    let key_len = k5p_crypto::KEY_LEN;
    let mut out = vec![bytes[0]];
    out.extend_from_slice(&bytes[1 + 16..bytes.len() - key_len]);
    let hash = P.hash(&[&out]);
    out.extend_from_slice(&hash);
    out
}

/// A binding kept by interface v2.19 (the kit before v2.20), across the upgrade: its
/// file has no `peer_id`. With no body built it is this machine's, and pending again
/// after the start; with one built, the body's `peer_id` is the file's, whatever the
/// machine reading it is.
#[test]
fn a_binding_kept_by_v2_19_is_read_as_this_machines_at_the_time() {
    let mut t = T::new();
    let (counter, suites) = t.record();
    let unbuilt = files::Binding {
        peer_id: t.me,
        counter: counter + 1,
        s: t.s,
        ek_s: t.ek_s.clone(),
        suites,
        built: None,
        code: None,
        wait: files::Wait::Now,
        sent_on: None,
        withdrawn: false,
    };
    let old = v2_19_form(&files::binding(&P, &unbuilt));
    assert!(files::read_binding(&P, &old).is_err(), "not the v2.20 form");
    assert_eq!(
        files::read_binding_at(&P, &old, &t.me).expect("the v2.19 form"),
        (unbuilt.clone(), true),
        "no body: this machine's"
    );
    // Through the node: pending again after a start, and submitted.
    t.m.files.insert(FileId::Binding, old);
    t.m.crash();
    let hub = t.hub;
    t.m.session_up(hub, 2);
    assert!(t.kept(), "kept: {:?}", t.m.alarms);
    assert_eq!(
        files::read_binding(&P, &t.m.files[&FileId::Binding])
            .expect("written again in the v2.20 form")
            .peer_id,
        t.me,
        "its peer_id pinned"
    );
    // Tried at the start, before the hub's session: again 60 seconds on.
    t.m.quiet(61);
    let sent = t.submits();
    assert!(
        !sent.is_empty() && sent.iter().all(|e| e == &sent[0]),
        "the v2.19 binding goes on, one body: {} SUBMITs",
        sent.len()
    );
    // Its file now holds a built body: in the v2.19 form, that body names the peer_id.
    let built = t.m.files.get(&FileId::Binding).expect("kept").clone();
    let read = files::read_binding(&P, &built).expect("the v2.20 form");
    assert!(read.built.is_some(), "a body built");
    let old = v2_19_form(&built);
    let another = [0xEE; 16];
    assert_eq!(
        files::read_binding_at(&P, &old, &another)
            .expect("the v2.19 form")
            .0
            .peer_id,
        t.me,
        "the built body's peer_id, not the reader's"
    );
}
