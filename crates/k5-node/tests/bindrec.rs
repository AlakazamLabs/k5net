//! The reference's records of a machine's own binding, replayed on a real node (control
//! §3.4, drafts 133 and 134): CN192 (`node-binding-refused`), CN193
//! (`node-binding-given-up-on-a-word`), CN194 (`node-rotation-withdrawn`) and CN195
//! (`node-binding-answer-without-entry`).
//!
//! The records are of names, not bytes: they say when M builds, signs and submits, what
//! it is answered, and what it applies. One real node is M (member `alpha`), with a
//! session with its hub. The test is the hub, the signer and the operator, and it does
//! what the record's lines say, in their order, second by second: it gives M the
//! commands, the answers and the entries of each second, and stops and starts it.
//!
//! **What is compared, in every second from 0 s to the end of the case's run:** the
//! `SUBMIT`s M sent in that second against the record's submissions of that second (as
//! many, each the body the record names: built on the head it names, with M's counter
//! and new keys, signed by M's device key; a body named again is the same entry);
//! when M says its binding is applied; M's chain; what M answers an operator who asks
//! for a second rotation, and whether one may begin; that a withdrawn rotation keeps its
//! keys or ends in the second the record says; and, at the record's sample seconds, the
//! keys an INIT is answered for and the key M initiates with.
//!
//! **Those last two are read from what the node tells the daemon,** not from K5P: K' is
//! answered from the rotation's start until the node says the withdrawn binding is over
//! (`OwnBindingOver`) or M is removed, and M initiates with K' once the node has said
//! its binding is applied (`OwnBinding`). "Its old keys kept until" is that second plus
//! 86,400. **Not compared:** the signer's alarms, which are the signer's.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::json::{self, Json};
use judge::timecase::Kc;
use judge::{CoSigner, Token, hybrid, hybrid_sign, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change, SignedEntry};
use k5control::file::Message;
use k5control::frames::Frame;

use k5node::{Answer, Command, Input, PeerId, Role};
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const ENTRY: u8 = 0x12;
const SUBMIT: u8 = 0x17;

/// alpha's device key's seed in the test world.
const ALPHA_DEVICE: [u8; 32] = [0x26; 32];

/// M, its hub, and the world that co-signs.
struct T {
    kc: Kc,
    m: Host,
    hub: PeerId,
    me: PeerId,
    /// The new static keys, K'.
    s: [u8; 32],
    ek_s: Box<[u8; 1184]>,
    next_id: u64,
    /// The session's number with the hub: one more at each start.
    session: u32,
}

impl T {
    /// M started with `top` and `est` 1,000 and a session with its hub.
    fn new() -> T {
        let kc = world(&["HUBS 1"]);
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
            session: 1,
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

    /// A second rotation asked, with other keys.
    fn second_rotation(&mut self) -> Answer {
        let (s, ek_s) = self.kc.world.key("kx");
        self.command(Command::Rotate { s: &s, ek_s: &ek_s })
    }

    /// Whether the node holds a rotation that has not ended, by its status.
    fn pending(&mut self) -> bool {
        match self.command(Command::Status) {
            Answer::Done(text) => text.contains("binding counter"),
            other => panic!("the status: {other:?}"),
        }
    }

    /// The `SUBMIT`s M sent since the last look, as entries.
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

    /// The hub passes on the signer's answer to this body.
    fn answer(&mut self, entry: &SignedEntry, code: u8) {
        let id = entry.body.entry_id(&P);
        let (ctype, body) = Frame::SubmitResult { entry_id: id, code }.encode();
        let (hub, session) = (self.hub, self.session);
        self.m.frame(hub, session, ctype, &body);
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

    /// Another machine's entry, which changes nothing M's binding touches: the world's
    /// head moves to it and a hub gives it to M.
    fn move_head(&mut self) {
        let mut leases = self.kc.world.state.leases;
        leases[3] = leases[3].saturating_add(1);
        let bytes = self.entry(&Change::SetLeases(leases));
        self.give_entry(&bytes);
        assert_eq!(
            self.head(),
            self.kc.world.chain.last().unwrap().body.entry_id(&P),
            "M applied it"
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

    fn head(&self) -> [u8; 32] {
        self.m.node.machine().expect("a running node").log().head()
    }

    /// Whether M is in its own roster.
    fn in_roster(&self) -> bool {
        let state = self.m.node.machine().expect("a running node").log().state();
        state.members.iter().any(|m| m.peer_id == self.me)
    }

    /// alpha's `counter` in the world's state.
    fn counter(&self) -> u64 {
        let members = &self.kc.world.state.members;
        members
            .iter()
            .find(|m| m.peer_id == self.me)
            .expect("alpha")
            .counter
    }

    fn said(&self, what: &str) -> usize {
        self.m.trace.iter().filter(|t| t.starts_with(what)).count()
    }
}

/// The name before a body's description: `B1` of `B1 (on E5, counter 5, K')`.
fn name_of(text: &str) -> &str {
    text.split(' ').next().expect("a name")
}

/// The head a body's description names: `E5` of `B1 (on E5, counter 5, K')`.
fn on_of(text: &str) -> &str {
    let at = text.find("(on ").expect("a body's head") + 4;
    text[at..].split(',').next().expect("a head's name")
}

/// One case of a record, replayed to the second `end`.
fn replay(record: &str, case: &str, end: u64) {
    let file = json::vector(record);
    let case_json = file.get("cases").get(case);
    let lines: Vec<&[Json]> = case_json
        .get("lines (t, who, what)")
        .list()
        .iter()
        .map(Json::list)
        .collect();
    let submissions: Vec<&[Json]> = case_json
        .get("submissions (t, body, SUBMIT_RESULT)")
        .list()
        .iter()
        .map(Json::list)
        .collect();
    let samples: Vec<&[Json]> = case_json
        .get("INIT answered for, and the key it initiates with (t, keys, initiates with)")
        .list()
        .iter()
        .map(Json::list)
        .collect();
    let last_named = lines
        .iter()
        .chain(&submissions)
        .chain(&samples)
        .map(|row| row[0].number())
        .max()
        .expect("a line");
    assert!(
        last_named <= end,
        "{record} {case}: the run ends at {end} s"
    );
    let tag = format!("{record} {case}");

    let mut t = T::new();
    // The record's 0 s is 30 seconds into one of M's minutes: what M saves every minute
    // is then not saved in the second a record stops it, and only the stop's own save
    // can carry a wait across (CN193 (a)).
    t.m.quiet(30);
    let counter = t.counter() + 1;
    // The names the record gives: a head or a body, and the entry it is.
    let mut heads: Vec<(String, [u8; 32])> = vec![("E5".to_string(), t.head())];
    let mut bodies: Vec<(String, SignedEntry)> = Vec::new();
    let mut chain: Vec<String> = vec!["E5".to_string()];
    let mut applied_at: Option<u64> = None;
    // The first rotation, as the daemon is told of it.
    let (mut began, mut removed) = (false, false);
    let mut off = false;
    let mut stopped_at = 0;
    // A sample at 0 s that names K alone, before another at 0 s, is of the moment
    // before the rotation.
    let before = samples.len() > 1
        && samples[0][0].number() == 0
        && samples[1][0].number() == 0
        && samples[0][1].list().len() == 1;
    if before {
        assert_eq!(samples[0][2].text(), "K", "{tag}: before the rotation");
    }
    if lines
        .iter()
        .any(|row| row[2].text().starts_with("its device key cannot be had"))
    {
        t.m.device_seed = None;
    }

    for now in 0..=end {
        if now > 0 && !off {
            t.m.quiet(1);
        }
        let mut sent: Vec<SignedEntry> = if off { Vec::new() } else { t.submits() };
        for row in lines.iter().filter(|row| row[0].number() == now) {
            let (who, what) = (row[1].text(), row[2].text());
            let extra = |i: usize| row[3 + i].text();
            let last = row.last().expect("a line").text();
            if who != "M" {
                // The signer's and the hub's doings reach M by M's own lines.
                continue;
            }
            if what.starts_with("makes K'") {
                let answer = t.rotate();
                assert!(matches!(answer, Answer::Done(_)), "{tag}: {answer:?}");
                began = true;
            } else if what == "builds" {
                let (name, on) = (name_of(extra(0)), on_of(extra(0)));
                let head = heads
                    .iter()
                    .find(|(n, _)| n == on)
                    .unwrap_or_else(|| panic!("{tag}: no head named {on}"))
                    .1;
                let built = sent
                    .iter()
                    .find(|e| e.body.prev == head && bodies.iter().all(|(_, b)| b != *e))
                    .unwrap_or_else(|| panic!("{tag}: at {now} s M built no body on {on}"))
                    .clone();
                match built.body.change(&P).expect("a change") {
                    Change::Binding {
                        peer_id,
                        counter: c,
                        s,
                        ek_s,
                        ..
                    } => {
                        assert_eq!(peer_id, t.me, "{tag}: {name} is M's own");
                        assert_eq!(c, counter, "{tag}: {name}'s counter");
                        assert_eq!((s, ek_s), (t.s, t.ek_s.clone()), "{tag}: {name}'s keys");
                    }
                    other => panic!("{tag}: {name} is not a binding: {other:?}"),
                }
                built
                    .verify_device(hybrid(0x26).public())
                    .expect("signed with M's device key");
                assert!(built.cosign.is_none() && built.approvals.is_empty());
                bodies.push((name.to_string(), built));
            } else if what == "submits" {
                let name = extra(0);
                let body = bodies
                    .iter()
                    .find(|(n, _)| n == name)
                    .unwrap_or_else(|| panic!("{tag}: {name} was not built"))
                    .1
                    .clone();
                if let Some(code) = last.strip_prefix(": SUBMIT_RESULT ") {
                    t.answer(&body, code.parse().expect("a code"));
                } else {
                    assert!(last.contains("no answer reaches it"), "{tag}: {last}");
                }
            } else if what == "applies" {
                let name = extra(0);
                if name.starts_with('E') {
                    t.move_head();
                    heads.push((name.to_string(), t.head()));
                    chain.push(name.to_string());
                } else {
                    let body = bodies
                        .iter()
                        .find(|(n, _)| n == name)
                        .unwrap_or_else(|| panic!("{tag}: {name} was not built"))
                        .1
                        .clone();
                    let bytes = t.cosigned(&body);
                    t.give_entry(&bytes);
                    assert_eq!(t.head(), body.body.entry_id(&P), "{tag}: {name} applied");
                    chain.push(name.to_string());
                }
            } else if what.starts_with("stops (") {
                t.m.give(Input::Shutdown);
                off = true;
                stopped_at = now;
            } else if what.starts_with("starts:") {
                t.m.ms += (now - stopped_at) * 1000;
                t.m.crash();
                t.session += 1;
                let (hub, session) = (t.hub, t.session);
                t.m.session_up(hub, session);
                off = false;
                assert!(
                    t.pending(),
                    "{tag}: the rotation is still held after the start"
                );
            } else if what.starts_with("the operator withdraws the rotation") {
                let answer = t.command(Command::RotateCancel);
                assert!(matches!(answer, Answer::Done(_)), "{tag}: {answer:?}");
            } else if what.starts_with("K' is kept") {
                assert_eq!(t.said("OwnBindingOver"), 0, "{tag}: K' kept at {now} s");
                assert!(t.pending(), "{tag}: the rotation has not ended at {now} s");
            } else if what.starts_with("the withdrawn rotation ends") {
                assert_eq!(t.said("OwnBindingOver"), 1, "{tag}: over at {now} s");
            } else if what.starts_with("a rotation asked: refused") {
                let answer = t.second_rotation();
                assert!(matches!(answer, Answer::Refused(_)), "{tag}: {answer:?}");
            } else if what == "may a new rotation begin:" {
                assert_eq!(
                    !t.pending(),
                    extra(0) == "True",
                    "{tag}: may a new rotation begin at {now} s"
                );
            } else if what.starts_with("accepts an entry that removes it") {
                let me = t.me;
                let removal = t.entry(&Change::Remove(me));
                t.give_entry(&removal);
                assert!(!t.in_roster(), "{tag}: M is removed");
            } else if what.starts_with("submits again at")
                || what.starts_with("submits nothing more while its head is")
                || what.starts_with("its device key cannot be had")
            {
                // Said of what the seconds after it show.
            } else {
                panic!("{tag}: a line this replay does not know: {what}");
            }
            if !off {
                sent.extend(t.submits());
            }
        }
        removed = removed || !t.in_roster();
        let over = t.said("OwnBindingOver") > 0;
        if applied_at.is_none() && t.said("OwnBinding {") > 0 {
            applied_at = Some(now);
        }
        // This second's submissions, by name.
        let named: Vec<&str> = sent
            .iter()
            .map(|e| {
                bodies
                    .iter()
                    .find(|(_, b)| b == e)
                    .unwrap_or_else(|| panic!("{tag}: at {now} s M sent a body no line names"))
                    .0
                    .as_str()
            })
            .collect();
        let want: Vec<&str> = submissions
            .iter()
            .filter(|row| row[0].number() == now)
            .map(|row| name_of(row[1].text()))
            .collect();
        assert_eq!(named, want, "{tag}: what M submitted at {now} s");
        // The keys, as the node has told the daemon.
        for (i, row) in samples.iter().enumerate() {
            if row[0].number() != now || (before && i == 0) {
                continue;
            }
            let answered: Vec<&str> = row[1].list().iter().map(Json::text).collect();
            let mine: Vec<&str> = match (removed, began && !over) {
                (true, _) => vec![],
                (false, true) => vec!["K", "K'"],
                (false, false) => vec!["K"],
            };
            assert_eq!(mine, answered, "{tag}: INITs answered for at {now} s");
            let initiates = match (removed, applied_at.is_some()) {
                (true, _) => None,
                (false, true) => Some("K'"),
                (false, false) => Some("K"),
            };
            let wants = match &row[2] {
                Json::Null => None,
                key => Some(key.text()),
            };
            assert_eq!(
                initiates, wants,
                "{tag}: the key it initiates with at {now} s"
            );
        }
    }

    let applied = match case_json.get("M applied its binding at") {
        Json::Null => None,
        at => Some(at.number()),
    };
    assert_eq!(applied_at, applied, "{tag}: when M applied its binding");
    let until = match case_json.get("its old keys kept until") {
        Json::Null => None,
        at => Some(at.number()),
    };
    assert_eq!(
        applied_at.map(|at| at + 86_400),
        until,
        "{tag}: its old keys kept until"
    );
    let want: Vec<&str> = case_json
        .get("M's chain from E5")
        .list()
        .iter()
        .map(Json::text)
        .collect();
    assert_eq!(chain, want, "{tag}: M's chain from E5");
    assert_eq!(
        t.said("OwnBinding {"),
        usize::from(applied.is_some()),
        "{tag}: applied is said once, or never"
    );
}

/// CN192 (a) on the reference's record: code 1, and a hub gives M E6 at 10 s.
#[test]
fn cn192_a_on_the_references_record() {
    replay("node/node-binding-refused", "(a)", 200);
}

/// CN192 (b) on the reference's record: code 7, and the same body 3,600 s later.
#[test]
fn cn192_b_on_the_references_record() {
    replay("node/node-binding-refused", "(b)", 3_700);
}

/// CN192 (c) on the reference's record: code 8, and the same body 60 s later.
#[test]
fn cn192_c_on_the_references_record() {
    replay("node/node-binding-refused", "(c)", 200);
}

/// CN193 (a) on the reference's record: a restart 3,000 s after a code 7; the time off
/// does not count.
#[test]
fn cn193_a_on_the_references_record() {
    replay("node/node-binding-given-up-on-a-word", "(a)", 3_800);
}

/// CN193 (b) on the reference's record: withdrawn at 100 s, its keys kept until M
/// applies E6 at 200 s.
#[test]
fn cn193_b_on_the_references_record() {
    replay("node/node-binding-given-up-on-a-word", "(b)", 3_800);
}

/// CN193 (c) on the reference's record: an entry removes M.
#[test]
fn cn193_c_on_the_references_record() {
    replay("node/node-binding-given-up-on-a-word", "(c)", 3_800);
}

/// CN194 (a) on the reference's record: nothing was submitted, so the withdrawal ends
/// the rotation at once.
#[test]
fn cn194_a_on_the_references_record() {
    replay("node/node-rotation-withdrawn", "(a)", 200);
}

/// CN194 (b) on the reference's record: withdrawn at 30 s and applied at 40 s: the
/// rotation has happened.
#[test]
fn cn194_b_on_the_references_record() {
    replay("node/node-rotation-withdrawn", "(b)", 200);
}

/// CN194 (c) on the reference's record: a second rotation while the withdrawn one has
/// not ended.
#[test]
fn cn194_c_on_the_references_record() {
    replay("node/node-rotation-withdrawn", "(c)", 200);
}

/// CN194 (d) on the reference's record: a restart keeps the withdrawn mark.
#[test]
fn cn194_d_on_the_references_record() {
    replay("node/node-rotation-withdrawn", "(d)", 200);
}

/// CN195 on the reference's record: an answer of 0 that no entry follows.
#[test]
fn cn195_on_the_references_record() {
    replay("node/node-binding-answer-without-entry", "the run", 200);
}
