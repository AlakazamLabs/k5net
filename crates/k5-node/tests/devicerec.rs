//! The reference's record of a machine whose device key is replaced, replayed on a real
//! node (control §3.4, draft 136; interface v2.20): CN196 (`node-device-key-replaced`).
//!
//! The record is of names, not bytes. One real node is M (member `alpha`), with a
//! session with its hub H and one with a member Q (`bravo`). Its device key D is the
//! world's for `alpha`; its next key D' and the other key D'' are two more. The test is
//! the hub, the approvers, the signer and the daemon, and does what the record's lines
//! say, in their order, second by second.
//!
//! **What the daemon does here, as the interface has it:** when the node says
//! `OwnDeviceReplaced` it makes D' its device key and starts again as that machine: the
//! node is started with the new `peer_id`, no next key and D' to sign with. That is the
//! record's "it is P(D'); D' is its device key; the old private key erased".
//!
//! **Compared with the record, in every second from 0 s to 300 s:** the `SUBMIT`s M sent
//! in that second against the record's submissions of that second (as many, each the
//! body the record names: built on the head it names, with the counter of M's record
//! plus one and the new static keys, naming M's `peer_id` of that moment and signed by
//! its device key of that moment); that the replacement is said in the second the
//! record has M apply the entry, once, last in its step, with a `Forget` for H and for
//! Q before it; in (b) that the start says it again before any `Admit`; in (c) the
//! alarm, and that nothing is said of a replacement; in (d) that the pending binding's
//! file is gone in that second; and at 150 s whether Q is admitted to M, and as which
//! machine. At the end: M's chain from E5 (the `0x04` is E6, the head (d)'s second
//! binding is built on), M's `peer_id`, whether it is removed, and whether it still has
//! a next key.
//!
//! **Not compared:** the private keys and pair keys M holds, which are the daemon's and
//! its key file's; that the handshake of 150 s names no pair key, which is K5P's; and
//! the signer's alarms, which are the signer's.
//!
//! **Beside the record, in (c):** in the step that removes it M forgets its hub as well
//! as Q and admits no one (control §6.3 rule 6, draft 139; the record's own case of it
//! is CN198 (b), replayed in `removed.rs`).

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::json::{self, Json};
use judge::timecase::Kc;
use judge::{CoSigner, Token, hybrid, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change, SignedEntry};
use k5control::file::Message;
use k5control::frames::Frame;
use k5control::state::peer_id;
use k5node::{Answer, Command, FileId, Input, PeerId, Role};
use sim::setup::{disk, member, world};
use sim::{Host, P};

const ENTRY: u8 = 0x12;
const SUBMIT: u8 = 0x17;

/// The seeds of M's device keys: D (alpha's in the test world), D' and D''.
const D: u8 = 0x26;
const D_NEXT: u8 = 0x30;
const D_OTHER: u8 = 0x31;

/// M, its hub, the member Q, and the world that approves and co-signs.
struct T {
    kc: Kc,
    m: Host,
    hub: PeerId,
    q: PeerId,
    /// P(D) and P(D').
    old: PeerId,
    new: PeerId,
    /// The seed of the device key M signs with now.
    device: u8,
    /// The new static keys, K'.
    s: [u8; 32],
    ek_s: Box<[u8; 1184]>,
    next_id: u64,
    session: u32,
}

impl T {
    /// M started with D' as its next key, and a session with H and with Q.
    fn new() -> T {
        let kc = world(&["HUBS 1"]);
        let (hub, old, q) = (kc.hubs["ha"], member(&kc, "alpha"), member(&kc, "bravo"));
        let new = peer_id(&P, hybrid(D_NEXT).public());
        let mut m = Host::new(Role::Member, old, disk(&kc, Some((1_000, 1_000))));
        m.device_seed = Some([D; 32]);
        m.next = Some(new);
        m.start();
        m.session_up(hub, 1);
        m.session_up(q, 2);
        m.sent.clear();
        let (s, ek_s) = kc.world.key("kd");
        T {
            kc,
            m,
            hub,
            q,
            old,
            new,
            device: D,
            s,
            ek_s,
            next_id: 1,
            session: 2,
        }
    }

    fn rotate(&mut self) -> Answer {
        self.next_id += 1;
        let id = self.next_id;
        let (s, ek_s) = (self.s, self.ek_s.clone());
        self.m.give(Input::Command {
            id,
            cmd: Command::Rotate { s: &s, ek_s: &ek_s },
        });
        let (got, answer) = self.m.answers.last().expect("an answer").clone();
        assert_eq!(got, id, "the command's own answer");
        answer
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
        let (hub, session) = (self.hub, self.hub_session());
        self.m.frame(hub, session, ctype, &body);
    }

    /// The number of M's session with its hub: 1 before the switch, the one brought up
    /// after it since.
    fn hub_session(&self) -> u32 {
        if self.m.me == self.old { 1 } else { 3 }
    }

    /// The `0x04` that replaces M's device key by the key of `seed`: M's record as the
    /// roster holds it, with that device key and the `peer_id` it gives; approved by two
    /// tokens and co-signed. The world moves on to it.
    fn replacement(&mut self, seed: u8) -> Vec<u8> {
        let device = hybrid(seed).public().clone();
        let members = &self.kc.world.state.members;
        let mut record = members
            .iter()
            .find(|m| m.peer_id == self.old)
            .expect("alpha")
            .clone();
        record.device = device.clone();
        record.peer_id = peer_id(&P, &device);
        let change = Change::ReplaceMemberKey(self.old, Box::new(record));
        let state = self.kc.world.state.clone();
        let after = apply(&P, &state, &change).expect("the replacement applies");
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

    fn head(&self) -> [u8; 32] {
        self.m.node.machine().expect("a running node").log().head()
    }

    /// Whether the machine M is now is in its own roster.
    fn in_roster(&self) -> bool {
        let state = self.m.node.machine().expect("a running node").log().state();
        state.members.iter().any(|m| m.peer_id == self.m.me)
    }

    /// The `counter` of M's record, under the `peer_id` it has now, in the world's state.
    fn counter(&self) -> u64 {
        let members = &self.kc.world.state.members;
        members
            .iter()
            .find(|m| m.peer_id == self.m.me)
            .expect("M's record")
            .counter
    }

    fn said(&self) -> Vec<&String> {
        self.m
            .trace
            .iter()
            .filter(|t| t.starts_with("OwnDeviceReplaced"))
            .collect()
    }

    /// What the daemon does when the node has said `OwnDeviceReplaced`: D' is M's device
    /// key, and M starts again as P(D') with no next key.
    fn switch(&mut self) {
        self.m.me = self.new;
        self.m.next = None;
        self.m.device_seed = Some([D_NEXT; 32]);
        self.device = D_NEXT;
        self.m.trace.clear();
        self.m.crash();
        let hub = self.hub;
        self.m.session_up(hub, 3);
        self.session = 3;
    }
}

fn hex8(id: &PeerId) -> String {
    id.iter().take(8).map(|b| format!("{b:02x}")).collect()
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

/// One case of the record, replayed to 300 s.
fn replay(case: &str) {
    let file = json::vector("node/node-device-key-replaced");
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
    let end = 300;
    let tag = format!("CN196 {case}");
    assert!(
        lines
            .iter()
            .chain(&submissions)
            .all(|row| row[0].number() <= end),
        "{tag}: the run ends at {end} s"
    );

    let mut t = T::new();
    // The record's 0 s is 30 seconds into one of M's minutes, as in the binding records.
    t.m.quiet(30);
    // The names the record gives: a head or a body, and the entry it is.
    let mut heads: Vec<(String, [u8; 32])> = vec![("E5".to_string(), t.head())];
    // M's chain from E5, by name: a head M comes to hold is the next name.
    let mut chain: Vec<String> = vec!["E5".to_string()];
    let mut bodies: Vec<(String, SignedEntry)> = Vec::new();
    let mut entry_given = false;
    let (mut off, mut stopped_at) = (false, 0);
    let mut replaced_at: Option<u64> = None;
    let mut alarms_at: Vec<u64> = Vec::new();
    let mut asked_q_at: Option<(u64, PeerId)> = None;
    let mut all_named: Vec<(u64, String)> = Vec::new();

    for now in 0..=end {
        if now > 0 && !off {
            t.m.quiet(1);
        }
        let mut sent: Vec<SignedEntry> = if off { Vec::new() } else { t.submits() };
        let alarms_before = t.m.alarms.len();
        for row in lines.iter().filter(|row| row[0].number() == now) {
            let (who, what) = (row[1].text(), row[2].text());
            let extra = |i: usize| row[3 + i].text();
            let last = row.last().expect("a line").text();
            if who != "M" {
                // The signer's doings reach M by M's own lines.
                continue;
            }
            if what.starts_with("makes K'") {
                let answer = t.rotate();
                assert!(matches!(answer, Answer::Done(_)), "{tag}: {answer:?}");
            } else if what == "builds" {
                let (name, on) = (name_of(extra(0)), on_of(extra(0)));
                let head = heads
                    .iter()
                    .find(|(n, _)| n == on)
                    .unwrap_or_else(|| panic!("{tag}: no head named {on}"))
                    .1;
                sent.extend(t.submits());
                let built = sent
                    .iter()
                    .find(|e| e.body.prev == head && bodies.iter().all(|(_, b)| b != *e))
                    .unwrap_or_else(|| panic!("{tag}: at {now} s M built no body on {on}"))
                    .clone();
                match built.body.change(&P).expect("a change") {
                    Change::Binding {
                        peer_id: named,
                        counter,
                        s,
                        ek_s,
                        ..
                    } => {
                        assert_eq!(named, t.m.me, "{tag}: {name} is M's own, as it is now");
                        assert_eq!(
                            counter,
                            t.counter() + 1,
                            "{tag}: {name}'s counter is its record's plus one"
                        );
                        assert_eq!((s, ek_s), (t.s, t.ek_s.clone()), "{tag}: {name}'s keys");
                    }
                    other => panic!("{tag}: {name} is not a binding: {other:?}"),
                }
                built
                    .verify_device(hybrid(t.device).public())
                    .expect("signed with the device key M has now");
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
                let code = last
                    .strip_prefix(": SUBMIT_RESULT ")
                    .unwrap_or_else(|| panic!("{tag}: {last}"));
                t.answer(&body, code.parse().expect("a code"));
            } else if what.starts_with("submits again at") {
                // Said of what the seconds after it show.
            } else if what.starts_with("applies the 0x04 in what it keeps, and stops") {
                // (b): the entry is applied and on the disk; M stops before the daemon
                // has taken D' up.
                let bytes = t.replacement(D_NEXT);
                t.give_entry(&bytes);
                entry_given = true;
                heads.push(("E6".to_string(), t.head()));
                assert_eq!(t.said().len(), 1, "{tag}: said in the step of the apply");
                off = true;
                stopped_at = now;
            } else if what.starts_with("starts:") {
                assert!(
                    what.contains("no longer in the roster and its next key's is"),
                    "{tag}: {what}"
                );
                t.m.trace.clear();
                t.m.ms += (now - stopped_at) * 1000;
                t.m.crash();
                off = false;
                assert_eq!(t.said().len(), 1, "{tag}: the start says it again");
                let said =
                    t.m.trace
                        .iter()
                        .position(|l| l.starts_with("OwnDeviceReplaced"))
                        .expect("said");
                assert!(
                    t.m.trace
                        .iter()
                        .position(|l| l.starts_with("Admit {"))
                        .is_none_or(|admit| said < admit),
                    "{tag}: before the start's Admits: {:?}",
                    t.m.trace
                );
            } else if what.starts_with("applies the 0x04: it is P(D')") {
                if !entry_given {
                    let bytes = t.replacement(D_NEXT);
                    t.m.trace.clear();
                    t.m.forgot.clear();
                    t.give_entry(&bytes);
                    entry_given = true;
                    heads.push(("E6".to_string(), t.head()));
                    assert!(
                        t.m.trace
                            .last()
                            .is_some_and(|l| l.starts_with("OwnDeviceReplaced")),
                        "{tag}: last in its step: {:?}",
                        t.m.trace
                    );
                    // "sessions S1, S2 erased; its pair keys start again" is the daemon's
                    // restart as the new machine (`switch` below), which ends every
                    // session of the process, and its key file's rewrite. Of the node:
                    // the member Q is forgotten in the step of the apply.
                    assert!(
                        t.m.forgot.contains(&t.q),
                        "{tag}: Q is forgotten in the step of the apply"
                    );
                }
                assert_eq!(
                    t.said(),
                    vec![&format!("OwnDeviceReplaced {{ {} }}", hex8(&t.new))],
                    "{tag}: said once, with P(D')"
                );
                replaced_at = Some(now);
                t.switch();
                assert!(
                    t.said().is_empty(),
                    "{tag}: nothing said as the new machine"
                );
                assert!(t.in_roster(), "{tag}: P(D') is in M's roster");
            } else if what.starts_with("its pending rotation names P(D), no longer in the roster") {
                assert!(
                    !t.m.files.contains_key(&FileId::Binding),
                    "{tag}: the pending binding's file is gone at {now} s"
                );
            } else if what.starts_with("a handshake with Q as P(D')") {
                assert_eq!(t.m.me, t.new, "{tag}: as P(D')");
                assert!(
                    t.m.admits.contains_key(&t.q),
                    "{tag}: Q is admitted to M as the new machine at {now} s"
                );
                asked_q_at = Some((now, t.m.me));
                let q = t.q;
                t.session += 1;
                t.m.session_up(q, t.session);
            } else if what.starts_with("ALARM: a 0x04 names a device key it does not hold") {
                let bytes = t.replacement(D_OTHER);
                t.m.trace.clear();
                t.m.forgot.clear();
                t.give_entry(&bytes);
                entry_given = true;
                heads.push(("E6".to_string(), t.head()));
                assert!(t.said().is_empty(), "{tag}: nothing said of a replacement");
                assert!(!t.in_roster(), "{tag}: M is removed");
                assert!(
                    t.m.forgot.contains(&t.q) && t.m.forgot.contains(&t.hub),
                    "{tag}: Q and H are forgotten in the step of the removal"
                );
                assert!(
                    t.m.admits.is_empty(),
                    "{tag}: a removed machine admits no one"
                );
            } else if what.starts_with("no handshake with Q: removed") {
                assert!(
                    !t.m.admits.contains_key(&t.q),
                    "{tag}: Q is not admitted to a removed machine at {now} s"
                );
                assert!(!t.in_roster(), "{tag}: M is removed");
            } else {
                panic!("{tag}: a line this replay does not know: {what}");
            }
            if !off {
                sent.extend(t.submits());
            }
        }
        if t.m.alarms[alarms_before..]
            .iter()
            .any(|a| a.contains("device key"))
        {
            alarms_at.push(now);
        }
        // A head M holds now and did not before is the next entry of its chain.
        if !off {
            let head = t.head();
            if let Some((name, _)) = heads.iter().find(|(_, h)| *h == head) {
                if chain.last() != Some(name) {
                    chain.push(name.clone());
                }
            } else {
                panic!("{tag}: at {now} s M holds a head the replay gave no name");
            }
        }
        // This second's submissions, by name.
        let named: Vec<String> = sent
            .iter()
            .map(|e| {
                bodies
                    .iter()
                    .find(|(_, b)| b == e)
                    .map(|(n, _)| n.clone())
                    .unwrap_or_else(|| panic!("{tag}: at {now} s M submitted a body with no name"))
            })
            .collect();
        let want: Vec<String> = submissions
            .iter()
            .filter(|row| row[0].number() == now)
            .map(|row| name_of(row[1].text()).to_string())
            .collect();
        assert_eq!(named, want, "{tag}: the submissions of {now} s");
        all_named.extend(named.into_iter().map(|n| (now, n)));
    }

    // M's chain: the `0x04` is E6 on E5, applied at M in every case, (c)'s too.
    let want: Vec<String> = case_json
        .get("M's chain from E5")
        .list()
        .iter()
        .map(|name| name.text().to_string())
        .collect();
    assert_eq!(chain, want, "{tag}: M's chain from E5");
    // M at the end.
    let at_the_end = case_json.get("M at the end");
    let want_new = match at_the_end.get("peer_id").text() {
        "P(D')" => true,
        "P(D)" => false,
        other => panic!("{tag}: a peer_id the replay does not know: {other}"),
    };
    assert_eq!(t.m.me == t.new, want_new, "{tag}: M's peer_id at the end");
    assert_eq!(
        !t.in_roster(),
        matches!(at_the_end.get("removed"), Json::Bool(true)),
        "{tag}: whether M is removed at the end"
    );
    assert_eq!(
        t.m.next.is_some(),
        !matches!(at_the_end.get("next key"), Json::Null),
        "{tag}: whether M still has a next key"
    );
    assert_eq!(
        replaced_at.is_some(),
        want_new,
        "{tag}: the replacement was said"
    );
    // The alarms.
    let want: Vec<u64> = case_json
        .get("alarms")
        .list()
        .iter()
        .map(|row| row.list()[0].number())
        .collect();
    assert_eq!(
        alarms_at, want,
        "{tag}: M's alarms of its device key, by second"
    );
    // The handshake with Q at 150 s.
    match case_json.get("the handshake with Q at 150 s (t, peer, as, the pair key it names)") {
        Json::Null => assert!(asked_q_at.is_none(), "{tag}: no handshake with Q"),
        row => {
            let row = row.list();
            assert_eq!(
                (row[1].text(), row[2].text()),
                ("Q", "P(D')"),
                "{tag}: the record's handshake"
            );
            assert_eq!(
                asked_q_at,
                Some((row[0].number(), t.new)),
                "{tag}: Q admitted to P(D') in the record's second"
            );
        }
    }
}

#[test]
fn cn196_a_on_the_references_record() {
    replay("(a)");
}

#[test]
fn cn196_b_on_the_references_record() {
    replay("(b)");
}

#[test]
fn cn196_c_on_the_references_record() {
    replay("(c)");
}

#[test]
fn cn196_d_on_the_references_record() {
    replay("(d)");
}
