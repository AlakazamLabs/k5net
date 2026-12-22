//! A machine that is not in the roster it holds (control §6.3 rule 6, draft 139; row
//! CN198): the reference's record `node-not-in-its-roster`, replayed on a real node, and
//! this crate's own cases beside it.
//!
//! The record runs on the reference's two-machine K5P clock: the removed machine and one
//! peer, from 0 s to 5 s. One real node is the removed machine: the member `alpha` (M)
//! or the hub `ha` (G). Its peer is a hub or the member `bravo` (Q). The test is the
//! peer, the approvers, the signer and the daemon. The node's clock goes by whole
//! seconds, so each of the record's instants is taken in its second.
//!
//! **Compared with the record, in every case:**
//! - the line "it is removed from the roster it holds (…)": in that second the node is
//!   given the entry the line names (a `0x02`, or a `0x04` that names a key it does not
//!   hold), and in that step it says `Forget` once for every peer it admitted, its hubs
//!   included, and admits no one;
//! - the lines "erased the normal session …" and "erased its pair keys and its hint with
//!   the peer", and the record's sessions "erased by the end" and its "pair key, hint"
//!   at the end: the peer's `Forget` in that same second. A `Forget` is what has K5P
//!   erase the sessions, the pair keys and the hint (K5P §2), which are the daemon's;
//! - "the removed machine's admit for its peer (t, answer)": whether the node admits the
//!   peer in the second before and the second after each instant;
//! - an `INIT` the peer sent that the record drops at K5P §4.1 step 6 ("admit says no"):
//!   the node admits no one in that second;
//! - the line "no handshake (something to send, no session)": the node has asked for no
//!   handshake, no join and no try as a member since the entry;
//! - the lines that say it is removed and admits no one, as many as the node says it
//!   (once); and "alarms at the removed machine", as many as the node's alarm of a
//!   replacement by a key it was not given;
//! - (d): the removed machine's second `INIT` is a join's, with a new device key: a new
//!   node, which asks for the join in that second; "at 4 s M holds a roster that lists
//!   it" is the log it is given after `J_DONE`; and its join session is not ended.
//!
//! **Not compared:** K5P's own packets, indices and times within a second; what the
//! peer erases at its end; and the pair key and the hint themselves.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeSet;

use judge::json::{self, Json};
use judge::timecase::Kc;
use judge::{CoSigner, Token, hybrid, hybrid_sign, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5control::file::Message;
use k5control::frames::Frame;
use k5control::objects::{Invite, JoinKeys, JoinLine, normalize_code};
use k5control::state::{Member, peer_id};
use k5node::{Answer, Command, Input, PeerId, Role, SessionKind};
use k5p_crypto::Provider;
use k5roster::log::tokens_needed;
use sim::setup::{disk, member, world};
use sim::{Host, P};

const ENTRY: u8 = 0x12;
const INVITE: u8 = 0x19;
const J_NONCE: u8 = 0x21;
const J_DONE: u8 = 0x23;
const H1000: &str = "HB h1000 s1 1000 0 on";

/// The seeds of M's device keys: D (alpha's in the test world), its next key D' and
/// the key D'' it does not hold.
const D: u8 = 0x26;
const D_NEXT: u8 = 0x30;
const D_OTHER: u8 = 0x31;

/// What the node says once when it is not in the roster it holds.
const SAID: &str = "is removed and admits no one, a hub included";
/// The node's alarm of a replacement by a key it was not given (control §3.4).
const OTHER_KEY: &str = "replaced this machine's device key";

/// The machine that is removed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Removed {
    /// The member `alpha`.
    Member,
    /// The member `alpha`, holding a next device key.
    MemberWithNext,
    /// The hub `ha`.
    Hub,
}

/// The removed machine as a real node, with a session with its peer, and the world that
/// approves and co-signs.
struct T {
    kc: Kc,
    m: Host,
    me: PeerId,
    peer: PeerId,
    next_id: u64,
}

impl T {
    fn new(removed: Removed, peer_is_a_hub: bool) -> T {
        let kc = world(&["HUBS 2", H1000]);
        let me = match removed {
            Removed::Hub => kc.hubs["ha"],
            Removed::Member | Removed::MemberWithNext => member(&kc, "alpha"),
        };
        let peer = match (removed, peer_is_a_hub) {
            (_, false) => member(&kc, "bravo"),
            (Removed::Hub, true) => kc.hubs["hb"],
            (_, true) => kc.hubs["ha"],
        };
        let role = if removed == Removed::Hub {
            Role::Hub
        } else {
            Role::Member
        };
        let mut m = Host::new(role, me, disk(&kc, Some((1_000, 1_000))));
        if removed != Removed::Hub {
            m.device_seed = Some([D; 32]);
        }
        if removed == Removed::MemberWithNext {
            m.next = Some(peer_id(&P, hybrid(D_NEXT).public()));
        }
        m.start();
        assert!(m.ready.is_some(), "{:?}", m.alarms);
        m.session_up(peer, 1);
        T {
            kc,
            m,
            me,
            peer,
            next_id: 1,
        }
    }

    /// The entry that removes this machine: a `0x02`.
    fn removal(&mut self) -> Vec<u8> {
        let me = self.me;
        entry(&mut self.kc, &Change::Remove(me))
    }

    /// The `0x04` that replaces M's device key by D'', which M does not hold.
    fn other_key(&mut self) -> Vec<u8> {
        let device = hybrid(D_OTHER).public().clone();
        let members = &self.kc.world.state.members;
        let mut record = members
            .iter()
            .find(|m| m.peer_id == self.me)
            .expect("alpha")
            .clone();
        record.device = device.clone();
        record.peer_id = peer_id(&P, &device);
        let change = Change::ReplaceMemberKey(self.me, Box::new(record));
        entry(&mut self.kc, &change)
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

    /// Whether the machine is in the roster it holds.
    fn listed(&self) -> bool {
        let state = self.m.node.machine().expect("a running node").log().state();
        state.members.iter().any(|m| m.peer_id == self.me)
            || state.hubs.iter().any(|h| h.peer_id == self.me)
    }
}

/// An entry with `change` on the world's head, approved by as many tokens as the change
/// needs and co-signed. The world moves on to it.
fn entry(kc: &mut Kc, change: &Change) -> Vec<u8> {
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
    let tokens = [Token::A, Token::B];
    let need = tokens_needed(&state, change);
    let signed = signed_entry(&state, body, &tokens[..need], None, CoSigner::Active);
    let bytes = signed.encode();
    kc.world.chain.push(signed);
    kc.world.state = after;
    bytes
}

/// How many of the node's effects, as it wrote them, begin with `what`.
fn said(host: &Host, what: &str) -> usize {
    host.trace.iter().filter(|t| t.starts_with(what)).count()
}

/// How many of the node's alarms hold `what`.
fn alarms(host: &Host, what: &str) -> usize {
    host.alarms.iter().filter(|a| a.contains(what)).count()
}

/// A time of the record in milliseconds: `1`, `2.5`, `0.004`.
fn ms_of(text: &str) -> u64 {
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    assert!(part.len() <= 3, "a time finer than a millisecond: {text}");
    let part = format!("{part:0<3}");
    whole.parse::<u64>().expect("seconds") * 1000 + part.parse::<u64>().expect("milliseconds")
}

/// One of the record's lines, `t=1.5 what`: its time in milliseconds and what it says.
fn line_of(line: &str) -> (u64, &str) {
    let rest = line
        .strip_prefix("t=")
        .expect("a line begins with its time");
    let (time, what) = rest.split_once(' ').expect("a time, then what");
    (ms_of(time), what)
}

/// The fields an invite fills in the record of the machine that joins again.
struct Filled {
    name: [u8; 32],
    role: u8,
    v4: [u8; 4],
    v6: [u8; 16],
}

fn filled() -> Filled {
    let mut name = [0u8; 32];
    name[..5].copy_from_slice(b"guest");
    let mut v6 = [0u8; 16];
    v6[..6].copy_from_slice(&[0x20, 0x01, 0x00, 0x02, 0x00, 0x00]);
    v6[6] = 0x40;
    v6[7] = 0x77;
    v6[15] = 1;
    Filled {
        name,
        role: 2,
        v4: [198, 18, 0, 177],
        v6,
    }
}

/// The machine that joins again: a new node with a new device key (delta's in the test
/// world), its join asked through `hub` and under way to the check code. The test is
/// the hub.
struct Again {
    host: Host,
    /// The join session's peer: the invite's principal.
    principal: PeerId,
    /// Its proposed record: the fields the invite fills are zero.
    record: Member,
}

fn join_again(kc: &mut Kc, hub: PeerId, ms: u64) -> Again {
    let mut record = kc.world.member("delta", "kd");
    record.name = [0; 32];
    record.role = 0;
    record.v4 = [0; 4];
    record.v6 = [0; 16];
    record.counter = 0;
    let mut host = Host::new(Role::Member, record.peer_id, Default::default());
    host.ms = ms;
    host.device_seed = Some([0x71; 32]);
    host.start();
    assert!(
        host.ready.is_none(),
        "a machine that has not joined holds no roster"
    );
    host.node.own_record(
        record.device.clone(),
        record.s,
        record.ek_s.clone(),
        record.suites,
    );
    host.node.seed(&[9; 32]);
    let hub_record = kc
        .world
        .state
        .hubs
        .iter()
        .find(|h| h.peer_id == hub)
        .expect("the hub")
        .clone();
    let mut addr = [0u8; 16];
    addr[10..].copy_from_slice(&[0xff, 0xff, 198, 18, 0, 1]);
    let network_id = kc.world.chain[0].body.entry_id(&P);
    let line = JoinLine {
        code: normalize_code("0123456789ABCDEFGHJK").expect("a code"),
        addr,
        port: 5000,
        hub_s: hub_record.s,
        network_id,
    };
    host.give(Input::Command {
        id: 1,
        cmd: Command::Join {
            line: &line.write(),
        },
    });
    assert!(
        matches!(&host.answers[0].1, Answer::Done(_)),
        "{:?}",
        host.answers
    );
    let keys = JoinKeys::derive(&P, &network_id, &line.code).expect("keys");
    let mut principal = [0u8; 16];
    principal[..8].copy_from_slice(&keys.invite_id);
    host.give(Input::SessionUp {
        peer: principal,
        session: 5,
        kind: SessionKind::Join,
        roster: (0, [0; 8]),
        join: None,
    });
    let fields = filled();
    let nonce = Frame::JNonce {
        n_a: [0x2B; 32],
        head: kc.world.chain.last().expect("a chain").body.entry_id(&P),
        name: fields.name,
        role: fields.role,
        v4: fields.v4,
        v6: fields.v6,
        hub: Change::SetHub(Box::new(hub_record)).encode().1,
    }
    .encode()
    .1;
    host.frame(principal, 5, J_NONCE, &nonce);
    Again {
        host,
        principal,
        record,
    }
}

/// The hub adds the record, says `J_DONE` and gives the whole log, the removal and the
/// add included.
fn done_and_the_log(again: &mut Again, kc: &mut Kc) {
    let fields = filled();
    let mut completed = again.record.clone();
    completed.name = fields.name;
    completed.role = fields.role;
    completed.v4 = fields.v4;
    completed.v6 = fields.v6;
    entry(kc, &Change::AddMember(Box::new(completed)));
    let epoch = kc.world.chain.last().expect("a chain").body.epoch;
    let principal = again.principal;
    again
        .host
        .frame(principal, 5, J_DONE, &Frame::JDone(epoch).encode().1);
    for signed in &kc.world.chain {
        again.host.frame(
            principal,
            5,
            ENTRY,
            &Frame::Entry(signed.encode()).encode().1,
        );
    }
}

/// One case of the record, replayed to 5 s.
fn replay(case: &str) {
    let file = json::vector("node/node-not-in-its-roster");
    let case_json = file.get("cases").get(case);
    let tag = format!("CN198 {case}");
    let (removed, peer_is_a_hub) = match case {
        "(a) M and its hub H" | "(d) after (a): M joins again" => (Removed::Member, true),
        "(a) M and a member Q" => (Removed::Member, false),
        "(b) M and its hub H: a 0x04 names a key M does not hold" => {
            (Removed::MemberWithNext, true)
        }
        "(c) a hub G and another hub H" => (Removed::Hub, true),
        "(c) a hub G and a member Q" => (Removed::Hub, false),
        other => panic!("a case this replay does not know: {other}"),
    };
    let end = 5;
    let lines: Vec<(u64, &str)> = case_json
        .get("the removed machine's lines")
        .list()
        .iter()
        .map(|line| line_of(line.text()))
        .collect();
    let inits: Vec<&[Json]> = case_json
        .get("INITs (t, by, what, dropped at the receiver)")
        .list()
        .iter()
        .map(Json::list)
        .collect();
    assert!(
        lines
            .iter()
            .all(|(at, _)| *at <= end * 1000 && at % 1000 == 0),
        "{tag}: the removed machine's lines are on whole seconds, to {end} s"
    );

    let mut t = T::new(removed, peer_is_a_hub);
    let peer = t.peer;
    let mut again: Option<Again> = None;
    // Whether the machine admits its peer, at the end of each second.
    let mut admits_at: Vec<bool> = Vec::new();
    let mut removed_at: Option<u64> = None;
    let mut forgot_at: Option<u64> = None;
    let mut joined_at: Option<u64> = None;

    for now in 0..=end {
        if now > 0 {
            t.m.quiet(1);
            if let Some(again) = &mut again {
                again.host.quiet(1);
            }
        }
        for (_, what) in lines.iter().filter(|(at, _)| *at == now * 1000) {
            if what.starts_with("it is removed from the roster it holds (") {
                assert!(
                    what.contains("it admits no one, a hub included"),
                    "{tag}: {what}"
                );
                let bytes = if what.contains("(an entry removes it (0x02))") {
                    t.removal()
                } else if what.contains("(a 0x04 replaces its device key by one it does not hold") {
                    t.other_key()
                } else {
                    panic!("{tag}: a cause this replay does not know: {what}");
                };
                let before: BTreeSet<PeerId> = t.m.admits.keys().copied().collect();
                assert!(before.contains(&peer), "{tag}: the peer was admitted");
                assert!(
                    t.kc.hubs
                        .values()
                        .all(|hub| hub == &t.me || before.contains(hub)),
                    "{tag}: every hub was admitted"
                );
                t.m.forgot.clear();
                t.m.trace.clear();
                t.give_entry(&bytes);
                assert!(!t.listed(), "{tag}: the entry is applied, and removes it");
                // In that step: a `Forget` for every peer it admitted, once each, and
                // nothing admitted.
                let forgot: BTreeSet<PeerId> = t.m.forgot.iter().copied().collect();
                assert_eq!(
                    forgot, before,
                    "{tag}: every peer forgotten: {:?}",
                    t.m.trace
                );
                assert_eq!(t.m.forgot.len(), before.len(), "{tag}: once each");
                assert_eq!(said(&t.m, "Admit {"), 0, "{tag}: {:?}", t.m.trace);
                assert!(t.m.admits.is_empty(), "{tag}: it admits no one");
                removed_at = Some(now);
                forgot_at = Some(now);
                // The daemon's part: K5P erases the session and says so.
                t.m.session_down(peer, 1);
            } else if what.starts_with("erased the normal session ")
                || what.starts_with("erased its pair keys and its hint with the peer")
            {
                assert_eq!(
                    forgot_at,
                    Some(now),
                    "{tag}: the peer's Forget, this second"
                );
            } else if what.starts_with("no handshake (something to send, no session)") {
                assert!(removed_at.is_some(), "{tag}: after the entry");
                assert!(t.m.handshakes.is_empty(), "{tag}: {:?}", t.m.handshakes);
                for asked in ["Handshake {", "JoinThrough", "TryAsMember"] {
                    assert_eq!(said(&t.m, asked), 0, "{tag}: {:?}", t.m.trace);
                }
                assert!(t.m.admits.is_empty(), "{tag}: it admits no one");
            } else {
                panic!("{tag}: a line this replay does not know: {what}");
            }
        }
        // An `INIT` of the removed machine after the entry is a join's, by a new node
        // with a new device key ((d)).
        for row in &inits {
            let (at, by) = (ms_of(row[0].text()), row[1].text());
            let after_it = removed_at.is_some_and(|then| at > then * 1000);
            if by == "removed" && after_it && at == now * 1000 {
                assert!(again.is_none(), "{tag}: one join");
                let joiner = join_again(&mut t.kc, peer, t.m.ms);
                assert_eq!(
                    said(&joiner.host, "JoinThrough"),
                    1,
                    "{tag}: it asks to join"
                );
                assert_ne!(joiner.record.peer_id, t.me, "{tag}: a new device key");
                again = Some(joiner);
                joined_at = Some(now);
            }
        }
        // "At 4 s M holds a roster that lists it (§9.2 step 7)": the second after the
        // join began.
        if joined_at.is_some_and(|then| now == then + 1) {
            let joiner = again.as_mut().expect("a join under way");
            assert!(
                file.get("what")
                    .text()
                    .contains(&format!("at {now} s M holds a roster that lists it")),
                "{tag}: the record's own second"
            );
            done_and_the_log(joiner, &mut t.kc);
            assert!(
                joiner.host.ready.is_some(),
                "{tag}: {:?}",
                joiner.host.alarms
            );
        }
        admits_at.push(match &again {
            Some(joiner) => joiner.host.admits.contains_key(&peer),
            None => t.m.admits.contains_key(&peer),
        });
    }
    let removed_at = removed_at.expect("the record removes the machine");

    // The record's admit for the peer: in the second before and the second after.
    let answers = case_json
        .get("the removed machine's admit for its peer (t, answer)")
        .list();
    assert!(!answers.is_empty(), "{tag}: the record gives an answer");
    for row in answers {
        let row = row.list();
        let (at, answer) = (ms_of(row[0].text()), row[1].text());
        let want = match answer {
            "yes" => true,
            "no" => false,
            other => panic!("{tag}: an answer this replay does not know: {other}"),
        };
        for second in [at / 1000, at.div_ceil(1000)] {
            let got = admits_at[usize::try_from(second).expect("a second")];
            assert_eq!(got, want, "{tag}: admit for the peer at {second} s");
        }
    }
    // The `INIT`s: one the peer sent that is dropped because admit says no; and the
    // removed machine's own after the entry, as many as the joins the nodes asked for.
    let mut own_after = 0;
    for row in &inits {
        let (at, by) = (ms_of(row[0].text()), row[1].text());
        assert_eq!(row[2].text(), "INIT", "{tag}");
        match (by, row.get(3)) {
            ("peer", Some(dropped)) => {
                assert!(
                    dropped.text().starts_with("dropped: 4.1/6 (admit says no)"),
                    "{tag}: {}",
                    dropped.text()
                );
                assert!(at >= removed_at * 1000, "{tag}: after the entry");
                let second = usize::try_from(at / 1000).expect("a second");
                assert!(!admits_at[second], "{tag}: admit is no at {second} s");
            }
            ("removed", None) if at >= removed_at * 1000 => own_after += 1,
            ("removed", None) => {}
            other => panic!("{tag}: an INIT this replay does not know: {other:?}"),
        }
    }
    let asked = again
        .as_ref()
        .map_or(0, |joiner| said(&joiner.host, "JoinThrough"));
    assert_eq!(
        asked, own_after,
        "{tag}: a handshake after the entry is a join's"
    );
    for what in ["Handshake {", "JoinThrough", "TryAsMember"] {
        assert_eq!(said(&t.m, what), 0, "{tag}: the removed node asks for none");
    }
    assert!(t.m.handshakes.is_empty(), "{tag}: {:?}", t.m.handshakes);

    // What it says: once that it is removed; and the alarm of the replacement as the
    // record has it. Nothing else.
    let says = lines
        .iter()
        .filter(|(_, what)| what.contains("it admits no one"))
        .count();
    assert_eq!(says, 1, "{tag}: the record says it once");
    assert_eq!(alarms(&t.m, SAID), says, "{tag}: {:?}", t.m.alarms);
    let alarmed = case_json.get("alarms at the removed machine").list().len();
    assert_eq!(alarms(&t.m, OTHER_KEY), alarmed, "{tag}: {:?}", t.m.alarms);
    assert_eq!(t.m.alarms.len(), says + alarmed, "{tag}: {:?}", t.m.alarms);
    if alarmed > 0 {
        let first = |what: &str| t.m.alarms.iter().position(|a| a.contains(what));
        assert!(
            first(OTHER_KEY) < first(SAID),
            "{tag}: the alarm, then that it is removed"
        );
    }

    // The sessions: a normal one is erased by the end (the `Forget`), a join's is not.
    let sessions = case_json
        .get("the removed machine's sessions (index, kind, Established at, erased by the end)")
        .list();
    for row in sessions {
        let row = row.list();
        match (row[1].text(), &row[3]) {
            ("normal", Json::Bool(true)) => assert_eq!(forgot_at, Some(removed_at), "{tag}"),
            ("join", Json::Bool(false)) => {
                let joiner = again.as_ref().expect("a join");
                assert!(
                    joiner.host.forgot.is_empty(),
                    "{tag}: {:?}",
                    joiner.host.forgot
                );
            }
            other => panic!("{tag}: a session this replay does not know: {other:?}"),
        }
    }
    let at_the_end = case_json
        .get("the removed machine at the end: pair key, hint")
        .list();
    assert!(
        matches!(at_the_end, [Json::Bool(false), Json::Null]),
        "{tag}: no pair key and no hint at the end: {at_the_end:?}"
    );
    assert_eq!(
        again.is_some(),
        case.starts_with("(d)"),
        "{tag}: only (d) joins again"
    );
}

#[test]
fn cn198_a_with_its_hub_on_the_references_record() {
    replay("(a) M and its hub H");
}

#[test]
fn cn198_a_with_a_member_on_the_references_record() {
    replay("(a) M and a member Q");
}

#[test]
fn cn198_b_on_the_references_record() {
    replay("(b) M and its hub H: a 0x04 names a key M does not hold");
}

#[test]
fn cn198_c_with_another_hub_on_the_references_record() {
    replay("(c) a hub G and another hub H");
}

#[test]
fn cn198_c_with_a_member_on_the_references_record() {
    replay("(c) a hub G and a member Q");
}

#[test]
fn cn198_d_on_the_references_record() {
    replay("(d) after (a): M joins again");
}

#[test]
fn the_record_has_these_six_cases() {
    let file = json::vector("node/node-not-in-its-roster");
    let Json::Object(cases) = file.get("cases") else {
        panic!("the cases are an object");
    };
    let names: Vec<&str> = cases.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "(a) M and its hub H",
            "(a) M and a member Q",
            "(b) M and its hub H: a 0x04 names a key M does not hold",
            "(c) a hub G and another hub H",
            "(c) a hub G and a member Q",
            "(d) after (a): M joins again",
        ]
    );
}

// ---------------------------------------------------------------------------------
// This crate's own cases: no record of the reference stands behind them.
// ---------------------------------------------------------------------------------

/// A removed machine that starts again finds itself so: it admits no one, its hubs
/// included. A member says once more that it is removed ("once" is once since its
/// start). A machine configured as a hub is stopped at its start, as before this rule,
/// with the alarm that the roster does not list it as a hub (interface v2.4): it does
/// not run, so it admits no one and holds no invite.
#[test]
fn a_removed_machine_that_starts_again_admits_no_one_and_says_it_once() {
    for removed in [Removed::Member, Removed::Hub] {
        let mut t = T::new(removed, true);
        let bytes = t.removal();
        t.give_entry(&bytes);
        assert_eq!(alarms(&t.m, SAID), 1, "{:?}", t.m.alarms);
        t.m.quiet(120);
        assert_eq!(alarms(&t.m, SAID), 1, "said once: {:?}", t.m.alarms);
        t.m.alarms.clear();
        t.m.trace.clear();
        t.m.crash();
        t.m.quiet(120);
        assert_eq!(said(&t.m, "Admit {"), 0, "{:?}", t.m.trace);
        assert!(t.m.admits.is_empty());
        assert!(t.m.handshakes.is_empty());
        assert_eq!(t.m.alarms.len(), 1, "one thing said: {:?}", t.m.alarms);
        if removed == Removed::Hub {
            assert!(
                t.m.ready.is_none(),
                "a hub the roster does not list is stopped"
            );
            assert_eq!(
                alarms(&t.m, "does not list it as a hub"),
                1,
                "{:?}",
                t.m.alarms
            );
        } else {
            assert!(t.m.ready.is_some(), "{:?}", t.m.alarms);
            assert_eq!(alarms(&t.m, SAID), 1, "{:?}", t.m.alarms);
        }
    }
}

/// A suspended machine is listed: the rule leaves it alone. (Its own rule is §7's.)
/// Here the plain case beside it: a machine that is listed goes on admitting its hubs
/// when another member is removed.
#[test]
fn a_listed_machine_goes_on_admitting_its_hubs_when_another_is_removed() {
    let mut t = T::new(Removed::Member, true);
    let other = member(&t.kc, "bravo");
    let bytes = entry(&mut t.kc, &Change::Remove(other));
    t.m.forgot.clear();
    t.give_entry(&bytes);
    assert!(t.listed());
    assert_eq!(t.m.forgot, [other], "only the removed member is forgotten");
    for hub in t.kc.hubs.values() {
        assert!(t.m.admits.contains_key(hub), "a hub stays admitted");
    }
    assert_eq!(alarms(&t.m, SAID), 0, "{:?}", t.m.alarms);
}

/// The invite of these cases, numbered: its id, nonce, key, name and addresses differ
/// by `n`.
fn the_invite(kc: &Kc, issuer: PeerId, n: u8) -> (Invite, [u8; 32]) {
    let join_psk = [n; 32];
    let mut name = [0u8; 32];
    name[..5].copy_from_slice(b"guest");
    name[5] = b'a' + (n & 0x0f);
    let mut v6 = [0u8; 16];
    v6[..6].copy_from_slice(&[0x20, 0x01, 0x00, 0x02, 0x00, 0x00]);
    v6[6] = 0x40;
    v6[7] = n;
    v6[15] = 1;
    let mut invite = Invite {
        network_id: kc.world.chain[0].body.entry_id(&P),
        invite_id: [n; 8],
        psk_commit: P.hash(&[b"k5p join commit", &join_psk[..]]),
        name,
        role: 2,
        v4: [198, 18, 0, n],
        v6,
        life: 300,
        epoch: 0,
        nonce: [n; 16],
        issuer,
        approval: (0, [0; 64]),
        signer_sig: Box::new([0; 3373]),
    };
    let index = kc
        .world
        .state
        .admin
        .iter()
        .position(|record| record == &Token::A.record())
        .expect("token A is in the admin list");
    invite.approval = (
        u8::try_from(index).expect("an index"),
        Token::A.sign(b"k5r invite", &invite.approved_part()),
    );
    invite.signer_sig = hybrid_sign(&hybrid(0x24), b"k5r invite", &invite.signed_part());
    (invite, join_psk)
}

fn invite_frame(kc: &Kc, issuer: PeerId, n: u8) -> Vec<u8> {
    let (invite, psk) = the_invite(kc, issuer, n);
    Frame::Invite {
        invite: invite.encode(),
        join_psk: psk,
    }
    .encode()
    .1
}

/// A removed hub answers no join: the invites it holds are over in the step that
/// removes it, and one that still reaches it, on a session the daemon has not yet
/// taken down, is not held.
#[test]
fn a_removed_hub_ends_its_invites_and_holds_no_new_one() {
    let mut t = T::new(Removed::Hub, true);
    let issuer =
        t.kc.world
            .state
            .members
            .iter()
            .find(|m| m.role == 1)
            .expect("the world has a member whose role is admin")
            .peer_id;
    t.m.session_up(issuer, 2);
    let first = invite_frame(&t.kc, issuer, 0x77);
    t.m.frame(issuer, 2, INVITE, &first);
    assert_eq!(t.m.node.counts().invites_held, 1, "{:?}", t.m.alarms);
    assert_eq!(said(&t.m, "InviteOver"), 0);
    // The hub is removed: the invite is over in that step.
    let bytes = t.removal();
    t.m.trace.clear();
    t.give_entry(&bytes);
    assert!(!t.listed());
    assert_eq!(said(&t.m, "InviteOver"), 1, "{:?}", t.m.trace);
    assert_eq!(t.m.node.counts().invites_ended, 1);
    // Another invite, from the same issuer, on the session that is still up here.
    let (held, refused) = (
        t.m.node.counts().invites_held,
        t.m.node.counts().invites_refused,
    );
    let second = invite_frame(&t.kc, issuer, 0x78);
    t.m.trace.clear();
    t.m.frame(issuer, 2, INVITE, &second);
    assert_eq!(said(&t.m, "Invite {"), 0, "{:?}", t.m.trace);
    assert_eq!(t.m.node.counts().invites_held, held, "not held");
    assert_eq!(t.m.node.counts().invites_refused, refused + 1, "refused");
}

/// The same second invite is held by a hub that is listed: the refusal above is the
/// removal's.
#[test]
fn a_listed_hub_holds_a_second_invite() {
    let mut t = T::new(Removed::Hub, true);
    let issuer =
        t.kc.world
            .state
            .members
            .iter()
            .find(|m| m.role == 1)
            .expect("the world has a member whose role is admin")
            .peer_id;
    t.m.session_up(issuer, 2);
    for n in [0x77, 0x78] {
        let frame = invite_frame(&t.kc, issuer, n);
        t.m.frame(issuer, 2, INVITE, &frame);
    }
    assert_eq!(t.m.node.counts().invites_held, 2, "{:?}", t.m.alarms);
}
