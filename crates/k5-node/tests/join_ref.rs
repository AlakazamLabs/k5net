//! The reference's bytes for an invite and a join at a hub, through the node: the
//! spec-led cases SL-CN15 (what a hub accepts as an `INVITE`) and SL-CN16 (two
//! `J_HELLO` frames a hub must not pass on), and the frames of the honest exchange
//! those files carry. The hub holds the reference's chain e0 to e8; the invite is
//! CV8's `inv1`.
//!
//! These are frames the reference made at its own layer; a node-level record of a join
//! through a hub does not exist yet.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use k5control::entry::{Change, SignedEntry};
use k5control::frames::Frame;
use k5control::objects::Invite;
use k5control::state::MEMBER_LEN;
use k5node::files;
use k5node::{Answer, Command, FileId, Input, JoinFrom, PeerId, Role, SessionKind};
use k5roster::reroot::Machine;
use sim::setup::started;
use sim::{Host, P};

const INVITE: u8 = 0x19;
const JOIN_WAITING: u8 = 0x1B;
const JOIN_NONCE: u8 = 0x1C;
const JOIN_REVEAL: u8 = 0x1D;
const JOIN_DECISION: u8 = 0x1E;
const J_HELLO: u8 = 0x20;
const J_NONCE: u8 = 0x21;
const J_REVEAL: u8 = 0x22;
const J_REFUSED: u8 = 0x24;
const INVITE_RESULT: u8 = 0x28;
const FRAMES: &str = "the honest exchange's frames (ctype, body)";

fn object<'a>(file: &'a Json, name: &str) -> &'a Json {
    file.get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == name)
        .unwrap_or_else(|| panic!("no object {name}"))
}

struct Ref {
    host: Host,
    alpha: PeerId,
    bravo: PeerId,
    invite: Vec<u8>,
    join_psk: [u8; 32],
}

/// A hub that holds the reference's chain e0 to e8, with a session with the invite's
/// issuer (1) and with bravo (2).
fn hub_at_e8() -> Ref {
    let (cv1, cv2) = (json::vector("tier1/cv1"), json::vector("tier1/cv2"));
    let mut chain =
        vec![SignedEntry::decode(&object(&cv1, "e0").get("signed_entry").bytes()).expect("e0")];
    for n in 1..=8 {
        let bytes = object(&cv2, &format!("e{n}")).get("signed_entry").bytes();
        chain.push(SignedEntry::decode(&bytes).expect("an entry"));
    }
    let machine = Machine::start(&P, chain, None).expect("the reference's chain replays");
    let state = machine.log().state().clone();
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    let cv8 = json::vector("tier1/cv8-invite");
    let invite = object(&cv8, "inv1").get("invite").bytes();
    let join_psk: [u8; 32] = object(&cv8, "derive").get("join_psk").array();
    let alpha = Invite::decode(&invite)
        .expect("the reference's invite")
        .issuer;
    // SL-CN15's step 1 is sent by "a member, not the issuer, not an admin". (The case
    // calls it bravo; the members after e8 are charlie, the signer's machine and
    // alpha, so this is the first member that fits.)
    let bravo = state
        .members
        .iter()
        .find(|m| m.peer_id != alpha && m.role != 1)
        .unwrap_or_else(|| {
            let names: Vec<String> = state
                .members
                .iter()
                .map(|m| format!("{} role {}", String::from_utf8_lossy(&m.name), m.role))
                .collect();
            panic!("no member at e8 that is neither the issuer nor an admin: {names:?}")
        })
        .peer_id;
    let me = state.hubs.first().expect("a hub at e8").peer_id;
    let mut host = started(Role::Hub, me, disk);
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(alpha, 1);
    host.session_up(bravo, 2);
    host.sent.clear();
    Ref {
        host,
        alpha,
        bravo,
        invite,
        join_psk,
    }
}

fn invite_frame(invite: &[u8], join_psk: [u8; 32]) -> Vec<u8> {
    Frame::Invite {
        invite: invite.to_vec(),
        join_psk,
    }
    .encode()
    .1
}

/// The one frame the hub sent, which must be of this type to this peer; its body.
#[track_caller]
fn one(host: &mut Host, to: PeerId, ctype: u8) -> Vec<u8> {
    assert_eq!(host.sent.len(), 1, "{:?}", host.sent);
    let (peer, sent, body) = host.sent.remove(0);
    assert_eq!((peer, sent), (to, ctype));
    body
}

/// SL-CN15's four steps; the hub is left holding the invite.
fn sl_cn15(r: &mut Ref) {
    let case = json::vector("spec-led/sl-cn15");
    let steps = case.get("steps").list();
    assert_eq!(steps.len(), 4);
    let mut flipped = r.join_psk;
    flipped[0] ^= 1;
    let sends = [
        (r.bravo, 2, r.join_psk),
        (r.alpha, 1, flipped),
        (r.alpha, 1, r.join_psk),
        (r.alpha, 1, r.join_psk),
    ];
    for (step, (from, session, psk)) in steps.iter().zip(sends) {
        r.host
            .frame(from, session, INVITE, &invite_frame(&r.invite, psk));
        let result = one(&mut r.host, from, INVITE_RESULT);
        json::same(step.get("do").text(), &result, step.get("invite_result"));
    }
    assert_eq!(r.host.node.counts().invites_held, 1);
}

#[test]
fn sl_cn15_the_references_invite_results_through_the_node() {
    sl_cn15(&mut hub_at_e8());
}

#[test]
fn sl_cn16_and_the_honest_exchanges_frames_through_the_node() {
    let mut r = hub_at_e8();
    sl_cn15(&mut r);
    let case = json::vector("spec-led/sl-cn16");
    let frames = case.get(FRAMES);
    let hello = frames.get("J_HELLO (0x20)").bytes();
    // The join session: bound to the static key of the honest record, from the
    // case's source address, 198.18.0.200 port 40000.
    let Ok(Change::AddMember(record)) = Change::decode(&P, 0x01, &hello[..MEMBER_LEN]) else {
        panic!("the honest J_HELLO carries a member record");
    };
    let waiting = frames.get("JOIN_WAITING (0x1B)").bytes();
    let invite_id: [u8; 8] = waiting[..8].try_into().expect("8 bytes");
    let mut joiner = [0u8; 16];
    joiner[..8].copy_from_slice(&invite_id);
    let mut addr = [0u8; 16];
    addr[10] = 0xff;
    addr[11] = 0xff;
    addr[12..].copy_from_slice(&[198, 18, 0, 200]);
    r.host.give(Input::SessionUp {
        peer: joiner,
        session: 9,
        kind: SessionKind::Join,
        roster: (0, [0; 8]),
        join: Some(JoinFrom {
            static_key: record.s,
            addr,
            port: 40000,
        }),
    });
    r.host.sent.clear();
    // SL-CN16: neither J_HELLO is passed on; J_REFUSED 4, then 3; the invite stays.
    let steps = case.get("steps").list();
    assert_eq!(steps.len(), 2);
    for (step, code) in steps.iter().zip([4u8, 3]) {
        r.host
            .frame(joiner, 9, J_HELLO, &step.get("j_hello").bytes());
        let refused = one(&mut r.host, joiner, J_REFUSED);
        assert_eq!(refused, [code], "{}", step.get("do").text());
    }
    // The honest exchange, each frame the hub sends against the reference's bytes.
    r.host.frame(joiner, 9, J_HELLO, &hello);
    let got = one(&mut r.host, r.alpha, JOIN_WAITING);
    json::same("JOIN_WAITING", &got, frames.get("JOIN_WAITING (0x1B)"));
    r.host.frame(
        r.alpha,
        1,
        JOIN_NONCE,
        &frames.get("JOIN_NONCE (0x1C)").bytes(),
    );
    let got = one(&mut r.host, joiner, J_NONCE);
    json::same("J_NONCE", &got, frames.get("J_NONCE (0x21)"));
    r.host
        .frame(joiner, 9, J_REVEAL, &frames.get("J_REVEAL (0x22)").bytes());
    let got = one(&mut r.host, r.alpha, JOIN_REVEAL);
    json::same("JOIN_REVEAL", &got, frames.get("JOIN_REVEAL (0x1D)"));
    // The reference's decision is a yes: taken, nothing sent, the invite stays.
    r.host.frame(
        r.alpha,
        1,
        JOIN_DECISION,
        &frames.get("JOIN_DECISION (0x1E)").bytes(),
    );
    assert!(r.host.sent.is_empty());
    assert_eq!(r.host.node.counts().invites_ended, 0);
}

// ---------------------------------------------------------------------------------
// Slices 6d and 6e: the issuer's side, held to the reference's bytes. alpha is a real
// node at e8; the hub is the test's script, sending the reference's frames.
// ---------------------------------------------------------------------------------

const INVITE_END: u8 = 0x2C;
const SUBMIT: u8 = 0x17;

struct Issuer {
    host: Host,
    hub: PeerId,
    invite: Vec<u8>,
    invite_id: [u8; 8],
    join_psk: [u8; 32],
    frames: Json,
    record: Json,
    code: String,
    /// The head the reference's heartbeat names after this join: its add entry.
    add: ([u8; 32], u64),
}

/// alpha, the invite's issuer, at e8, with a session with the hub, a seed, and the
/// invite's check key given.
fn alpha_at_e8() -> Issuer {
    let (cv1, cv2) = (json::vector("tier1/cv1"), json::vector("tier1/cv2"));
    let mut chain =
        vec![SignedEntry::decode(&object(&cv1, "e0").get("signed_entry").bytes()).expect("e0")];
    for n in 1..=8 {
        let bytes = object(&cv2, &format!("e{n}")).get("signed_entry").bytes();
        chain.push(SignedEntry::decode(&bytes).expect("an entry"));
    }
    let machine = Machine::start(&P, chain, None).expect("the reference's chain replays");
    let hub = machine.log().state().hubs.first().expect("a hub").peer_id;
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    let cv8 = json::vector("tier1/cv8-invite");
    let invite = object(&cv8, "inv1").get("invite").bytes();
    let derive = object(&cv8, "derive");
    let join_psk: [u8; 32] = derive.get("join_psk").array();
    let check_key: [u8; 32] = derive.get("check_key").array();
    let decoded = Invite::decode(&invite).expect("the reference's invite");
    let mut host = started(Role::Member, decoded.issuer, disk);
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(hub, 1);
    host.sent.clear();
    host.node.seed(&[9; 32]);
    host.node.check_key(decoded.invite_id, &check_key);
    let case = json::vector("spec-led/sl-cn16");
    let codes = case.get("the honest check code (CLI, joiner)").list();
    Issuer {
        host,
        hub,
        invite,
        invite_id: decoded.invite_id,
        join_psk,
        frames: case.get(FRAMES).clone(),
        record: json::vector("node/node-invite-withdraw")
            .get("frames")
            .clone(),
        code: codes[0].text().to_string(),
        add: {
            // `node-join`: "the hub hands the newest heartbeat it holds (h5000, naming
            // the add entry)".
            let beat = json::vector("node/node-join").get("heartbeat").bytes();
            let beat = k5control::objects::Heartbeat::decode(&beat).expect("a heartbeat");
            (beat.head, beat.epoch)
        },
    }
}

fn command(host: &mut Host, cmd: Command<'_>) -> Answer {
    let before = host.answers.len();
    host.give(Input::Command { id: 3, cmd });
    host.answers[before].1.clone()
}

fn issue(i: &mut Issuer) -> Answer {
    let psk = k5p_crypto::Zeroizing::new(i.join_psk);
    let invite = i.invite.clone();
    command(
        &mut i.host,
        Command::IssueInvite {
            invite: &invite,
            join_psk: &psk,
        },
    )
}

fn state_of(host: &mut Host) -> String {
    match command(host, Command::Status) {
        Answer::Done(text) => text,
        other => panic!("no status: {other:?}"),
    }
}

#[test]
fn the_issuer_sends_the_references_frames_shows_its_code_and_builds_its_add_entry() {
    let mut i = alpha_at_e8();
    // The invite goes to the hub: the reference's INVITE frame.
    assert!(matches!(issue(&mut i), Answer::Done(_)));
    let got = one(&mut i.host, i.hub, INVITE);
    json::same("INVITE", &got, i.record.get("1. INVITE inv1"));
    let result = i.record.get("2. INVITE_RESULT inv1 0").bytes();
    i.host.frame(i.hub, 1, INVITE_RESULT, &result);
    assert!(state_of(&mut i.host).contains("code 0"));
    // JOIN_WAITING: the device signature is checked here, and JOIN_NONCE is the
    // reference's (its n_A, and alpha's head, e8).
    i.host.node.next_nonce([0x2B; 32]);
    i.host.frame(
        i.hub,
        1,
        JOIN_WAITING,
        &i.frames.get("JOIN_WAITING (0x1B)").bytes(),
    );
    let got = one(&mut i.host, i.hub, JOIN_NONCE);
    json::same("JOIN_NONCE", &got, i.frames.get("JOIN_NONCE (0x1C)"));
    assert!(
        state_of(&mut i.host).contains("a join from 198.18.0.200:40000: waiting for the joiner")
    );
    // A decision before the code: refused.
    let early = command(
        &mut i.host,
        Command::JoinDecision {
            invite_id: i.invite_id,
            yes: true,
        },
    );
    assert!(matches!(early, Answer::Refused(t) if t.contains("no check code yet")));
    // JOIN_REVEAL: the commit opens, and the code is the reference's.
    i.host.frame(
        i.hub,
        1,
        JOIN_REVEAL,
        &i.frames.get("JOIN_REVEAL (0x1D)").bytes(),
    );
    assert!(
        i.host.sent.is_empty(),
        "nothing is sent until a person decides"
    );
    let text = state_of(&mut i.host);
    assert!(
        text.contains(&format!("CHECK CODE {}", i.code)),
        "the reference's code is {}: {text}",
        i.code
    );
    // The decision: the reference's JOIN_DECISION, and the add entry's body.
    let answer = command(
        &mut i.host,
        Command::JoinDecision {
            invite_id: i.invite_id,
            yes: true,
        },
    );
    let got = one(&mut i.host, i.hub, JOIN_DECISION);
    json::same("JOIN_DECISION", &got, i.frames.get("JOIN_DECISION (0x1E)"));
    let Answer::File { bytes, .. } = answer else {
        panic!("a yes gives the add entry: {answer:?}");
    };
    let built = SignedEntry::decode(&bytes).expect("an entry");
    assert!(
        built.approvals.is_empty() && built.cosign.is_none(),
        "no approval yet"
    );
    assert_eq!(
        (built.body.entry_id(&P), built.body.epoch),
        i.add,
        "the body the node built is the reference's add entry (the head its heartbeat names)"
    );
    // The tool publishes the entry once approved: passed on toward the signer. (The
    // node does not judge approvals; the signer does.) Another body that adds that
    // machine is refused here.
    let submit = Frame::Submit(built.encode()).encode().1;
    let answer = command(
        &mut i.host,
        Command::Publish {
            ctype: SUBMIT,
            body: &submit,
        },
    );
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    assert_eq!(one(&mut i.host, i.hub, SUBMIT), submit);
    let Ok(Change::AddMember(mut other)) = built.body.change(&P) else {
        panic!("it adds a member");
    };
    other.name[0] ^= 1;
    let mut forged = built.clone();
    forged.body.change = Change::AddMember(other).encode().1;
    let submit = Frame::Submit(forged.encode()).encode().1;
    let answer = command(
        &mut i.host,
        Command::Publish {
            ctype: SUBMIT,
            body: &submit,
        },
    );
    assert!(matches!(answer, Answer::Refused(t) if t.contains("not the entry the node built")));
    assert!(i.host.sent.is_empty());
    assert!(state_of(&mut i.host).contains("accepted"));
}

/// The reference's `JOIN_WAITING` with one bit turned at this offset of its `J_HELLO`.
fn waiting_with(i: &Issuer, at: usize) -> Vec<u8> {
    let mut frame = i.frames.get("JOIN_WAITING (0x1B)").bytes();
    frame[8 + at] ^= 1;
    frame
}

fn decisions(host: &Host) -> Vec<Vec<u8>> {
    host.sent
        .iter()
        .filter(|(_, c, _)| *c == JOIN_DECISION)
        .map(|(_, _, body)| body.clone())
        .collect()
}

#[test]
fn what_the_issuer_refuses_by_itself() {
    let no = |id: [u8; 8]| {
        Frame::JoinDecision {
            invite_id: id,
            yes: false,
        }
        .encode()
        .1
    };
    // A record whose device signature does not check (one bit of the commit turned):
    // no JOIN_NONCE, JOIN_DECISION no, and the alarm.
    let mut i = alpha_at_e8();
    assert!(matches!(issue(&mut i), Answer::Done(_)));
    i.host.sent.clear();
    let bad = waiting_with(&i, MEMBER_LEN + 5);
    i.host.frame(i.hub, 1, JOIN_WAITING, &bad);
    assert_eq!(decisions(&i.host), [no(i.invite_id)]);
    assert!(i.host.sent.iter().all(|(_, c, _)| *c != JOIN_NONCE));
    assert!(i.host.alarms.iter().any(|a| a.contains("does not check")));
    // A second JOIN_WAITING with another commit, after an honest first: the alarm and
    // JOIN_DECISION no. The same one again: the same JOIN_NONCE.
    let mut i = alpha_at_e8();
    assert!(matches!(issue(&mut i), Answer::Done(_)));
    i.host.sent.clear();
    let honest = i.frames.get("JOIN_WAITING (0x1B)").bytes();
    i.host.frame(i.hub, 1, JOIN_WAITING, &honest);
    let first = one(&mut i.host, i.hub, JOIN_NONCE);
    i.host.frame(i.hub, 1, JOIN_WAITING, &honest);
    assert_eq!(
        one(&mut i.host, i.hub, JOIN_NONCE),
        first,
        "the same answer"
    );
    let other = waiting_with(&i, MEMBER_LEN + 5);
    i.host.frame(i.hub, 1, JOIN_WAITING, &other);
    assert_eq!(decisions(&i.host), [no(i.invite_id)]);
    assert!(
        i.host
            .alarms
            .iter()
            .any(|a| a.contains("second JOIN_WAITING"))
    );
    assert!(state_of(&mut i.host).contains("refused"));
    // A commit that does not open.
    let mut i = alpha_at_e8();
    assert!(matches!(issue(&mut i), Answer::Done(_)));
    i.host.sent.clear();
    i.host.frame(i.hub, 1, JOIN_WAITING, &honest);
    i.host.sent.clear();
    let reveal = Frame::JoinReveal {
        invite_id: i.invite_id,
        n_j: [0x2C; 32],
    }
    .encode()
    .1;
    i.host.frame(i.hub, 1, JOIN_REVEAL, &reveal);
    assert_eq!(decisions(&i.host), [no(i.invite_id)]);
    assert!(i.host.alarms.iter().any(|a| a.contains("does not open")));
    assert!(!state_of(&mut i.host).contains("CHECK CODE"));
}

#[test]
fn the_issuer_withdraws_its_invite_and_needs_its_check_key() {
    // Withdrawing (control §9.1): the reference's INVITE_END, and the hub's answer 7.
    let mut i = alpha_at_e8();
    assert!(matches!(issue(&mut i), Answer::Done(_)));
    i.host.sent.clear();
    let end = i.record.get("5. INVITE_END inv1").bytes();
    let answer = command(
        &mut i.host,
        Command::Publish {
            ctype: INVITE_END,
            body: &end,
        },
    );
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    assert_eq!(one(&mut i.host, i.hub, INVITE_END), end);
    let result = i.record.get("6. INVITE_RESULT inv1 7").bytes();
    i.host.frame(i.hub, 1, INVITE_RESULT, &result);
    let text = state_of(&mut i.host);
    assert!(
        text.contains("(withdrawn)") && text.contains("code 7"),
        "{text}"
    );
    // A join on a withdrawn invite is no join of this machine's.
    let dropped = i.host.node.counts().join_dropped;
    let waiting = i.frames.get("JOIN_WAITING (0x1B)").bytes();
    i.host.frame(i.hub, 1, JOIN_WAITING, &waiting);
    assert!(i.host.sent.is_empty());
    assert_eq!(i.host.node.counts().join_dropped, dropped + 1);
    // Without the check key the invite is not issued: the code could not be computed.
    let mut i = alpha_at_e8();
    i.host.node.check_key(i.invite_id, &[0; 32]);
    assert!(matches!(issue(&mut i), Answer::Done(_)));
    let mut i = alpha_at_e8();
    i.host.node.check_key([0xEE; 8], &[0; 32]);
    let mut fresh = alpha_at_e8();
    fresh.host.node = {
        let mut host = started(Role::Member, fresh.host.me, fresh.host.files.clone());
        host.session_up(fresh.hub, 1);
        host.node
    };
    assert!(matches!(issue(&mut fresh), Answer::Refused(t) if t.contains("check key")));
    drop(i);
}

// ---------------------------------------------------------------------------------
// Slice 6g: the record `node-invite-withdraw` whole, with the hub AND alpha real
// nodes. Every frame either node sends is carried to the other and must be the
// record's bytes, in the record's order; the lines the replay writes (SESSION, SEND,
// DELIVER) must be the record's, one for one.
//
// What is the record's and not this replay's, said plainly:
// - "> HUB <reason>: INVITE_RESULT <code>": the reason is the reference's own wording.
//   The replay compares the code (it is the last byte of the hub's frame, which is
//   compared whole on the next line) and does not write the reason.
// - "JOIN joiner hub", "> SEND f9 joiner hub INIT inv1", "DELIVER f9" and "> DROP hub
//   INIT inv1": a K5P INIT, which no node sees; the hub's K5P drops it (K5P §4.9
//   step 6) because the node told its daemon the invite was over. What the replay
//   shows for those four lines is that telling: one `InviteOver` effect at the
//   withdrawal, for inv1's id, and no frame at the hub afterwards.
// - alpha's sends are commands of the operator's tool (issue, withdraw); the replay
//   gives them in the record's order and at the record's seconds.
// ---------------------------------------------------------------------------------

#[test]
fn node_invite_withdraw_whole_with_the_hub_and_alpha_real() {
    use k5control::objects::{JoinKeys, normalize_code};
    let record = json::vector("node/node-invite-withdraw");
    let frames = record.get("frames");
    let want: Vec<String> = record
        .get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    let mut hub = hub_at_e8();
    let mut alpha = alpha_at_e8();
    let (hub_id, alpha_id) = (alpha.hub, hub.alpha);
    assert_eq!(alpha.host.me, alpha_id);
    // inv2 is in the record as its INVITE frame: the invite and its PSK. Its check key
    // comes from its code, as the tool would derive it.
    let (inv2, psk2) = match Frame::decode(INVITE, &frames.get("3. INVITE inv2").bytes()) {
        Ok(Frame::Invite { invite, join_psk }) => (invite, join_psk),
        other => panic!("not an INVITE: {other:?}"),
    };
    let two = Invite::decode(&inv2).expect("inv2");
    let code = normalize_code("ABCDEFGHJK0123456789").expect("the second code");
    let keys = JoinKeys::derive(&P, &two.network_id, &code).expect("keys");
    assert_eq!(
        keys.invite_id, two.invite_id,
        "the record's second code is inv2's"
    );
    alpha.host.node.check_key(two.invite_id, &keys.check_key);
    let inv1 = alpha.invite.clone();
    let psk1 = alpha.join_psk;
    let end1 = frames.get("5. INVITE_END inv1").bytes();

    let mut got = vec!["SESSION hub alpha".to_string()];
    let fid = std::cell::Cell::new(0u32);
    // One step of alpha's (a command), carried to the hub; then the hub's answer,
    // carried back. `key`s are the record's names of the two frames.
    let step = |alpha: &mut Issuer,
                hub: &mut Ref,
                got: &mut Vec<String>,
                cmd: Command<'_>,
                ctype: u8,
                name: &str,
                what: &str,
                sent_key: &str,
                result_key: &str| {
        let answer = command(&mut alpha.host, cmd);
        assert!(matches!(answer, Answer::Done(_)), "{sent_key}: {answer:?}");
        let body = one(&mut alpha.host, hub_id, ctype);
        json::same(sent_key, &body, frames.get(sent_key));
        fid.set(fid.get() + 1);
        got.push(format!("> SEND f{} alpha hub {name} {what}", fid.get()));
        got.push(format!("DELIVER f{}", fid.get()));
        hub.host.frame(alpha_id, 1, ctype, &body);
        let result = one(&mut hub.host, alpha_id, INVITE_RESULT);
        json::same(result_key, &result, frames.get(result_key));
        let code = *result.last().expect("a code");
        got.push(format!("> HUB: INVITE_RESULT {code}"));
        fid.set(fid.get() + 1);
        got.push(format!(
            "> SEND f{} hub alpha INVITE_RESULT {what} {code}",
            fid.get()
        ));
        got.push(format!("DELIVER f{}", fid.get()));
        alpha.host.frame(hub_id, 1, INVITE_RESULT, &result);
        assert!(alpha.host.sent.is_empty(), "{:?}", alpha.host.sent);
    };
    let issue_cmd =
        |invite: &[u8], psk: [u8; 32]| (invite.to_vec(), k5p_crypto::Zeroizing::new(psk));

    // inv1: held.
    let (i, p) = issue_cmd(&inv1, psk1);
    step(
        &mut alpha,
        &mut hub,
        &mut got,
        Command::IssueInvite {
            invite: &i,
            join_psk: &p,
        },
        INVITE,
        "INVITE",
        "inv1",
        "1. INVITE inv1",
        "2. INVITE_RESULT inv1 0",
    );
    // 10 seconds on, inv2 for the same name: code 4.
    hub.host.tick(10);
    alpha.host.tick(10);
    let (i, p) = issue_cmd(&inv2, psk2);
    step(
        &mut alpha,
        &mut hub,
        &mut got,
        Command::IssueInvite {
            invite: &i,
            join_psk: &p,
        },
        INVITE,
        "INVITE",
        "inv2",
        "3. INVITE inv2",
        "4. INVITE_RESULT inv2 4",
    );
    // 20 seconds on, alpha withdraws inv1: code 7, and the daemon is told.
    hub.host.tick(20);
    alpha.host.tick(20);
    hub.host.trace.clear();
    step(
        &mut alpha,
        &mut hub,
        &mut got,
        Command::Publish {
            ctype: INVITE_END,
            body: &end1,
        },
        INVITE_END,
        "INVITE_END",
        "inv1",
        "5. INVITE_END inv1",
        "6. INVITE_RESULT inv1 7",
    );
    let over = hub
        .host
        .trace
        .iter()
        .filter(|l| l.contains("InviteOver {"))
        .count();
    assert_eq!(
        over, 1,
        "the hub tells its daemon inv1 is over: {:?}",
        hub.host.trace
    );
    // In the next step, inv2 again: held.
    let (i, p) = issue_cmd(&inv2, psk2);
    step(
        &mut alpha,
        &mut hub,
        &mut got,
        Command::IssueInvite {
            invite: &i,
            join_psk: &p,
        },
        INVITE,
        "INVITE",
        "inv2",
        "7. INVITE inv2",
        "8. INVITE_RESULT inv2 0",
    );
    // A second later the joiner's INIT with inv1's id: K5P's, dropped there (header).
    hub.host.tick(1);
    alpha.host.tick(1);
    assert!(hub.host.sent.is_empty());
    fid.set(fid.get() + 1);
    assert_eq!(fid.get(), 9, "the INIT is the record's f9");
    // A second later inv1 again: its name is held by inv2, code 4.
    hub.host.tick(1);
    alpha.host.tick(1);
    hub.host.sent.clear();
    alpha.host.sent.clear();
    let (i, p) = issue_cmd(&inv1, psk1);
    step(
        &mut alpha,
        &mut hub,
        &mut got,
        Command::IssueInvite {
            invite: &i,
            join_psk: &p,
        },
        INVITE,
        "INVITE",
        "inv1",
        "9. INVITE inv1",
        "10. INVITE_RESULT inv1 4",
    );

    // The record's lines, with the carve-outs of the header applied to ITS side only
    // in these two ways: a "> HUB <reason>: INVITE_RESULT n" line is read as
    // "> HUB: INVITE_RESULT n", and the four lines of the K5P INIT are left out.
    let theirs: Vec<String> = want
        .iter()
        .filter(|l| {
            !(l.starts_with("JOIN joiner hub")
                || l.starts_with("> SEND f9 joiner hub INIT")
                || l.as_str() == "DELIVER f9"
                || l.starts_with("> DROP hub INIT"))
        })
        .map(|l| match l.strip_prefix("> HUB ") {
            Some(rest) => {
                let code = rest.rsplit(' ').next().expect("a code");
                format!("> HUB: INVITE_RESULT {code}")
            }
            None => l.clone(),
        })
        .collect();
    assert_eq!(
        want.len() - theirs.len(),
        4,
        "exactly the INIT's four lines are left out"
    );
    assert_eq!(got, theirs);
    // The end: the hub holds one live invite (inv2), and alpha shows both.
    let counts = hub.host.node.counts();
    assert_eq!(
        (counts.invites_held, counts.invites_ended),
        (2, 1),
        "held twice (inv1, then inv2), ended once (inv1): one live invite"
    );
    // alpha shows both: inv2 held (code 0), and inv1, sent again, refused (code 4).
    let text = state_of(&mut alpha.host);
    assert!(text.contains("code 0") && text.contains("code 4"), "{text}");
}

// ---------------------------------------------------------------------------------
// Slice 6g: the record `node-join` whole, line for line, with the hub, alpha, the
// signer's machine and the joiner ALL real nodes.
//
// The record's lines that do not begin with ">" drive the replay: SESSION and JOIN
// name sessions; "DELIVER fN" delivers that frame; after RUN every frame in flight is
// delivered, oldest first, and the DELIVER lines are the replay's own. Every other
// line is written by the replay FROM WHAT THE FOUR NODES DID, and the whole must be
// the record's, one line for one.
//
// A PREAMBLE THAT IS NOT IN THE RECORD (its world gives it): the signer starts with
// 4,939 saved, the hub's two sessions come up, and 40 seconds pass with everything in
// flight delivered each second (the signer's catch-up and TIME round and its first
// heartbeat, 4,940); at the 30th the hub's session with the signer's machine is made
// again (so that the session's HEAD, due every 60 seconds, does not fall one second
// before the heartbeat of 5,000); alpha issues inv1 and the hub holds it; the joiner
// is given its join line.
// THREE ACTS THE RECORD HAS NO LINE FOR:
// - the person at both screens says yes at alpha, after the reveal;
// - the operator's tool has the add entry approved (two of the harness's test
//   tokens) and publishes it as a SUBMIT at alpha, after the decision is delivered;
// - the signer's clock runs to its next heartbeat's second, 5,000, after it has sent
//   the entry and the result. The record says of this: "the signer sends its next
//   heartbeat, naming the add, at once after the entry and the result; when it sends
//   it is the reference's choice". A signer signs one every 60 seconds (§5.1).
// The frames one machine sends in one step are put in flight in ascending order of
// the receiver's name (the record's order, not a spec rule).
// Three kinds of line end in the reference's own remark in brackets and are read
// without it: "HELD hub h4940 (…)", "JOIN joiner hub (…)" and "> HOLD joiner <h> (…)".
// "HELD hub h4940" is the record's statement of its world; the replay checks it (the
// hub's top is 4,940 after the preamble) and writes the line.
// ---------------------------------------------------------------------------------

#[test]
fn node_join_whole_line_for_line_on_four_real_nodes() {
    use judge::{CoSigner, Token, hybrid, signed_entry, static_keys};
    use k5control::objects::JoinLine;
    use k5control::state::peer_id;
    use k5signer::Records;
    const GET_ENTRIES: u8 = 0x11;
    const ENTRY: u8 = 0x12;
    const HEARTBEAT: u8 = 0x13;
    const SUBMIT_RESULT: u8 = 0x18;
    const J_DONE: u8 = 0x23;
    let record = json::vector("node/node-join");
    let want: Vec<String> = record
        .get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    let beat = record.get("heartbeat").bytes();

    // The four machines, at e8.
    let mut alpha = alpha_at_e8();
    alpha.host.session_down(alpha.hub, 1);
    alpha.host.sent.clear();
    let hub_id = alpha.hub;
    let alpha_id = alpha.host.me;
    let disk_e8 = alpha.host.files.clone();
    let state = alpha
        .host
        .node
        .machine()
        .expect("running")
        .log()
        .state()
        .clone();
    let network_id = alpha
        .host
        .node
        .machine()
        .expect("running")
        .log()
        .network_id();
    let signer_id = state
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("the signer's machine")
        .peer_id;
    let state_file = BTreeMap::from([(FileId::State, disk_e8[&FileId::State].clone())]);
    let hub = started(Role::Hub, hub_id, state_file.clone());
    let mut signer_disk = state_file;
    signer_disk.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    signer_disk.insert(FileId::SignerTime, files::signer_time(&P, 4939));
    let signer = started(Role::Signer, signer_id, signer_disk);
    assert!(hub.ready.is_some() && signer.ready.is_some());
    let device = hybrid(0x71);
    let mut joiner = Host::new(Role::Member, peer_id(&P, device.public()), BTreeMap::new());
    joiner.device_seed = Some([0x71; 32]);
    joiner.start();
    let (s, ek_s) = static_keys(0x91, 0xA1);
    joiner.node.own_record(device.public().clone(), s, ek_s, 1);
    joiner.node.seed(&[9; 32]);
    joiner.node.next_nonce([0x2A; 32]);
    alpha.host.node.next_nonce([0x2B; 32]);
    let mut principal = [0u8; 16];
    principal[..8].copy_from_slice(&alpha.invite_id);

    // Names of the log's entries, for the lines.
    let (cv1, cv2) = (json::vector("tier1/cv1"), json::vector("tier1/cv2"));
    let mut names: Vec<([u8; 32], String)> = Vec::new();
    for n in 0..=8 {
        let file = if n == 0 { &cv1 } else { &cv2 };
        let bytes = object(file, &format!("e{n}")).get("signed_entry").bytes();
        let id = SignedEntry::decode(&bytes)
            .expect("an entry")
            .body
            .entry_id(&P);
        names.push((id, format!("e{n}")));
    }

    struct Flight {
        fid: usize,
        from: &'static str,
        to: &'static str,
        ctype: u8,
        body: Vec<u8>,
    }
    struct Net {
        hub: Host,
        alpha: Host,
        signer: Host,
        joiner: Host,
        ids: [(&'static str, PeerId); 3],
        principal: PeerId,
        flight: Vec<Flight>,
        fid: usize,
        log: Vec<String>,
        quiet: bool,
        names: Vec<([u8; 32], String)>,
        beat: Vec<u8>,
        /// What the joiner showed last: entries taken, a heartbeat kept, running,
        /// heartbeats accepted.
        shown: (usize, bool, bool, u64),
        /// The heartbeat the last delivery brought the joiner, by its `issued`.
        came: Option<u64>,
    }
    impl Net {
        fn host(&mut self, name: &str) -> &mut Host {
            match name {
                "hub" => &mut self.hub,
                "alpha" => &mut self.alpha,
                "signer" => &mut self.signer,
                "joiner" => &mut self.joiner,
                other => panic!("no machine {other}"),
            }
        }
        fn entry_name(&self, bytes: &[u8]) -> String {
            let id = SignedEntry::decode(bytes)
                .expect("an entry")
                .body
                .entry_id(&P);
            self.names
                .iter()
                .find(|(n, _)| n == &id)
                .map_or_else(|| head_of(&id), |(_, name)| name.clone())
        }
        fn words(&self, ctype: u8, body: &[u8]) -> String {
            match (ctype, Frame::decode(ctype, body)) {
                (J_HELLO, _) => format!("J_HELLO {}", head_of(body)),
                (JOIN_WAITING, _) => format!("JOIN_WAITING {}", head_of(body)),
                (JOIN_NONCE, _) => format!("JOIN_NONCE {}", head_of(body)),
                (J_NONCE, _) => format!("J_NONCE {}", head_of(body)),
                (J_REVEAL, _) => format!("J_REVEAL {}", head_of(body)),
                (JOIN_REVEAL, _) => format!("JOIN_REVEAL {}", head_of(body)),
                (JOIN_DECISION, _) => format!("JOIN_DECISION {}", head_of(body)),
                (J_DONE, _) => format!("J_DONE {}", head_of(body)),
                // A heartbeat is named by its `issued`, as the record names it; the one
                // of 5,000 must be the record's bytes.
                (HEARTBEAT, _) => match k5control::objects::Heartbeat::decode(body) {
                    Ok(beat) if beat.issued == 5000 && body != self.beat => {
                        "HEARTBEAT h5000 THAT IS NOT THE RECORD'S BYTES".to_string()
                    }
                    Ok(beat) => format!("HEARTBEAT h{}", beat.issued),
                    Err(_) => "HEARTBEAT that does not decode".to_string(),
                },
                (SUBMIT, Ok(Frame::Submit(bytes))) => format!("SUBMIT {}", self.entry_name(&bytes)),
                (ENTRY, Ok(Frame::Entry(bytes))) => format!("ENTRY {}", self.entry_name(&bytes)),
                (SUBMIT_RESULT, Ok(Frame::SubmitResult { entry_id, code })) => {
                    let name = self
                        .names
                        .iter()
                        .find(|(n, _)| n == &entry_id)
                        .map_or_else(|| head_of(&entry_id), |(_, name)| name.clone());
                    format!("SUBMIT_RESULT {name} code={code}")
                }
                (
                    GET_ENTRIES,
                    Ok(Frame::GetEntries {
                        from_epoch,
                        count,
                        want,
                    }),
                ) => format!(
                    "GET_ENTRIES from_epoch={from_epoch} count={count} want={}",
                    if want == [0; 32] {
                        "0".to_string()
                    } else {
                        head_of(&want)
                    }
                ),
                (other, _) => format!("a frame of type {other:#04x} {}", head_of(body)),
            }
        }
        /// What `from` sent since it was last looked at, put in flight in ascending
        /// order of the receiver's name.
        fn step(&mut self, from: &'static str) {
            let sent = std::mem::take(&mut self.host(from).sent);
            let mut frames: Vec<(&'static str, u8, Vec<u8>)> = sent
                .into_iter()
                .map(|(to, ctype, body)| {
                    let name = if to == self.principal {
                        if from == "hub" { "joiner" } else { "hub" }
                    } else {
                        self.ids
                            .iter()
                            .find(|(_, id)| *id == to)
                            .map_or("a machine that is not in the record", |(n, _)| *n)
                    };
                    (name, ctype, body)
                })
                .collect();
            frames.sort_by_key(|(to, _, _)| *to);
            for (to, ctype, body) in frames {
                self.fid += 1;
                if !self.quiet {
                    let words = self.words(ctype, &body);
                    self.log
                        .push(format!("> SEND f{} {from} {to} {words}", self.fid));
                }
                self.flight.push(Flight {
                    fid: self.fid,
                    from,
                    to,
                    ctype,
                    body,
                });
            }
        }
        /// One frame in flight arrives, and what its receiver then shows and sends.
        /// A heartbeat that arrived at the joiner is remembered by its `issued`.
        fn deliver(&mut self, fid: usize) -> (&'static str, u8) {
            let at = self
                .flight
                .iter()
                .position(|f| f.fid == fid)
                .unwrap_or_else(|| {
                    panic!("f{fid} is not in flight; so far:\n{}", self.log.join("\n"))
                });
            let f = self.flight.remove(at);
            if !self.quiet {
                self.log.push(format!("DELIVER f{fid}"));
            }
            let principal = self.principal;
            let id_of = |name: &str, ids: &[(&'static str, PeerId); 3]| {
                ids.iter().find(|(n, _)| *n == name).expect("a machine").1
            };
            let (peer, session) = match (f.from, f.to) {
                ("joiner", "hub") => (principal, 9),
                ("hub", "joiner") => (principal, 5),
                ("alpha", "hub") | ("hub", "alpha") => (id_of(f.from, &self.ids), 1),
                ("signer", "hub") | ("hub", "signer") => (id_of(f.from, &self.ids), 2),
                other => panic!("no session {other:?}"),
            };
            let before = (
                self.hub.node.machine().map(|m| m.log().head_epoch()),
                self.hub.node.counts().heartbeats_accepted,
            );
            self.host(f.to).frame(peer, session, f.ctype, &f.body);
            self.came = (f.to == "joiner" && f.ctype == HEARTBEAT)
                .then(|| k5control::objects::Heartbeat::decode(&f.body).ok())
                .flatten()
                .map(|beat| beat.issued);
            if f.to == "hub" && !self.quiet {
                if self.hub.node.machine().map(|m| m.log().head_epoch()) != before.0 {
                    self.log.push("> APPLY hub add".to_string());
                }
                if self.hub.node.counts().heartbeats_accepted > before.1 {
                    self.log.push("> ACCEPT hub h5000".to_string());
                }
            }
            (f.to, f.ctype)
        }
        /// What the joiner did, from what it shows.
        fn joiner_lines(&mut self) {
            let text = state_of(&mut self.joiner);
            let taken = match text.find("fetching the log (") {
                Some(i) => text[i + 18..]
                    .split(' ')
                    .next()
                    .and_then(|n| n.parse().ok())
                    .expect("a count"),
                None if self.joiner.ready.is_some() => self.names.len(),
                None => self.shown.0,
            };
            let kept = text.contains("a heartbeat is kept for when it runs");
            let running = self.joiner.ready.is_some();
            let accepted = self.joiner.node.counts().heartbeats_accepted;
            if self.quiet {
                return;
            }
            // In the order they happened: the entry is taken, then step 7, then the
            // kept heartbeat; a heartbeat that is kept comes with no entry.
            for (_, name) in self.names.iter().take(taken).skip(self.shown.0) {
                self.log.push(format!("> APPLY joiner {name}"));
            }
            // A heartbeat that came while it has no state, and that it shows as kept.
            if let Some(issued) = self.came.take()
                && kept
                && !running
            {
                self.log.push(format!("> HOLD joiner h{issued}"));
            }
            if running && !self.shown.2 {
                self.log.push("> STEP7 joiner passes".to_string());
            }
            if accepted > self.shown.3 {
                self.log.push("> ACCEPT joiner h5000".to_string());
            }
            self.shown = (taken, kept || self.shown.1, running, accepted);
        }
    }
    let mut net = Net {
        hub,
        alpha: alpha.host,
        signer,
        joiner,
        ids: [("alpha", alpha_id), ("hub", hub_id), ("signer", signer_id)],
        principal,
        flight: Vec::new(),
        fid: 0,
        log: Vec::new(),
        quiet: true,
        names,
        beat: beat.clone(),
        shown: (0, false, false, 0),
        came: None,
    };
    let run = |net: &mut Net| {
        while let Some(fid) = net.flight.first().map(|f| f.fid) {
            let (to, _) = net.deliver(fid);
            net.step(to);
        }
    };

    // The preamble (header): nothing is written.
    net.hub.session_up(alpha_id, 1);
    net.alpha.session_up(hub_id, 1);
    net.hub.session_up(signer_id, 2);
    net.signer.session_up(hub_id, 2);
    for name in ["hub", "alpha", "signer"] {
        net.step(name);
    }
    run(&mut net);
    let seconds = |net: &mut Net, n: u64| {
        for _ in 0..n {
            for name in ["hub", "alpha", "signer"] {
                net.host(name).tick(1);
                net.step(name);
            }
            run(net);
        }
    };
    seconds(&mut net, 30);
    // The hub's session with the signer's machine is made again, so that the
    // session's 60 seconds for its HEAD do not end one second before the heartbeat.
    net.hub.session_down(signer_id, 2);
    net.signer.session_down(hub_id, 2);
    net.hub.session_up(signer_id, 2);
    net.signer.session_up(hub_id, 2);
    net.step("hub");
    net.step("signer");
    run(&mut net);
    seconds(&mut net, 10);
    {
        let s = net.signer.node.signer().expect("a signer");
        assert!(s.caught_up(), "the preamble: caught up");
        assert_eq!(s.time(), 4979, "the preamble: its time, 40 seconds on");
    }
    // The signer's last heartbeat before the record is 4,940; its next is due at 5,000.
    assert_eq!(
        net.hub.node.time().0,
        Some(4940),
        "the hub's top after the preamble (heartbeats accepted: {})",
        net.hub.node.counts().heartbeats_accepted
    );
    let psk = k5p_crypto::Zeroizing::new(alpha.join_psk);
    let answer = command(
        &mut net.alpha,
        Command::IssueInvite {
            invite: &alpha.invite,
            join_psk: &psk,
        },
    );
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    net.step("alpha");
    run(&mut net);
    assert_eq!(net.hub.node.counts().invites_held, 1);
    let cv8 = json::vector("tier1/cv8-invite");
    let hub_s = state
        .hubs
        .iter()
        .find(|h| h.peer_id == hub_id)
        .expect("the hub's record")
        .s;
    let mut addr = [0u8; 16];
    addr[10..].copy_from_slice(&[0xff, 0xff, 198, 18, 0, 1]);
    let line = JoinLine {
        code: k5control::objects::normalize_code(cv8.get("code").text()).expect("CV8's code"),
        addr,
        port: 5000,
        hub_s,
        network_id,
    }
    .write();
    assert!(matches!(
        command(&mut net.joiner, Command::Join { line: &line }),
        Answer::Done(_)
    ));
    net.quiet = false;
    net.fid = 0;

    // The record.
    let mut built: Option<SignedEntry> = None;
    let mut after_run = false;
    for line in &want {
        if line.starts_with('>') || (after_run && line.starts_with("DELIVER f")) {
            continue;
        }
        if line.starts_with("SESSION ") {
            net.log.push(line.clone());
        } else if line.starts_with("HELD hub h4940") {
            // The record's world: the hub holds the signer's last heartbeat before
            // the record. The preamble made it so.
            net.log.push(line.clone());
            assert_eq!(net.hub.node.time().0, Some(4940), "the hub's top");
        } else if line.starts_with("JOIN joiner hub") {
            net.log.push(line.clone());
            let mut from = [0u8; 16];
            from[10..].copy_from_slice(&[0xff, 0xff, 198, 18, 0, 200]);
            net.hub.give(Input::SessionUp {
                peer: principal,
                session: 9,
                kind: SessionKind::Join,
                roster: (0, [0; 8]),
                join: Some(JoinFrom {
                    static_key: s,
                    addr: from,
                    port: 40000,
                }),
            });
            net.joiner.give(Input::SessionUp {
                peer: principal,
                session: 5,
                kind: SessionKind::Join,
                roster: (0, [0; 8]),
                join: None,
            });
            net.step("hub");
            net.step("joiner");
        } else if let Some(n) = line.strip_prefix("DELIVER f") {
            let (to, ctype) = net.deliver(n.parse().expect("a frame number"));
            net.step(to);
            net.joiner_lines();
            if (to, ctype) == ("alpha", JOIN_REVEAL) {
                // The person at both screens says yes; alpha builds the add entry.
                let answer = command(
                    &mut net.alpha,
                    Command::JoinDecision {
                        invite_id: alpha.invite_id,
                        yes: true,
                    },
                );
                let Answer::File { bytes, .. } = answer else {
                    panic!("no add entry: {answer:?}");
                };
                let add = SignedEntry::decode(&bytes).expect("the add entry");
                net.names.push((add.body.entry_id(&P), "add".to_string()));
                built = Some(add);
                net.step("alpha");
            }
            if (to, ctype) == ("hub", JOIN_DECISION) {
                // The tool has the add approved and publishes it at alpha.
                let body = built.take().expect("the add was built").body;
                let mut approved =
                    signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active);
                approved.cosign = None;
                let submit = Frame::Submit(approved.encode()).encode().1;
                let answer = command(
                    &mut net.alpha,
                    Command::Publish {
                        ctype: SUBMIT,
                        body: &submit,
                    },
                );
                assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
                net.step("alpha");
            }
        } else if line == "RUN" {
            net.log.push(line.clone());
            after_run = true;
            while let Some(fid) = net.flight.first().map(|f| f.fid) {
                let (to, ctype) = net.deliver(fid);
                net.step(to);
                net.joiner_lines();
                if (to, ctype) == ("signer", SUBMIT) {
                    // The signer's clock runs to its next heartbeat's second.
                    let mut ticks = 0;
                    while !net.signer.sent.iter().any(|(_, c, _)| *c == HEARTBEAT) {
                        net.signer.tick(1);
                        ticks += 1;
                        assert!(ticks <= 60, "no heartbeat in 60 seconds");
                    }
                    net.step("signer");
                }
            }
        } else {
            panic!("a line of the record this replay does not know: {line}");
        }
    }

    // Every line, but for the remark in brackets at the end of two of them.
    let bare = |l: &String| -> String {
        if l.starts_with("JOIN joiner hub")
            || l.starts_with("> HOLD joiner h")
            || l.starts_with("HELD hub h")
        {
            l.split(" (").next().expect("a line").to_string()
        } else {
            l.clone()
        }
    };
    let ours: Vec<String> = net.log.iter().map(bare).collect();
    let theirs: Vec<String> = want.iter().map(bare).collect();
    let at = ours
        .iter()
        .zip(&theirs)
        .position(|(a, b)| a != b)
        .unwrap_or(ours.len().min(theirs.len()));
    assert!(
        ours == theirs,
        "line {} differs.\n  the record: {:?}\n  the nodes:  {:?}\n\nTHE NODES' WHOLE LOG:\n{}\n",
        at + 1,
        theirs.get(at),
        ours.get(at),
        ours.join("\n")
    );
    // The end: the joiner's top and est are 5000 and its head is the add at epoch 9;
    // the hub's top is 5000 and its head the add.
    let add = net.names.last().expect("the add").0;
    assert_eq!(net.joiner.node.time(), (Some(5000), Some(5000)));
    let log = net.joiner.node.machine().expect("running").log();
    assert_eq!((log.head(), log.head_epoch()), (add, 9));
    assert_eq!(
        net.joiner.forgot,
        [principal],
        "and the join session is ended"
    );
    assert_eq!(net.hub.node.time().0, Some(5000));
    let log = net.hub.node.machine().expect("running").log();
    assert_eq!((log.head(), log.head_epoch()), (add, 9));
}

/// The first 8 bytes in hex and three dots, as the record writes a frame.
fn head_of(bytes: &[u8]) -> String {
    let hex: String = bytes.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{hex}...")
}

/// Control §8 (draft 97): an `INVITE` is sent again by its issuer 1, 2 and 4 seconds one
/// after the other while the hub has not answered; a hub that holds the invite answers
/// the REPEAT with code 5, and the issuer takes that as "held" (it shows the hub's code
/// as 0); a 5 that answers an `INVITE` sent once is a refusal, as before. And an
/// `INVITE_END` is sent again the same way, until its `INVITE_RESULT`.
#[test]
fn an_invite_and_its_end_are_sent_again_and_a_5_for_a_repeat_is_held() {
    let status = |host: &mut Host| match command(host, Command::Status) {
        Answer::Done(text) => text,
        other => panic!("no status: {other:?}"),
    };
    let result = |invite_id: [u8; 8], code: u8| Frame::InviteResult { invite_id, code }.encode().1;
    // Nothing answers: again at 1, 3 and 7 seconds, the same frame, and then no more.
    let mut alpha = alpha_at_e8();
    let hub = alpha.hub;
    assert!(matches!(issue(&mut alpha), Answer::Done(_)));
    let first = one(&mut alpha.host, hub, INVITE);
    for (second, again) in [
        (1, true),
        (2, false),
        (3, true),
        (4, false),
        (7, true),
        (8, false),
    ] {
        let now = alpha.host.ms / 1000;
        alpha.host.tick(second - now);
        if again {
            assert_eq!(
                one(&mut alpha.host, hub, INVITE),
                first,
                "again at {second} s"
            );
        } else {
            assert!(alpha.host.sent.is_empty(), "nothing at {second} s");
        }
    }
    alpha.host.tick(60);
    assert!(
        !alpha.host.sent.iter().any(|(_, ctype, _)| *ctype == INVITE),
        "let go after the third"
    );
    alpha.host.sent.clear();
    // The hub's answer to the first was lost; it answers the repeat with 5: held.
    let mut alpha = alpha_at_e8();
    let id = alpha.invite_id;
    assert!(matches!(issue(&mut alpha), Answer::Done(_)));
    one(&mut alpha.host, hub, INVITE);
    alpha.host.tick(1);
    one(&mut alpha.host, hub, INVITE);
    alpha.host.frame(hub, 1, INVITE_RESULT, &result(id, 5));
    let text = status(&mut alpha.host);
    assert!(
        text.contains("code 0]") && !text.contains("code 5"),
        "{text}"
    );
    alpha.host.tick(10);
    assert!(
        !alpha
            .host
            .sent
            .iter()
            .any(|(_, ctype, _)| *ctype == INVITE || *ctype == INVITE_END),
        "answered: not sent again"
    );
    // A 5 for an INVITE sent once is the hub's refusal.
    let mut alpha = alpha_at_e8();
    assert!(matches!(issue(&mut alpha), Answer::Done(_)));
    one(&mut alpha.host, hub, INVITE);
    alpha.host.frame(hub, 1, INVITE_RESULT, &result(id, 5));
    assert!(status(&mut alpha.host).contains("code 5]"));
    // The withdrawal: the INVITE is no longer sent again, its end is, until answered.
    let mut alpha = alpha_at_e8();
    assert!(matches!(issue(&mut alpha), Answer::Done(_)));
    one(&mut alpha.host, hub, INVITE);
    let end = Frame::InviteEnd { invite_id: id }.encode().1;
    let answer = command(
        &mut alpha.host,
        Command::Publish {
            ctype: INVITE_END,
            body: &end,
        },
    );
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    assert_eq!(one(&mut alpha.host, hub, INVITE_END), end);
    alpha.host.tick(1);
    assert_eq!(
        one(&mut alpha.host, hub, INVITE_END),
        end,
        "its end again, alone"
    );
    alpha.host.frame(hub, 1, INVITE_RESULT, &result(id, 7));
    alpha.host.tick(10);
    assert!(
        !alpha
            .host
            .sent
            .iter()
            .any(|(_, ctype, _)| *ctype == INVITE || *ctype == INVITE_END),
        "answered: not sent again"
    );
}

/// CN176 (control draft 111, §8.1's table): a first answer that is late, and the
/// repeat's answer after it. The status, and the frames sent after the first answer.
fn cn176_status(host: &mut Host) -> String {
    match command(host, Command::Status) {
        Answer::Done(text) => text,
        other => panic!("no status: {other:?}"),
    }
}

/// The hub's `INVITE_RESULT` with `code` for the issuer's invite, received.
fn cn176_answer(alpha: &mut Issuer, code: u8) {
    let invite_id = alpha.invite_id;
    let body = Frame::InviteResult { invite_id, code }.encode().1;
    alpha.host.frame(alpha.hub, 1, INVITE_RESULT, &body);
}

/// Whether any frame of `ctype` was sent.
fn cn176_sent(alpha: &Issuer, ctype: u8) -> bool {
    alpha.host.sent.iter().any(|(_, c, _)| *c == ctype)
}

/// CN176 (a): I's `INVITE`; H's 0 is 1.5 s on its way, so I's repeat goes at 1 s, and
/// H answers it 5. I shows the invite held after the 0 and still after the 5 (not
/// "code 5"), and sends no copy after the 0.
#[test]
fn cn176a_an_invites_late_0_then_its_repeats_5_is_held() {
    let mut alpha = alpha_at_e8();
    let hub = alpha.hub;
    assert!(matches!(issue(&mut alpha), Answer::Done(_)));
    let first = one(&mut alpha.host, hub, INVITE);
    alpha.host.tick(1);
    assert_eq!(
        one(&mut alpha.host, hub, INVITE),
        first,
        "the repeat at 1 s"
    );
    cn176_answer(&mut alpha, 0);
    let text = cn176_status(&mut alpha.host);
    assert!(text.contains("code 0]"), "held after the 0: {text}");
    cn176_answer(&mut alpha, 5);
    let text = cn176_status(&mut alpha.host);
    assert!(
        text.contains("code 0]") && !text.contains("code 5"),
        "still held after the repeat's 5: {text}"
    );
    alpha.host.tick(10);
    assert!(!cn176_sent(&alpha, INVITE), "no copy after the 0");
}

/// CN176 (b): H holds a live, unbound invite of I's; I's `INVITE_END`; H's 7 is 1.5 s on
/// its way, so I's repeat goes at 1 s, and H answers it 7 again. I shows the invite
/// withdrawn after the first 7 and still after the second, and sends no copy after the
/// first.
#[test]
fn cn176b_an_ends_late_7_then_its_repeats_7_is_withdrawn() {
    let mut alpha = alpha_at_e8();
    let (hub, id) = (alpha.hub, alpha.invite_id);
    assert!(matches!(issue(&mut alpha), Answer::Done(_)));
    one(&mut alpha.host, hub, INVITE);
    cn176_answer(&mut alpha, 0);
    let end = Frame::InviteEnd { invite_id: id }.encode().1;
    let answer = command(
        &mut alpha.host,
        Command::Publish {
            ctype: INVITE_END,
            body: &end,
        },
    );
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    assert_eq!(one(&mut alpha.host, hub, INVITE_END), end);
    alpha.host.tick(1);
    assert_eq!(
        one(&mut alpha.host, hub, INVITE_END),
        end,
        "the repeat at 1 s"
    );
    cn176_answer(&mut alpha, 7);
    let text = cn176_status(&mut alpha.host);
    assert!(
        text.contains("(withdrawn)") && text.contains("code 7]"),
        "withdrawn after the first 7: {text}"
    );
    cn176_answer(&mut alpha, 7);
    let text = cn176_status(&mut alpha.host);
    assert!(
        text.contains("(withdrawn)") && text.contains("code 7]"),
        "still withdrawn after the second: {text}"
    );
    alpha.host.tick(10);
    assert!(
        !cn176_sent(&alpha, INVITE_END) && !cn176_sent(&alpha, INVITE),
        "no copy after the first 7"
    );
}

/// CN177 (control draft 113): an `INVITE`'s answer that comes after the invite was
/// withdrawn, with the hub and its issuer real nodes. Which of the three late answers
/// comes last: `Late::Five` (a) the repeat's 5 on its way back, `Late::Repeat` (b) the
/// repeat itself on its way to the hub (it arrives after the `INVITE_END`, and the hub,
/// which remembers the withdrawn invite's `nonce`, answers 5), `Late::Zero` (c) the first
/// copy's 0. Returns the issuer's status after each answer it was given, and the frames
/// it sent after the 7.
#[derive(Clone, Copy, PartialEq)]
enum Late {
    Five,
    Repeat,
    Zero,
}

fn cn177(late: Late) -> (Vec<String>, Vec<u8>) {
    let mut hub = hub_at_e8();
    let mut alpha = alpha_at_e8();
    let (hub_id, alpha_id, id) = (alpha.hub, hub.alpha, alpha.invite_id);
    let mut shown = Vec::new();
    // The hub's answer to one frame of alpha's.
    let answer = |hub: &mut Ref, ctype: u8, body: &[u8]| -> Vec<u8> {
        hub.host.frame(alpha_id, 1, ctype, body);
        one(&mut hub.host, alpha_id, INVITE_RESULT)
    };
    let give = |alpha: &mut Issuer, shown: &mut Vec<String>, result: &[u8]| {
        alpha.host.frame(hub_id, 1, INVITE_RESULT, result);
        shown.push(cn176_status(&mut alpha.host));
    };
    // 0 s: the INVITE, held at the hub (its answer 0 is on its way).
    assert!(matches!(issue(&mut alpha), Answer::Done(_)));
    let first = one(&mut alpha.host, hub_id, INVITE);
    let zero = answer(&mut hub, INVITE, &first);
    assert_eq!(zero.last(), Some(&0), "held");
    // 1 s: no answer yet, so the repeat.
    alpha.host.tick(1);
    hub.host.tick(1);
    let repeat = one(&mut alpha.host, hub_id, INVITE);
    assert_eq!(repeat, first, "the repeat at 1 s");
    let mut five = None;
    match late {
        Late::Five => {
            five = Some(answer(&mut hub, INVITE, &repeat));
            give(&mut alpha, &mut shown, &zero);
        }
        Late::Repeat => give(&mut alpha, &mut shown, &zero),
        Late::Zero => {
            let r = answer(&mut hub, INVITE, &repeat);
            give(&mut alpha, &mut shown, &r);
        }
    }
    // 2 s: the INVITE_END, answered 7.
    let end = Frame::InviteEnd { invite_id: id }.encode().1;
    let a = command(
        &mut alpha.host,
        Command::Publish {
            ctype: INVITE_END,
            body: &end,
        },
    );
    assert!(matches!(a, Answer::Done(_)), "{a:?}");
    assert_eq!(one(&mut alpha.host, hub_id, INVITE_END), end);
    let seven = answer(&mut hub, INVITE_END, &end);
    assert_eq!(seven.last(), Some(&7), "ended by its issuer");
    give(&mut alpha, &mut shown, &seven);
    // Then the late one.
    let last = match late {
        Late::Five => five.expect("the repeat's 5"),
        Late::Repeat => answer(&mut hub, INVITE, &repeat),
        Late::Zero => zero,
    };
    let code = *last.last().expect("a code");
    give(&mut alpha, &mut shown, &last);
    alpha.host.tick(10);
    let sent = alpha.host.sent.iter().map(|(_, c, _)| *c).collect();
    assert_eq!(
        code,
        if late == Late::Zero { 0 } else { 5 },
        "the late answer"
    );
    (shown, sent)
}

/// The three steps of CN177's status: held, then withdrawn, then still withdrawn.
fn cn177_check(shown: &[String], sent: &[u8]) {
    assert_eq!(shown.len(), 3, "{shown:?}");
    assert!(
        shown[0].contains("code 0]") && !shown[0].contains("(withdrawn)"),
        "held: {}",
        shown[0]
    );
    for (when, s) in [
        ("after the 7", &shown[1]),
        ("after the late answer", &shown[2]),
    ] {
        assert!(
            s.contains("(withdrawn)")
                && s.contains("code 7]")
                && !s.contains("code 0]")
                && !s.contains("code 5"),
            "withdrawn {when}: {s}"
        );
    }
    assert!(
        !sent.contains(&INVITE) && !sent.contains(&INVITE_END),
        "no copy after the 7: {sent:?}"
    );
}

/// CN177 (a): the repeat's 5 is 3 s on its way and comes after the withdrawal's 7.
#[test]
fn cn177_a_a_late_5_after_the_withdrawals_7_changes_nothing() {
    let (shown, sent) = cn177(Late::Five);
    cn177_check(&shown, &sent);
}

/// CN177 (b): the repeat reaches the hub after the `INVITE_END`; the hub holds no
/// invite and answers 5 (the withdrawn invite's `nonce` remembered). The same at I.
#[test]
fn cn177_b_a_repeat_that_reaches_the_hub_after_the_end_changes_nothing() {
    let (shown, sent) = cn177(Late::Repeat);
    cn177_check(&shown, &sent);
}

/// CN177 (c): the first copy's 0 is the late one; the repeat's 5 came before the
/// withdrawal and was taken as held.
#[test]
fn cn177_c_a_late_0_after_the_withdrawals_7_changes_nothing() {
    let (shown, sent) = cn177(Late::Zero);
    cn177_check(&shown, &sent);
}

/// A time in a record (seconds, to a tenth), in ms.
fn record_ms(s: &str) -> u64 {
    (s.trim().parse::<f64>().expect(s) * 1000.0).round() as u64
}

/// How long a copy the issuer sent is on its way to the hub, from its `SEND` line: "(1.5
/// s to H)", or nothing said (0).
fn to_hub_ms(line: &str) -> u64 {
    match line.find(" s to H)") {
        Some(b) => {
            let a = line[..b].rfind('(').expect(line);
            record_ms(&line[a + 1..b])
        }
        None => 0,
    }
}

/// How long the hub's answer is on its way back, from its line: "(the answer 3 s on its
/// way)" or "(on its way 1.5 s)".
fn back_ms(line: &str) -> u64 {
    let between = |from: &str, to: &str| {
        line.find(from).map(|a| {
            let rest = &line[a + from.len()..];
            record_ms(&rest[..rest.find(to).expect(line)])
        })
    };
    between("(the answer ", " s on its way")
        .or_else(|| between("(on its way ", " s)"))
        .expect(line)
}

/// The code of the hub's answer in its line ("INVITE_RESULT 5").
fn hub_code(line: &str) -> u64 {
    let a = line.find("INVITE_RESULT ").expect(line) + "INVITE_RESULT ".len();
    let digits: String = line[a..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse().expect(line)
}

/// What the issuer's status shows of its one invite at its one hub, in the record's
/// words; the status itself if it is neither.
fn in_words(status: &str) -> String {
    let withdrawn = status.contains("(withdrawn)");
    let only = |code: &str| {
        ["code 0]", "code 5]", "code 7]"]
            .iter()
            .all(|c| (*c == code) == status.contains(c))
    };
    if withdrawn && only("code 7]") {
        "ended by its issuer".into()
    } else if !withdrawn && only("code 0]") {
        "held".into()
    } else {
        status.to_string()
    }
}

/// One case of the reference's records `node-invite-late-answer` (CN176) and
/// `node-invite-answer-after-withdrawal` (CN177) on a real issuer and hub. The record's
/// lines give the times: what the issuer's tool asks for (a `SEND` line that is not
/// "(again)": the issuer's repeats are its own), how long each copy is on its way to
/// the hub, and how long each of the hub's answers is on its way back, in the order the
/// hub reads the copies. The clock runs in tenths of a second, to 8 s; each machine is
/// given the ticks it asks for. Then the issuer's sends, the answers it was given with
/// what its status shows after each, and the hub's code for each copy with what it
/// holds after it, must be the record's. `held_first`: the hub already holds the
/// invite, and the issuer knows it (CN176 (b)). What the hub holds is read from its
/// counts: an invite it held and has not ended is "waiting" with its nonce live; one
/// ended is "ended", and remembered as ended and as withdrawn (only its issuer ends one
/// here).
fn invite_answers_replay(record: &Json, name: &str, held_first: bool) {
    let case = record.get(name);
    let mut hub = hub_at_e8();
    let mut alpha = alpha_at_e8();
    let (hub_id, alpha_id, id) = (alpha.hub, hub.alpha, alpha.invite_id);
    let start = hub.host.node.counts();
    if held_first {
        assert!(matches!(issue(&mut alpha), Answer::Done(_)));
        let frame = one(&mut alpha.host, hub_id, INVITE);
        hub.host.frame(alpha_id, 1, INVITE, &frame);
        let result = one(&mut hub.host, alpha_id, INVITE_RESULT);
        assert_eq!(result.last(), Some(&0), "{name}: held");
        alpha.host.frame(hub_id, 1, INVITE_RESULT, &result);
        alpha.host.sent.clear();
    }
    let lines: Vec<&str> = case.get("lines").list().iter().map(Json::text).collect();
    let at = |l: &str| record_ms(&l[..l.find('>').expect(l)]);
    let asks: Vec<(u64, &str)> = lines
        .iter()
        .filter(|l| l.contains("> SEND I H ") && !l.contains("(again)"))
        .map(|l| {
            let what = l["> SEND I H ".len() + l.find("> SEND I H ").unwrap()..]
                .split_whitespace()
                .next()
                .unwrap();
            (at(l), what)
        })
        .collect();
    let to_hub: Vec<u64> = lines
        .iter()
        .filter(|l| l.contains("> SEND I H "))
        .map(|l| to_hub_ms(l))
        .collect();
    let hub_lines: Vec<&&str> = lines.iter().filter(|l| l.contains("> H ")).collect();
    let back: Vec<u64> = hub_lines.iter().map(|l| back_ms(l)).collect();
    let name_of = |ctype: u8| match ctype {
        INVITE => "INVITE",
        INVITE_END => "INVITE_END",
        _ => unreachable!(),
    };
    let end = Frame::InviteEnd { invite_id: id }.encode().1;
    let t0 = alpha.host.ms.max(hub.host.ms);
    let (mut to_h, mut to_i) = (Vec::new(), Vec::new());
    let (mut sends, mut answers, mut read) = (Vec::new(), Vec::new(), Vec::new());
    for step in 0..=80u64 {
        let (t, now) = (t0 + step * 100, step * 100);
        while alpha.host.quiet_step(t) {}
        while hub.host.quiet_step(t) {}
        for (_, what) in asks.iter().filter(|(a, _)| *a == now) {
            let answer = match *what {
                "INVITE" => issue(&mut alpha),
                "INVITE_END" => command(
                    &mut alpha.host,
                    Command::Publish {
                        ctype: INVITE_END,
                        body: &end,
                    },
                ),
                other => panic!("{name}: a request {other}"),
            };
            assert!(matches!(answer, Answer::Done(_)), "{name}: {answer:?}");
        }
        let mut give_sends = |alpha: &mut Issuer, to_h: &mut Vec<(u64, u8, Vec<u8>)>| {
            for (to, ctype, body) in alpha.host.sent.drain(..) {
                if to == hub_id && (ctype == INVITE || ctype == INVITE_END) {
                    let on_way = to_hub.get(sends.len()).copied().unwrap_or(0);
                    sends.push((now, name_of(ctype).to_string()));
                    to_h.push((t + on_way, ctype, body));
                }
            }
        };
        give_sends(&mut alpha, &mut to_h);
        for (_, ctype, body) in to_h.iter().filter(|(a, _, _)| *a == t) {
            hub.host.sent.clear();
            hub.host.frame(alpha_id, 1, *ctype, body);
            let result = one(&mut hub.host, alpha_id, INVITE_RESULT);
            let c = hub.host.node.counts();
            let held = c.invites_held - start.invites_held;
            let ended = c.invites_ended - start.invites_ended;
            let invites: Vec<String> = (0..held)
                .map(|_| if ended > 0 { "ended" } else { "waiting" }.to_string())
                .collect();
            let on_way = back.get(read.len()).copied().unwrap_or(0);
            read.push((
                now,
                name_of(*ctype).to_string(),
                u64::from(*result.last().expect("a code")),
                invites,
                held - ended,
                ended,
            ));
            to_i.push((t + on_way, result));
        }
        for (_, result) in to_i.iter().filter(|(a, _)| *a == t) {
            alpha.host.frame(hub_id, 1, INVITE_RESULT, result);
            let shown = in_words(&cn176_status(&mut alpha.host));
            answers.push((now, u64::from(*result.last().expect("a code")), shown));
        }
        give_sends(&mut alpha, &mut to_h);
    }
    // The record's, in the same shapes.
    let ms = |j: &Json| record_ms(j.text());
    let want_sends: Vec<(u64, String)> = case
        .get("I's sends (t, what)")
        .list()
        .iter()
        .map(|s| (ms(&s.list()[0]), s.list()[1].text().to_string()))
        .collect();
    assert_eq!(sends, want_sends, "{name}: the issuer's sends");
    let want_answers: Vec<(u64, u64, String)> = case
        .get("I's answers (t, code, what its tool shows)")
        .list()
        .iter()
        .map(|a| {
            let a = a.list();
            (ms(&a[0]), a[1].number(), a[2].text().to_string())
        })
        .collect();
    assert_eq!(
        answers, want_answers,
        "{name}: the answers and the issuer's status"
    );
    // The reference's tool counts no refusal; this issuer has no such count, and what
    // its status shows is above.
    assert!(
        matches!(case.get("I's counts"), Json::Object(p) if p.is_empty()),
        "{name}: the record counts something"
    );
    let copies = case
        .opt("at H (each copy as H read it)")
        .or_else(|| case.opt("H after each copy"))
        .expect("the hub's copies")
        .list();
    let want_read: Vec<(u64, String, u64, Vec<String>, u64, u64)> = copies
        .iter()
        .zip(&hub_lines)
        .map(|(c, line)| {
            let h = c.opt("H after it").unwrap_or_else(|| c.get("H"));
            let invites = h.get("invites (id, state, bound)").list();
            for i in invites {
                assert_eq!(i.list()[0].text(), json::hex(&id), "{name}: the invite");
                assert!(matches!(i.list()[2], Json::Bool(false)), "{name}: unbound");
            }
            let ended = h.get("ended invites remembered").number();
            assert_eq!(
                h.get("withdrawn remembered (invite_id, issuer)")
                    .list()
                    .len() as u64,
                ended,
                "{name}: every invite ended here was withdrawn by its issuer"
            );
            let kind = c.opt("copy").map_or_else(
                || line.split_whitespace().nth(3).unwrap().to_string(),
                |k| k.text().split_whitespace().next().unwrap().to_string(),
            );
            let kind = if kind == "INVITE_RESULT" {
                // CN176's lines name the answer, not the copy: the copy is the SEND at
                // the same instant.
                lines
                    .iter()
                    .find(|l| l.contains("> SEND I H ") && at(l) == at(line))
                    .and_then(|l| l.split_whitespace().nth(5))
                    .expect("the copy")
                    .to_string()
            } else {
                kind
            };
            (
                ms(c.get("t (s)")),
                kind,
                c.opt("answer").map_or_else(|| hub_code(line), Json::number),
                invites
                    .iter()
                    .map(|i| i.list()[1].text().to_string())
                    .collect(),
                h.get("live nonces").list().len() as u64,
                ended,
            )
        })
        .collect();
    assert_eq!(
        copies.len(),
        hub_lines.len(),
        "{name}: a line for each copy"
    );
    assert_eq!(
        read, want_read,
        "{name}: what the hub read, answered and holds"
    );
}

/// CN176 (control draft 111) on the reference's record `node-invite-late-answer`, with
/// the hub and its issuer real nodes ([`invite_answers_replay`]).
#[test]
fn cn176_the_references_record_node_invite_late_answer() {
    let record = json::vector("node/node-invite-late-answer");
    assert_eq!(record.get("record").text(), "node-invite-late-answer");
    invite_answers_replay(&record, "(a) INVITE", false);
    invite_answers_replay(&record, "(b) INVITE_END", true);
}

/// CN177 (control draft 113) on the reference's record
/// `node-invite-answer-after-withdrawal`, with the hub and its issuer real nodes
/// ([`invite_answers_replay`]).
#[test]
fn cn177_the_references_record_node_invite_answer_after_withdrawal() {
    let record = json::vector("node/node-invite-answer-after-withdrawal");
    assert_eq!(
        record.get("record").text(),
        "node-invite-answer-after-withdrawal"
    );
    for name in ["(a)", "(b) the repeat slow", "(c) the 0 late"] {
        invite_answers_replay(&record, name, false);
    }
}

/// CN167 on the reference's record `node-invite-repeat` (control §9.1 "Withdrawing",
/// step 2, draft 99), with the hub and the issuer real nodes on the reference's chain
/// and its invite inv1: (a) the issuer's `INVITE_END` again after its answer was lost,
/// which is also `node-makers` (e) (the seconds the issuer sends, the hub's two
/// codes, the one the issuer has); (b) another member's; (d) after the hub's restart;
/// (e) the first one lost and the invite bound before the repeat. What the issuer's
/// tool shows is this node's status line, which gives the hub's code: 7 for the
/// record's "ended by its issuer", 8 for its "the hub holds no unbound invite with
/// this invite_id". ((c) and (f) are in `invites`, on the harness's world.)
#[test]
fn cn167_the_references_record_of_an_invite_end_sent_again_with_the_hub_and_its_issuer_real() {
    let record = json::vector("node/node-invite-repeat");
    let makers = json::vector("node/node-makers");
    let code = |case: &str, key: &str| record.get(case).get(key).number() as u8;
    let shown = |case: &Json| -> Vec<String> {
        case.get("I's tool shows")
            .list()
            .iter()
            .map(|l| l.text().to_string())
            .collect()
    };
    // The hub holds alpha's inv1, live and unbound, and alpha knows it does.
    let begin = || {
        let mut hub = hub_at_e8();
        let mut alpha = alpha_at_e8();
        let (hub_id, alpha_id) = (alpha.hub, hub.alpha);
        assert!(matches!(issue(&mut alpha), Answer::Done(_)));
        let frame = one(&mut alpha.host, hub_id, INVITE);
        hub.host.frame(alpha_id, 1, INVITE, &frame);
        let result = one(&mut hub.host, alpha_id, INVITE_RESULT);
        assert_eq!(result.last(), Some(&0), "held");
        alpha.host.frame(hub_id, 1, INVITE_RESULT, &result);
        alpha.host.sent.clear();
        (hub, alpha)
    };
    // alpha withdraws at 0 s; ten seconds, each machine run every second. The hub's
    // answer is lost at the seconds `lost_back`; alpha's frame at `lost_in`; `between`
    // runs at the hub after the first second's frames. Returns the seconds alpha sent,
    // the hub's codes, and the codes alpha was given.
    let withdraw = |hub: &mut Ref,
                    alpha: &mut Issuer,
                    lost_in: &[u64],
                    lost_back: &[u64],
                    between: &dyn Fn(&mut Ref)| {
        let (hub_id, alpha_id, id) = (alpha.hub, hub.alpha, alpha.invite_id);
        let end = Frame::InviteEnd { invite_id: id }.encode().1;
        let answer = command(
            &mut alpha.host,
            Command::Publish {
                ctype: INVITE_END,
                body: &end,
            },
        );
        assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
        let (mut sent_at, mut codes, mut got) = (Vec::new(), Vec::new(), Vec::new());
        for t in 0..=10u64 {
            if t > 0 {
                alpha.host.tick(1);
                hub.host.tick(1);
                hub.host.sent.clear();
            }
            let ends: Vec<Vec<u8>> = alpha
                .host
                .sent
                .drain(..)
                .filter(|(to, ctype, _)| *to == hub_id && *ctype == INVITE_END)
                .map(|(_, _, body)| body)
                .collect();
            for body in ends {
                assert_eq!(body, end);
                sent_at.push(t);
                if lost_in.contains(&t) {
                    continue;
                }
                hub.host.frame(alpha_id, 1, INVITE_END, &body);
                let result = one(&mut hub.host, alpha_id, INVITE_RESULT);
                codes.push(*result.last().expect("a code"));
                if !lost_back.contains(&t) {
                    alpha.host.frame(hub_id, 1, INVITE_RESULT, &result);
                    got.push(*result.last().expect("a code"));
                }
            }
            if t == 0 {
                between(hub);
            }
        }
        (sent_at, codes, got)
    };
    let numbers = |list: &Json| -> Vec<u64> { list.list().iter().map(|n| n.number()).collect() };

    // (a), and node-makers (e): the first answer is lost.
    let (mut hub, mut alpha) = begin();
    let before = hub.host.node.counts();
    let (sent_at, codes, got) = withdraw(&mut hub, &mut alpha, &[], &[0], &|_| {});
    let e = makers.get("(e) INVITE_END, its first result lost");
    assert_eq!(sent_at, numbers(e.get("M sent (t)")), "(e): the seconds");
    let as_u64 = |codes: &[u8]| codes.iter().map(|c| u64::from(*c)).collect::<Vec<_>>();
    assert_eq!(
        as_u64(&codes),
        numbers(e.get("hub's answers (code)")),
        "(e)"
    );
    assert_eq!(as_u64(&got), numbers(e.get("results M got (code)")), "(e)");
    assert_eq!(
        codes,
        [
            code("(a)", "first answer (lost)"),
            code("(a)", "the repeat 1 s later")
        ]
    );
    // Nothing at the hub changed with the repeat: one invite ended, once.
    let after = hub.host.node.counts();
    assert_eq!(after.invites_ended, before.invites_ended + 1);
    assert_eq!(
        shown(record.get("(a)")),
        ["INVITE_RESULT: ended by its issuer"]
    );
    assert!(state_of(&mut alpha.host).contains("code 7]"));
    // (b) Another member's INVITE_END for that id.
    let (other, id) = (hub.bravo, alpha.invite_id);
    let end = Frame::InviteEnd { invite_id: id }.encode().1;
    hub.host.sent.clear();
    hub.host.frame(other, 2, INVITE_END, &end);
    let result = one(&mut hub.host, other, INVITE_RESULT);
    assert_eq!(
        result.last(),
        Some(&code("(b)", "charlie's INVITE_END for that invite_id"))
    );
    // (d) The hub restarts: what it remembered is gone with its invites.
    let alpha_id = hub.alpha;
    hub.host.crash();
    hub.host.session_up(alpha_id, 1);
    hub.host.sent.clear();
    hub.host.frame(alpha_id, 1, INVITE_END, &end);
    let result = one(&mut hub.host, alpha_id, INVITE_RESULT);
    assert_eq!(
        result.last(),
        Some(&code("(d)", "I's repeat after the hub's restart"))
    );

    // (e) The first INVITE_END is lost on the way; a joiner binds the invite; the
    // repeat is answered 8 and the join goes on.
    let (mut hub, mut alpha) = begin();
    let before = hub.host.node.counts();
    let bind = |hub: &mut Ref| {
        let mut joiner = [0u8; 16];
        joiner[..8].copy_from_slice(&id);
        let mut addr = [0u8; 16];
        addr[10] = 0xff;
        addr[11] = 0xff;
        addr[12..].copy_from_slice(&[198, 18, 0, 200]);
        hub.host.give(Input::SessionUp {
            peer: joiner,
            session: 9,
            kind: SessionKind::Join,
            roster: (0, [0; 8]),
            join: Some(JoinFrom {
                static_key: [7; 32],
                addr,
                port: 40000,
            }),
        });
        hub.host.sent.clear();
    };
    let (sent_at, codes, got) = withdraw(&mut hub, &mut alpha, &[0], &[], &bind);
    assert_eq!(sent_at, [0, 1], "(e)");
    assert_eq!(codes, [code("(e)", "I's repeat")], "(e)");
    assert_eq!(got, codes, "(e)");
    // The invite is still at the hub, bound: nothing ended.
    let after = hub.host.node.counts();
    assert_eq!(after.invites_ended, before.invites_ended, "(e)");
    assert_eq!(after.invites_held, before.invites_held, "(e)");
    let at_hub = record.get("(e)").get("the invite at the hub").list();
    assert_eq!(at_hub[0].text(), "waiting");
    assert_eq!(
        shown(record.get("(e)")),
        ["INVITE_RESULT: the hub holds no unbound invite with this invite_id"]
    );
    assert!(state_of(&mut alpha.host).contains("code 8]"));
}
