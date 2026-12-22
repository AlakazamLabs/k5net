//! Slice 4e: the hub's half of a join (control §9.2; rows CN16, CN23).
//!
//! No node-level record of the reference stands behind these yet (it will record a
//! join through a hub): each case is this crate's own reading of the spec.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::timecase::Kc;
use judge::{CoSigner, Token, hybrid, hybrid_sign, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5control::frames::Frame;
use k5control::objects::{Invite, check_commit};
use k5control::state::Member;
use k5node::{Input, JoinFrom, PeerId, Role, SessionKind};
use k5p_crypto::Provider;
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;
const HEARTBEAT: u8 = 0x13;
const INVITE: u8 = 0x19;
const JOIN_WAITING: u8 = 0x1B;
const JOIN_NONCE: u8 = 0x1C;
const JOIN_REVEAL: u8 = 0x1D;
const JOIN_DECISION: u8 = 0x1E;
const J_HELLO: u8 = 0x20;
const J_NONCE: u8 = 0x21;
const J_REVEAL: u8 = 0x22;
const J_DONE: u8 = 0x23;
const J_REFUSED: u8 = 0x24;
const H1000: &str = "HB h1000 s1 1000 0 on";
const ID: [u8; 8] = [0x77; 8];
const N_J: [u8; 32] = [0x2A; 32];
const N_A: [u8; 32] = [0x2B; 32];

/// The join's source address: 198.18.0.200 as `::ffff:a.b.c.d`, port 40000.
fn source() -> ([u8; 16], u16) {
    let mut addr = [0u8; 16];
    addr[10] = 0xff;
    addr[11] = 0xff;
    addr[12..].copy_from_slice(&[198, 18, 0, 200]);
    (addr, 40000)
}

fn admin(kc: &Kc) -> PeerId {
    kc.world
        .state
        .members
        .iter()
        .find(|m| m.role == 1)
        .expect("the world has a member whose role is admin")
        .peer_id
}

/// The invite of these cases: `guest`, 198.18.0.177, its own /64; 300 seconds.
fn the_invite(kc: &Kc, issuer: PeerId) -> (Invite, [u8; 32]) {
    let join_psk = [0x77; 32];
    let mut name = [0u8; 32];
    name[..5].copy_from_slice(b"guest");
    let mut v6 = [0u8; 16];
    v6[..6].copy_from_slice(&[0x20, 0x01, 0x00, 0x02, 0x00, 0x00]);
    v6[6] = 0x40;
    v6[7] = 0x77;
    v6[15] = 1;
    let mut invite = Invite {
        network_id: kc.world.chain[0].body.entry_id(&P),
        invite_id: ID,
        psk_commit: P.hash(&[b"k5p join commit", &join_psk[..]]),
        name,
        role: 2,
        v4: [198, 18, 0, 177],
        v6,
        life: 300,
        epoch: 0,
        nonce: [0x77; 16],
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
        index as u8,
        Token::A.sign(b"k5r invite", &invite.approved_part()),
    );
    invite.signer_sig = hybrid_sign(&hybrid(0x24), b"k5r invite", &invite.signed_part());
    (invite, join_psk)
}

/// The joiner's proposed record: delta's keys, with the fields the invite fills zero.
fn proposed(kc: &mut Kc) -> Member {
    let mut record = kc.world.member("delta", "kd");
    record.name = [0; 32];
    record.role = 0;
    record.v4 = [0; 4];
    record.v6 = [0; 16];
    record.counter = 0;
    record
}

fn record_bytes(record: &Member) -> Vec<u8> {
    Change::AddMember(Box::new(record.clone())).encode().1
}

/// A `J_HELLO` body for that record, signed by delta's device key over
/// `invite_id ‖ network_id ‖ proposed record ‖ commit`.
fn hello(kc: &Kc, record: &Member, n_j: &[u8; 32]) -> Vec<u8> {
    let mut body = record_bytes(record);
    let commit = check_commit(&P, n_j, &body);
    body.extend_from_slice(&commit);
    let network_id = kc.world.chain[0].body.entry_id(&P);
    let signed = [&ID[..], &network_id[..], &body[..]].concat();
    let sig = hybrid_sign(&kc.world.device("delta"), b"k5r join", &signed);
    body.extend_from_slice(&sig[..]);
    body
}

struct Join {
    host: Host,
    issuer: PeerId,
    bravo: PeerId,
    joiner: PeerId,
    invite: Invite,
    record: Member,
}

/// A hub that holds the invite, with a session with the issuer (1) and bravo (2) and,
/// with `key`, a join session (9) bound to that static key.
fn hub(kc: &mut Kc, key: Option<[u8; 32]>) -> Join {
    let mut host = started(Role::Hub, kc.hubs["ha"], disk(kc, Some((1000, 1000))));
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    let (issuer, bravo) = (admin(kc), member(kc, "bravo"));
    host.session_up(issuer, 1);
    host.session_up(bravo, 2);
    let (invite, psk) = the_invite(kc, issuer);
    let frame = Frame::Invite {
        invite: invite.encode(),
        join_psk: psk,
    }
    .encode()
    .1;
    host.frame(issuer, 1, INVITE, &frame);
    assert_eq!(host.node.counts().invites_held, 1);
    let mut joiner = [0u8; 16];
    joiner[..8].copy_from_slice(&ID);
    let record = proposed(kc);
    if let Some(static_key) = key {
        let (addr, port) = source();
        host.give(Input::SessionUp {
            peer: joiner,
            session: 9,
            kind: SessionKind::Join,
            roster: (0, [0; 8]),
            join: Some(JoinFrom {
                static_key,
                addr,
                port,
            }),
        });
    }
    host.sent.clear();
    host.trace.clear();
    Join {
        host,
        issuer,
        bravo,
        joiner,
        invite,
        record,
    }
}

fn said(host: &Host, what: &str) -> usize {
    host.trace
        .iter()
        .filter(|line| line.starts_with(what))
        .count()
}

fn refused(code: u8) -> Vec<u8> {
    Frame::JRefused(code).encode().1
}

fn nonce(invite_id: [u8; 8]) -> Vec<u8> {
    Frame::JoinNonce {
        invite_id,
        n_a: N_A,
        head: [0x44; 32],
    }
    .encode()
    .1
}

fn decision(yes: bool) -> Vec<u8> {
    Frame::JoinDecision { invite_id: ID, yes }.encode().1
}

/// The entry that adds the completed record on the world's head: two tokens, co-signed.
fn add_entry(kc: &Kc, record: &Member, invite: &Invite) -> (Vec<u8>, u64) {
    let mut completed = record.clone();
    completed.name = invite.name;
    completed.role = invite.role;
    completed.v4 = invite.v4;
    completed.v6 = invite.v6;
    let state = kc.world.state.clone();
    let change = Change::AddMember(Box::new(completed));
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
    let epoch = body.epoch;
    (
        signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active).encode(),
        epoch,
    )
}

#[test]
fn a_join_through_a_hub_frame_by_frame() {
    let mut kc = world(&["HUBS 3", H1000]);
    let key = proposed(&mut kc).s;
    let Join {
        mut host,
        issuer,
        joiner,
        invite,
        record,
        ..
    } = hub(&mut kc, Some(key));
    let hello = hello(&kc, &record, &N_J);
    // Before J_DONE a join session carries no catch-up frame.
    let ask = Frame::GetEntries {
        from_epoch: 0,
        count: 64,
        want: [0; 32],
    }
    .encode()
    .1;
    host.frame(joiner, 9, GET_ENTRIES, &ask);
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().join_dropped, 1);
    // J_HELLO: the hub's checks pass, and JOIN_WAITING goes to the issuer with the
    // body as received and the address the join came from.
    host.frame(joiner, 9, J_HELLO, &hello);
    let (addr, port) = source();
    let waiting = Frame::JoinWaiting {
        invite_id: ID,
        hello: hello.clone(),
        addr,
        port,
    }
    .encode()
    .1;
    assert_eq!(host.sent, [(issuer, JOIN_WAITING, waiting.clone())]);
    // The joiner resends every second until J_NONCE: it goes to the issuer again.
    host.sent.clear();
    host.frame(joiner, 9, J_HELLO, &hello);
    assert_eq!(host.sent, [(issuer, JOIN_WAITING, waiting)]);
    host.sent.clear();
    // J_REVEAL before any J_NONCE: dropped.
    host.frame(joiner, 9, J_REVEAL, &N_J);
    assert!(host.sent.is_empty());
    // JOIN_NONCE: n_A and the issuer's head go to the joiner with the invite's fields
    // and the hub's own record.
    host.frame(issuer, 1, JOIN_NONCE, &nonce(ID));
    assert_eq!(host.sent.len(), 1);
    let (to, ctype, j_nonce) = host.sent[0].clone();
    assert_eq!((to, ctype), (joiner, J_NONCE));
    let own = kc
        .world
        .state
        .hubs
        .iter()
        .find(|h| h.peer_id == kc.hubs["ha"])
        .expect("the hub's own record")
        .clone();
    assert_eq!(
        Frame::decode(J_NONCE, &j_nonce),
        Ok(Frame::JNonce {
            n_a: N_A,
            head: [0x44; 32],
            name: invite.name,
            role: invite.role,
            v4: invite.v4,
            v6: invite.v6,
            hub: Change::SetHub(Box::new(own)).encode().1,
        })
    );
    // A J_HELLO that arrives after it (the J_NONCE was lost): J_NONCE again, and
    // nothing more to the issuer. A second JOIN_NONCE changes nothing.
    host.sent.clear();
    host.frame(joiner, 9, J_HELLO, &hello);
    assert_eq!(host.sent, [(joiner, J_NONCE, j_nonce)]);
    host.sent.clear();
    let mut second = nonce(ID);
    second[8] ^= 1;
    host.frame(issuer, 1, JOIN_NONCE, &second);
    assert!(host.sent.is_empty());
    // J_REVEAL: passed on in JOIN_REVEAL.
    host.frame(joiner, 9, J_REVEAL, &N_J);
    let reveal = Frame::JoinReveal {
        invite_id: ID,
        n_j: N_J,
    }
    .encode()
    .1;
    assert_eq!(host.sent, [(issuer, JOIN_REVEAL, reveal)]);
    host.sent.clear();
    // A yes: nothing is sent, and the invite lives 600 seconds from now (it was bound
    // 0 seconds ago, so 500 seconds on it is still live, which 300 would not allow).
    host.frame(issuer, 1, JOIN_DECISION, &decision(true));
    assert!(host.sent.is_empty());
    host.tick(500);
    assert_eq!(said(&host, "InviteOver {"), 0);
    host.sent.clear();
    // The add entry is accepted: J_DONE with its epoch, the hub's heartbeat, and the
    // invite is over.
    let (entry, epoch) = add_entry(&kc, &record, &invite);
    host.frame(issuer, 1, ENTRY, &entry);
    let to_joiner: Vec<(u8, Vec<u8>)> = host
        .sent
        .iter()
        .filter(|(peer, _, _)| *peer == joiner)
        .map(|(_, ctype, body)| (*ctype, body.clone()))
        .collect();
    assert_eq!(to_joiner.len(), 2, "{to_joiner:?}");
    assert_eq!(to_joiner[0], (J_DONE, Frame::JDone(epoch).encode().1));
    assert_eq!(to_joiner[1].0, HEARTBEAT);
    assert_eq!(said(&host, "InviteOver { 7777777777777777"), 1);
    assert_eq!(host.node.counts().joins_done, 1);
    // Now the join session carries the catch-up: the whole chain from entry 0.
    host.sent.clear();
    host.frame(joiner, 9, GET_ENTRIES, &ask);
    let entries: Vec<&Vec<u8>> = host
        .sent
        .iter()
        .filter(|(peer, ctype, _)| *peer == joiner && *ctype == ENTRY)
        .map(|(_, _, body)| body)
        .collect();
    assert_eq!(entries.len(), kc.world.chain.len() + 1);
    assert_eq!(entries.last(), Some(&&entry));
    // A J_HELLO after J_DONE is not answered with a refusal.
    host.sent.clear();
    host.frame(joiner, 9, J_HELLO, &hello);
    assert!(host.sent.is_empty());
}

#[test]
fn cn16_a_j_hello_the_hub_does_not_pass_on_and_the_invite_stays_live() {
    let mut kc = world(&["HUBS 3", H1000]);
    let record = proposed(&mut kc);
    // The invite is bound to another static key than the record's: not this invite.
    let Join {
        mut host, joiner, ..
    } = hub(&mut kc, Some([0x5A; 32]));
    host.frame(joiner, 9, J_HELLO, &hello(&kc, &record, &N_J));
    assert_eq!(host.sent, [(joiner, J_REFUSED, refused(4))]);
    assert_eq!(host.node.counts().join_not_this_invite, 1);
    assert_eq!(said(&host, "InviteOver {"), 0);

    let Join {
        mut host,
        issuer,
        joiner,
        ..
    } = hub(&mut kc, Some(record.s));
    let good = hello(&kc, &record, &N_J);
    // A peer_id that does not match the device keys; a broken device signature; a
    // field the invite fills that is not zero; a counter that is not 0; a body of the
    // wrong length: each J_REFUSED 3, counted, and the invite stays.
    let mut wrong_id = record.clone();
    wrong_id.peer_id[0] ^= 1;
    let mut named = record.clone();
    named.name[0] = b'x';
    let mut counted = record.clone();
    counted.counter = 1;
    let mut bad_sig = good.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 1;
    let bodies = [
        hello(&kc, &wrong_id, &N_J),
        bad_sig,
        hello(&kc, &named, &N_J),
        hello(&kc, &counted, &N_J),
        good[..good.len() - 1].to_vec(),
    ];
    for (n, body) in bodies.iter().enumerate() {
        host.sent.clear();
        host.frame(joiner, 9, J_HELLO, body);
        assert_eq!(host.sent, [(joiner, J_REFUSED, refused(3))], "body {n}");
    }
    assert_eq!(host.node.counts().join_malformed, 5);
    // A record whose keys are a member's own (bravo's static key): it cannot be added.
    let taken = kc.world.state.members[1].s;
    let Join {
        host: mut clash_host,
        joiner: clash_joiner,
        ..
    } = hub(&mut kc, Some(taken));
    let mut clash = record.clone();
    clash.s = taken;
    clash_host.frame(clash_joiner, 9, J_HELLO, &hello(&kc, &clash, &N_J));
    assert_eq!(clash_host.sent, [(clash_joiner, J_REFUSED, refused(3))]);
    // The invite is still live: the good one goes to the issuer.
    host.sent.clear();
    host.frame(joiner, 9, J_HELLO, &good);
    assert_eq!(host.sent.len(), 1);
    assert_eq!((host.sent[0].0, host.sent[0].1), (issuer, JOIN_WAITING));
    // A second J_HELLO for this invite with another commit: not passed on (the
    // issuer's tool answers one JOIN_WAITING per invite), J_REFUSED 3.
    host.sent.clear();
    host.frame(joiner, 9, J_HELLO, &hello(&kc, &record, &[0x2C; 32]));
    assert_eq!(host.sent, [(joiner, J_REFUSED, refused(3))]);
    assert_eq!(said(&host, "InviteOver {"), 0);
}

#[test]
fn how_a_join_ends_without_a_member() {
    let mut kc = world(&["HUBS 3", H1000]);
    let key = proposed(&mut kc).s;
    // A no: J_REFUSED 1, and the invite ends at once.
    let Join {
        mut host,
        issuer,
        bravo,
        joiner,
        record,
        ..
    } = hub(&mut kc, Some(key));
    let good = hello(&kc, &record, &N_J);
    host.frame(joiner, 9, J_HELLO, &good);
    host.sent.clear();
    // Not from the issuer: dropped, the invite stays.
    host.frame(bravo, 2, JOIN_NONCE, &nonce(ID));
    host.frame(bravo, 2, JOIN_DECISION, &decision(false));
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().join_dropped, 2);
    assert_eq!(said(&host, "InviteOver {"), 0);
    host.frame(issuer, 1, JOIN_DECISION, &decision(false));
    assert_eq!(host.sent, [(joiner, J_REFUSED, refused(1))]);
    assert_eq!(said(&host, "InviteOver {"), 1);
    // A J_HELLO after the invite ended: J_REFUSED 2.
    host.sent.clear();
    host.frame(joiner, 9, J_HELLO, &good);
    assert_eq!(host.sent, [(joiner, J_REFUSED, refused(2))]);

    // No decision: 600 seconds after it was bound the invite ends, J_REFUSED 2.
    let Join {
        mut host, joiner, ..
    } = hub(&mut kc, Some(key));
    // (What the hub says to its members in that time is not this case's.)
    let to_joiner = |host: &Host| -> Vec<(u8, Vec<u8>)> {
        host.sent
            .iter()
            .filter(|(peer, _, _)| *peer == joiner)
            .map(|(_, ctype, body)| (*ctype, body.clone()))
            .collect()
    };
    host.tick(599);
    assert!(to_joiner(&host).is_empty());
    host.tick(1);
    assert_eq!(to_joiner(&host), [(J_REFUSED, refused(2))]);
    assert_eq!(said(&host, "InviteOver {"), 1);

    // A join session the daemon gave no key and address for is not taken.
    let Join {
        mut host, joiner, ..
    } = hub(&mut kc, None);
    host.give(Input::SessionUp {
        peer: joiner,
        session: 9,
        kind: SessionKind::Join,
        roster: (0, [0; 8]),
        join: None,
    });
    assert_eq!(host.node.counts().join_no_key, 1);
    host.frame(joiner, 9, J_HELLO, &good);
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().no_session, 1);
}

// ---------------------------------------------------------------------------------
// Slice 6c: the joiner after `J_DONE` (control §9.2 steps 7 and 8). The hub is the
// test's script here; `tests/joiner.rs` holds the joiner to the reference's bytes up
// to the check code.
// ---------------------------------------------------------------------------------

use k5control::objects::JoinLine;
use k5node::{Answer, Command, FileId};

/// A joiner of this world, with a join under way to the check code: its node, the
/// join session's peer, its proposed record and the invite whose fields `J_NONCE` gave.
struct Joiner {
    host: Host,
    hub: PeerId,
    record: Member,
    invite: Invite,
}

/// What the script's `J_NONCE` says, and which hub key the join line names.
#[derive(Clone, Copy, Default)]
struct Script {
    /// Another network in the join line.
    other_network: bool,
    /// A hub key that is in the line and in `J_NONCE`'s record, and not in the log.
    other_hub: bool,
    /// Another head than the world's in `J_NONCE`.
    other_head: bool,
}

fn joiner(kc: &mut Kc, script: Script) -> Joiner {
    let record = proposed(kc);
    let (invite, _) = the_invite(kc, admin(kc));
    let mut host = Host::new(Role::Member, record.peer_id, Default::default());
    host.device_seed = Some([0x71; 32]);
    host.start();
    assert!(host.ready.is_none());
    host.node.own_record(
        record.device.clone(),
        record.s,
        record.ek_s.clone(),
        record.suites,
    );
    host.node.seed(&[9; 32]);
    let mut hub_record = kc.world.state.hubs[0].clone();
    if script.other_hub {
        hub_record.s = [0x5C; 32];
    }
    let mut addr = [0u8; 16];
    addr[10..].copy_from_slice(&[0xff, 0xff, 198, 18, 0, 1]);
    let mut network_id = kc.world.chain[0].body.entry_id(&P);
    if script.other_network {
        network_id = [0xA7; 32];
    }
    let line = JoinLine {
        code: k5control::objects::normalize_code("0123456789ABCDEFGHJK").expect("a code"),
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
    // The join session's peer is the invite's principal, which the code gives.
    let keys = k5control::objects::JoinKeys::derive(&P, &network_id, &line.code).expect("keys");
    let mut hub = [0u8; 16];
    hub[..8].copy_from_slice(&keys.invite_id);
    host.give(Input::SessionUp {
        peer: hub,
        session: 5,
        kind: SessionKind::Join,
        roster: (0, [0; 8]),
        join: None,
    });
    let head = if script.other_head {
        [0xEE; 32]
    } else {
        kc.world.chain.last().expect("a chain").body.entry_id(&P)
    };
    let nonce = Frame::JNonce {
        n_a: N_A,
        head,
        name: invite.name,
        role: invite.role,
        v4: invite.v4,
        v6: invite.v6,
        hub: Change::SetHub(Box::new(hub_record)).encode().1,
    }
    .encode()
    .1;
    host.frame(hub, 5, J_NONCE, &nonce);
    assert_eq!(
        asked(&host, J_REVEAL),
        1,
        "the code is shown: {:?}",
        host.alarms
    );
    Joiner {
        host,
        hub,
        record,
        invite,
    }
}

fn asked(host: &Host, ctype: u8) -> usize {
    host.sent.iter().filter(|(_, c, _)| *c == ctype).count()
}

fn status_of(host: &mut Host) -> String {
    let before = host.answers.len();
    host.give(Input::Command {
        id: 9,
        cmd: Command::Status,
    });
    match &host.answers[before].1 {
        Answer::Done(text) => text.clone(),
        other => panic!("no status: {other:?}"),
    }
}

/// `J_DONE`, then the whole log and the add entry, as the hub gives them.
fn done_and_the_log(j: &mut Joiner, kc: &Kc, add: &[u8], epoch: u64) {
    j.host
        .frame(j.hub, 5, J_DONE, &Frame::JDone(epoch).encode().1);
    let asks: Vec<Vec<u8>> = j
        .host
        .sent
        .iter()
        .filter(|(_, c, _)| *c == GET_ENTRIES)
        .map(|(_, _, body)| body.clone())
        .collect();
    assert_eq!(asks.len(), 1, "it asks for the log on the join session");
    assert!(
        matches!(
            Frame::decode(GET_ENTRIES, &asks[0]),
            Ok(Frame::GetEntries {
                from_epoch: 0,
                count: 64,
                ..
            })
        ),
        "from entry 0"
    );
    for entry in &kc.world.chain {
        j.host
            .frame(j.hub, 5, ENTRY, &Frame::Entry(entry.encode()).encode().1);
    }
    j.host
        .frame(j.hub, 5, ENTRY, &Frame::Entry(add.to_vec()).encode().1);
}

#[test]
fn the_joiner_checks_the_whole_log_and_becomes_a_member_at_its_first_heartbeat() {
    let mut kc = world(&["HUBS 2", H1000]);
    let mut j = joiner(&mut kc, Script::default());
    let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
    done_and_the_log(&mut j, &kc, &add, epoch);
    // The log passed: its state is on the disk, the node runs, and it says so.
    assert!(j.host.files.contains_key(&FileId::State));
    assert_eq!(
        j.host.ready,
        Some(kc.world.chain[0].body.entry_id(&P)),
        "{:?}",
        j.host.alarms
    );
    let machine = j.host.node.machine().expect("running");
    assert_eq!(machine.log().head_epoch(), epoch);
    assert!(
        machine
            .log()
            .state()
            .members
            .iter()
            .any(|m| m.peer_id == j.record.peer_id && m.name == j.invite.name),
        "its own record, completed"
    );
    assert!(status_of(&mut j.host).contains("waiting for the first heartbeat"));
    assert!(j.host.forgot.is_empty(), "the join session is still used");
    // Its first heartbeat, on the join session: taken, and the join session ends.
    let beat = kc.objects["h1000"].0.clone();
    j.host.frame(j.hub, 5, HEARTBEAT, &beat);
    assert_eq!(j.host.node.counts().heartbeats_accepted, 1);
    assert_eq!(j.host.node.time(), (Some(1000), Some(1000)));
    assert_eq!(j.host.forgot, [j.hub], "the join session is ended");
    assert!(
        !status_of(&mut j.host).contains("join:"),
        "the join is over"
    );
    // What it joined by is on the disk: a restart is a member's start.
    j.host.crash();
    assert!(j.host.ready.is_some());
    assert_eq!(
        j.host.node.machine().expect("running").log().head_epoch(),
        epoch
    );
}

#[test]
fn each_check_of_the_log_stops_the_join_and_nothing_is_written() {
    // §9.2 step 7's four, each failing by itself, and a log that does not verify.
    let cases: [(&str, Script, bool, &str); 5] = [
        (
            "another network in the line",
            Script {
                other_network: true,
                ..Script::default()
            },
            false,
            "entry 0 of the log is not the network of the join line",
        ),
        (
            "a hub key the log does not list",
            Script {
                other_hub: true,
                ..Script::default()
            },
            false,
            "not in the log's hub list",
        ),
        (
            "its record under another name",
            Script::default(),
            true,
            "not in the log exactly as it was completed",
        ),
        (
            "a head the log does not hold",
            Script {
                other_head: true,
                ..Script::default()
            },
            false,
            "not the issuer's log",
        ),
        (
            "a log that does not verify",
            Script::default(),
            false,
            "does not verify from entry 0",
        ),
    ];
    for (what, script, renamed, words) in cases {
        let mut kc = world(&["HUBS 2", H1000]);
        let mut j = joiner(&mut kc, script);
        let mut invite = j.invite.clone();
        if renamed {
            invite.name[0] ^= 1;
        }
        let (mut add, epoch) = add_entry(&kc, &j.record, &invite);
        if what == "a log that does not verify" {
            // The add entry's co-signature, with one bit turned.
            let last = add.len() - 1;
            add[last] ^= 1;
        }
        done_and_the_log(&mut j, &kc, &add, epoch);
        let text = status_of(&mut j.host);
        assert!(
            text.contains("join: stopped") && text.contains(words),
            "{what}: {text}"
        );
        assert!(
            j.host.alarms.iter().any(|a| a.contains("the join stopped")),
            "{what}"
        );
        assert!(j.host.ready.is_none(), "{what}: it is no member");
        assert!(
            !j.host.files.contains_key(&FileId::State),
            "{what}: nothing is written"
        );
        // It does not retry by itself.
        j.host.sent.clear();
        j.host.tick(30);
        assert!(j.host.sent.is_empty(), "{what}: {:?}", j.host.sent.len());
    }
}

#[test]
fn an_entry_0_whose_signatures_are_not_a_births_stops_the_join_and_nothing_is_written() {
    // The join line's network id pins entry 0's BODY. Its approvals and its
    // co-signature are outside the id, and the joiner judges them (control §2.2: "Entry
    // 0 has approvals by every token key it lists and a co-signature by the signer key
    // it lists").
    let births = {
        let kc = world(&["HUBS 2", H1000]);
        judge::bad_births(&kc.world.chain[0])
    };
    assert_eq!(births.len(), 5);
    for (what, birth, _) in births {
        let mut kc = world(&["HUBS 2", H1000]);
        let mut j = joiner(&mut kc, Script::default());
        let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
        assert_eq!(
            birth.body.entry_id(&P),
            kc.world.chain[0].body.entry_id(&P),
            "{what}: the id of the join line"
        );
        j.host
            .frame(j.hub, 5, J_DONE, &Frame::JDone(epoch).encode().1);
        j.host
            .frame(j.hub, 5, ENTRY, &Frame::Entry(birth.encode()).encode().1);
        for entry in &kc.world.chain[1..] {
            j.host
                .frame(j.hub, 5, ENTRY, &Frame::Entry(entry.encode()).encode().1);
        }
        j.host
            .frame(j.hub, 5, ENTRY, &Frame::Entry(add.to_vec()).encode().1);
        let text = status_of(&mut j.host);
        assert!(
            text.contains("join: stopped") && text.contains("does not verify from entry 0"),
            "{what}: {text}"
        );
        assert!(j.host.ready.is_none(), "{what}: it is no member");
        assert!(
            !j.host.files.contains_key(&FileId::State),
            "{what}: nothing is written"
        );
    }
}

#[test]
fn after_j_refused_2_the_joiner_asks_for_the_log_for_600_seconds_more() {
    // §9.2 step 8: "The add may have been signed after the invite ended."
    let mut kc = world(&["HUBS 2", H1000]);
    let mut j = joiner(&mut kc, Script::default());
    let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
    let hub_id = kc.world.state.hubs[0].peer_id;
    j.host.frame(j.hub, 5, J_REFUSED, &[2]);
    assert!(status_of(&mut j.host).contains("asking for the log"));
    // Nothing is asked on the join session (no J_DONE passed on it: K5P carries no
    // GET_ENTRIES there), and the join's principal is forgotten: step 8 is a member's.
    assert_eq!(asked(&j.host, GET_ENTRIES), 0);
    assert_eq!(j.host.forgot, [j.hub], "the join's principal");
    j.host.tick(12);
    assert_eq!(asked(&j.host, GET_ENTRIES), 0, "no session to ask on");
    // The join session is no longer the join's: a log that comes on it is not taken (a
    // hub that kept it up could otherwise feed a joiner a log outside step 8's way).
    for entry in &kc.world.chain {
        j.host
            .frame(j.hub, 5, ENTRY, &Frame::Entry(entry.encode()).encode().1);
    }
    j.host
        .frame(j.hub, 5, ENTRY, &Frame::Entry(add.clone()).encode().1);
    assert!(
        j.host.ready.is_none(),
        "nothing is taken on the join session"
    );
    // The member's session comes up: it asks there, and goes on asking.
    j.host.session_up(hub_id, 8);
    assert_eq!(asked(&j.host, GET_ENTRIES), 1);
    j.host.tick(12);
    assert!(asked(&j.host, GET_ENTRIES) >= 3);
    assert!(
        j.host
            .sent
            .iter()
            .all(|(to, c, _)| *c != GET_ENTRIES || *to == hub_id),
        "every ask on the member's session"
    );
    // The log comes with its add entry: it joins.
    for entry in &kc.world.chain {
        j.host
            .frame(hub_id, 8, ENTRY, &Frame::Entry(entry.encode()).encode().1);
    }
    j.host
        .frame(hub_id, 8, ENTRY, &Frame::Entry(add.clone()).encode().1);
    assert!(j.host.ready.is_some(), "{:?}", j.host.alarms);
    assert_eq!(
        j.host.node.machine().expect("running").log().head_epoch(),
        epoch
    );
    // And with no add in 600 seconds, it is refused for good.
    let mut kc = world(&["HUBS 2", H1000]);
    let mut j = joiner(&mut kc, Script::default());
    j.host.frame(j.hub, 5, J_REFUSED, &[2]);
    j.host.tick(599);
    assert!(status_of(&mut j.host).contains("asking for the log"));
    j.host.tick(2);
    assert!(status_of(&mut j.host).contains("refused, J_REFUSED code 2"));
    let asks = asked(&j.host, GET_ENTRIES);
    j.host.tick(30);
    assert_eq!(asked(&j.host, GET_ENTRIES), asks, "it has stopped asking");
    assert!(j.host.ready.is_none());
}

#[test]
fn a_state_that_cannot_be_written_stops_the_join() {
    let mut kc = world(&["HUBS 2", H1000]);
    let mut j = joiner(&mut kc, Script::default());
    j.host.fail.insert(FileId::State);
    let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
    done_and_the_log(&mut j, &kc, &add, epoch);
    assert!(j.host.ready.is_none());
    assert!(status_of(&mut j.host).contains("could not be written"));
}

#[test]
fn one_bad_signature_anywhere_in_the_log_stops_the_join() {
    // The log is judged entry by entry, with every signature (§2.4), not replayed: a
    // hub must not be able to hand a joiner a log nobody signed. One bit of the last
    // signature of an entry is turned: in the entry after entry 0, in the last entry
    // of the world, and in the add entry itself.
    for which in [
        "the entry after entry 0",
        "the world's last entry",
        "the add entry",
    ] {
        let mut kc = world(&["HUBS 2", H1000]);
        let mut j = joiner(&mut kc, Script::default());
        let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
        let mut log: Vec<Vec<u8>> = kc.world.chain.iter().map(|e| e.encode()).collect();
        log.push(add);
        let at = match which {
            "the entry after entry 0" => 1,
            "the world's last entry" => log.len() - 2,
            _ => log.len() - 1,
        };
        let last = log[at].len() - 1;
        log[at][last] ^= 1;
        j.host
            .frame(j.hub, 5, J_DONE, &Frame::JDone(epoch).encode().1);
        for entry in &log {
            j.host
                .frame(j.hub, 5, ENTRY, &Frame::Entry(entry.clone()).encode().1);
        }
        let text = status_of(&mut j.host);
        assert!(
            text.contains("join: stopped") && text.contains("does not verify from entry 0"),
            "{which}: {text}"
        );
        assert!(j.host.ready.is_none(), "{which}: it is no member");
        assert!(!j.host.files.contains_key(&FileId::State), "{which}");
    }
}

// ---------------------------------------------------------------------------------
// Slice 6f (re-cost C4): later heartbeats on a join session after `J_DONE`.
// ---------------------------------------------------------------------------------

#[test]
fn a_hub_pushes_later_heartbeats_to_a_join_session_once_its_join_is_done() {
    const H1200: &str = "HB h1200 s1 1200 0 on";
    const H1300: &str = "HB h1300 s1 1300 0 on";
    let mut kc = world(&["HUBS 3", H1000, H1200, H1300]);
    let key = proposed(&mut kc).s;
    let Join {
        mut host,
        issuer,
        bravo,
        joiner,
        invite,
        record,
    } = hub(&mut kc, Some(key));
    let to_joiner = |host: &Host| -> Vec<Vec<u8>> {
        host.sent
            .iter()
            .filter(|(peer, ctype, _)| *peer == joiner && *ctype == HEARTBEAT)
            .map(|(_, _, body)| body.clone())
            .collect()
    };
    host.frame(joiner, 9, J_HELLO, &hello(&kc, &record, &N_J));
    host.frame(issuer, 1, JOIN_NONCE, &nonce(ID));
    host.frame(joiner, 9, J_REVEAL, &N_J);
    host.frame(issuer, 1, JOIN_DECISION, &decision(true));
    // A heartbeat that reaches the hub BEFORE the join is done goes to its peers and
    // not to the join session.
    host.sent.clear();
    let h1200 = kc.objects["h1200"].0.clone();
    host.frame(bravo, 2, HEARTBEAT, &h1200);
    assert_eq!(host.node.counts().heartbeats_accepted, 1);
    assert!(to_joiner(&host).is_empty(), "no heartbeat before J_DONE");
    // The add entry is accepted: J_DONE, and the newest heartbeat the hub holds.
    host.sent.clear();
    let (entry, _) = add_entry(&kc, &record, &invite);
    host.frame(issuer, 1, ENTRY, &entry);
    assert_eq!(to_joiner(&host), std::slice::from_ref(&h1200));
    // A later one: pushed to the join session too, while that session lasts.
    host.sent.clear();
    let h1300 = kc.objects["h1300"].0.clone();
    host.frame(bravo, 2, HEARTBEAT, &h1300);
    assert_eq!(to_joiner(&host), std::slice::from_ref(&h1300));
    // The join session ends: nothing more is sent to it.
    host.session_down(joiner, 9);
    host.sent.clear();
    host.frame(bravo, 2, HEARTBEAT, &h1200);
    assert!(host.sent.iter().all(|(peer, _, _)| *peer != joiner));
}

#[test]
fn a_refused_join_gets_no_heartbeat() {
    const H1200: &str = "HB h1200 s1 1200 0 on";
    let mut kc = world(&["HUBS 3", H1000, H1200]);
    let key = proposed(&mut kc).s;
    let Join {
        mut host,
        issuer,
        bravo,
        joiner,
        record,
        ..
    } = hub(&mut kc, Some(key));
    host.frame(joiner, 9, J_HELLO, &hello(&kc, &record, &N_J));
    host.frame(issuer, 1, JOIN_NONCE, &nonce(ID));
    host.frame(joiner, 9, J_REVEAL, &N_J);
    host.frame(issuer, 1, JOIN_DECISION, &decision(false));
    host.sent.clear();
    host.frame(bravo, 2, HEARTBEAT, &kc.objects["h1200"].0.clone());
    assert_eq!(host.node.counts().heartbeats_accepted, 1);
    assert!(
        host.sent
            .iter()
            .all(|(peer, ctype, _)| !(*peer == joiner && *ctype == HEARTBEAT)),
        "a refused joiner is sent no heartbeat"
    );
}

#[test]
fn a_heartbeat_that_comes_before_the_log_is_kept_and_taken_when_the_joiner_runs() {
    // The hub sends its newest heartbeat right after `J_DONE`, so it reaches the joiner
    // before the log does. It is not judged then (there is no state to judge it by),
    // and not lost: §9.2 step 7, the log first, "then it takes its first heartbeat".
    let mut kc = world(&["HUBS 2", H1000]);
    let mut j = joiner(&mut kc, Script::default());
    let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
    j.host
        .frame(j.hub, 5, J_DONE, &Frame::JDone(epoch).encode().1);
    let beat = kc.objects["h1000"].0.clone();
    j.host.frame(j.hub, 5, HEARTBEAT, &beat);
    assert!(j.host.ready.is_none());
    assert_eq!(
        j.host.node.counts().heartbeats_accepted,
        0,
        "not judged yet"
    );
    for entry in &kc.world.chain {
        j.host
            .frame(j.hub, 5, ENTRY, &Frame::Entry(entry.encode()).encode().1);
    }
    j.host.frame(j.hub, 5, ENTRY, &Frame::Entry(add).encode().1);
    assert!(j.host.ready.is_some(), "{:?}", j.host.alarms);
    assert_eq!(
        j.host.node.counts().heartbeats_accepted,
        1,
        "taken when it runs"
    );
    assert_eq!(j.host.node.time(), (Some(1000), Some(1000)));
    assert_eq!(j.host.forgot, [j.hub], "and the join session is ended");
}

// ---------------------------------------------------------------------------------
// §4.3, "a machine that holds no head" (control draft 82; rows CN76 and CN157): a
// re-root at or below the issuer's head is applied without a hold; one above it
// stops the join. These are this crate's own reading until the reference's vectors
// for the two rows land.
// ---------------------------------------------------------------------------------

/// A re-root on the world's last entry, approved by `tokens` (by key record, as a
/// re-root's approvals are) and co-signed by the signer key of seed `cosigner`.
fn reroot(
    kc: &Kc,
    tokens: &[Token],
    state: &k5control::state::State,
    cosigner: u8,
) -> k5control::entry::SignedEntry {
    let last = kc.world.chain.last().expect("a chain");
    reroot_at(kc, tokens, state, cosigner, last.body.epoch + 1000, 1000)
}

/// The same, at a given epoch and with a given time.
fn reroot_at(
    kc: &Kc,
    tokens: &[Token],
    state: &k5control::state::State,
    cosigner: u8,
    epoch: u64,
    time: u64,
) -> k5control::entry::SignedEntry {
    use k5control::entry::{Approval, SignedEntry};
    let last = kc.world.chain.last().expect("a chain");
    let change = Change::Reroot {
        lower: false,
        time,
        base_epoch: 0,
        vetoes: Vec::new(),
        state: Box::new(state.clone()),
    };
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: kc.world.chain[0].body.entry_id(&P),
        epoch,
        prev: last.body.entry_id(&P),
        change_type,
        change: bytes,
        state_hash: state.hash(&P),
    };
    let object = body.encode();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = tokens
        .iter()
        .map(|t| (t.record(), t.sign(body.approval_label(), &object)))
        .collect();
    approvals.sort();
    let mut entry = SignedEntry {
        body,
        approvals: approvals
            .into_iter()
            .map(|(record, sig)| Approval::Keyed(record, sig))
            .collect(),
        device_sig: None,
        cosign: None,
    };
    entry.cosign = Some(hybrid_sign(
        &hybrid(cosigner),
        b"k5r cosign",
        &entry.cosign_object(),
    ));
    entry
}

/// The world takes a re-root: it is the last entry and its state the world's.
fn push(kc: &mut Kc, entry: k5control::entry::SignedEntry, state: k5control::state::State) {
    kc.world.chain.push(entry);
    kc.world.state = state;
}

/// A world whose base allows a one-token re-root (held 7 days), by a two-token
/// re-root that says so; then a one-token re-root on it, not yet in the world.
fn a_one_token_reroot(kc: &mut Kc) -> k5control::entry::SignedEntry {
    let mut state = kc.world.state.clone();
    state.policy.hold_one = 604_800;
    let allow = reroot(kc, &[Token::A, Token::B], &state, 0x24);
    push(kc, allow, state.clone());
    reroot(kc, &[Token::A], &state, 0x24)
}

/// The whole log is served after `J_DONE`.
fn serve(j: &mut Joiner, log: &[Vec<u8>], epoch: u64) {
    j.host
        .frame(j.hub, 5, J_DONE, &Frame::JDone(epoch).encode().1);
    for entry in log {
        j.host
            .frame(j.hub, 5, ENTRY, &Frame::Entry(entry.clone()).encode().1);
    }
}

#[test]
fn cn76_a_held_form_of_re_root_at_or_below_the_issuers_head_is_applied_without_a_hold() {
    // The re-root is the issuer's head itself, and then an entry the head is built on.
    for head_is_the_reroot in [true, false] {
        let mut kc = world(&["HUBS 2", H1000]);
        let held = a_one_token_reroot(&mut kc);
        let state = kc.world.state.clone();
        let held_id = held.body.entry_id(&P);
        push(&mut kc, held, state.clone());
        if !head_is_the_reroot {
            // One more two-token re-root on top: the head, with the held form below it.
            let top = reroot(&kc, &[Token::A, Token::B], &state, 0x24);
            push(&mut kc, top, state);
        }
        let mut j = joiner(&mut kc, Script::default());
        let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
        let mut log: Vec<Vec<u8>> = kc.world.chain.iter().map(|e| e.encode()).collect();
        log.push(add);
        serve(&mut j, &log, epoch);
        let text = status_of(&mut j.host);
        assert!(
            j.host.ready.is_some(),
            "{head_is_the_reroot}: {text}; {:?}",
            j.host.alarms
        );
        let machine = j.host.node.machine().expect("running");
        assert!(machine.log().holds(&held_id), "applied, in its log");
        assert_eq!(machine.log().head_epoch(), epoch);
        assert!(j.host.files.contains_key(&FileId::State));
    }
}

#[test]
fn a_re_root_below_the_issuers_head_is_still_judged_in_full() {
    // No hold is not no check: one bit of the one-token re-root's approval, and then
    // of its co-signature, is turned.
    for which in ["approval", "co-signature"] {
        let mut kc = world(&["HUBS 2", H1000]);
        let held = a_one_token_reroot(&mut kc);
        let state = kc.world.state.clone();
        push(&mut kc, held, state);
        let mut j = joiner(&mut kc, Script::default());
        let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
        let mut bad = kc.world.chain.last().expect("the re-root").clone();
        match which {
            "approval" => match &mut bad.approvals[0] {
                k5control::entry::Approval::Keyed(_, sig) => sig[63] ^= 1,
                other => panic!("not keyed: {other:?}"),
            },
            _ => bad.cosign.as_mut().expect("co-signed")[3372] ^= 1,
        }
        let mut log: Vec<Vec<u8>> = kc.world.chain.iter().map(|e| e.encode()).collect();
        let at = log.len() - 1;
        log[at] = bad.encode();
        log.push(add);
        serve(&mut j, &log, epoch);
        let text = status_of(&mut j.host);
        assert!(
            text.contains("join: stopped") && text.contains("does not verify from entry 0"),
            "{which}: {text}"
        );
        assert!(j.host.ready.is_none(), "{which}");
        assert!(!j.host.files.contains_key(&FileId::State), "{which}");
    }
}

#[test]
fn cn157_a_re_root_above_the_issuers_head_stops_the_join() {
    for which in [
        "one token",
        "two tokens",
        "two tokens and a brand-new signer key",
    ] {
        let mut kc = world(&["HUBS 2", H1000]);
        // The base allows a one-token re-root, so that it is not refused for its form.
        let one = a_one_token_reroot(&mut kc);
        // The issuer's head is the world's last entry now; the re-root comes above it.
        let mut j = joiner(&mut kc, Script::default());
        let mut state = kc.world.state.clone();
        let above = match which {
            "one token" => one,
            "two tokens" => reroot(&kc, &[Token::A, Token::B], &state, 0x24),
            _ => {
                state.signer = hybrid(0x5E).public().clone();
                reroot(&kc, &[Token::A, Token::B], &state, 0x24)
            }
        };
        push(&mut kc, above, state);
        let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
        let mut log: Vec<Vec<u8>> = kc.world.chain.iter().map(|e| e.encode()).collect();
        log.push(add);
        serve(&mut j, &log, epoch);
        let text = status_of(&mut j.host);
        assert!(
            text.contains("join: stopped")
                && text.contains("a re-root above the issuer's head")
                && text.contains("ask for a new invite"),
            "{which}: {text}"
        );
        assert!(j.host.ready.is_none(), "{which}: it is no member");
        assert!(
            !j.host.files.contains_key(&FileId::State),
            "{which}: nothing written"
        );
        assert!(j.host.node.machine().is_none(), "{which}: nothing held");
    }
}

// ---------------------------------------------------------------------------------
// §9.2 step 7, the joiner's fetch (control draft 83; row CN158). This crate's own
// reading until the reference's vector for the row lands.
// ---------------------------------------------------------------------------------

#[test]
fn cn158_a_joiner_fetches_a_long_log_64_at_a_time_from_the_last_entrys_epoch() {
    let mut kc = world(&["HUBS 2", H1000]);
    let state = kc.world.state.clone();
    // A long log: two-token re-roots, one epoch apart, until it holds 130 entries.
    while kc.world.chain.len() < 129 {
        let epoch = kc.world.chain.last().expect("a chain").body.epoch + 1;
        let next = reroot_at(&kc, &[Token::A, Token::B], &state, 0x24, epoch, 1000);
        push(&mut kc, next, state.clone());
    }
    // The 130th is a re-root that stands AT THE EPOCH OF THE ENTRY IT IS BUILT ON
    // (§4.3 step 1: above it by entry_id). Its time is the first that puts it there.
    let last = kc.world.chain.last().expect("a chain");
    let (below, below_id) = (last.body.epoch, last.body.entry_id(&P));
    let same = (1001..1400)
        .map(|time| reroot_at(&kc, &[Token::A, Token::B], &state, 0x24, below, time))
        .find(|e| e.body.entry_id(&P) > below_id)
        .expect("a time that puts it above by entry_id");
    let same_id = same.body.entry_id(&P);
    push(&mut kc, same, state);
    assert_eq!(kc.world.chain.len(), 130);
    let same_at = 129;
    let mut j = joiner(&mut kc, Script::default());
    let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
    let mut log: Vec<Vec<u8>> = kc.world.chain.iter().map(|e| e.encode()).collect();
    log.push(add);
    let epochs: Vec<u64> = kc
        .world
        .chain
        .iter()
        .map(|e| e.body.epoch)
        .chain([epoch])
        .collect();
    // The hub of this test: it answers an ask with the next 64 entries at that epoch
    // or above, in the chain's order (§8.1), and loses the frames named in `lose`.
    let asks = |host: &Host| -> Vec<u64> {
        host.sent
            .iter()
            .filter(|(_, c, _)| *c == GET_ENTRIES)
            .map(|(_, _, body)| match Frame::decode(GET_ENTRIES, body) {
                Ok(Frame::GetEntries {
                    from_epoch,
                    count: 64,
                    want,
                }) if want == [0; 32] => from_epoch,
                other => panic!("not an ask for 64: {other:?}"),
            })
            .collect()
    };
    let serve = |j: &mut Joiner, from: u64, lose: &[usize]| {
        let first = epochs.iter().position(|e| *e >= from).expect("an entry");
        for at in (first..log.len()).take(64) {
            if !lose.contains(&at) {
                j.host
                    .frame(j.hub, 5, ENTRY, &Frame::Entry(log[at].clone()).encode().1);
            }
        }
    };
    j.host
        .frame(j.hub, 5, J_DONE, &Frame::JDone(epoch).encode().1);
    assert_eq!(asks(&j.host), [0], "from entry 0, 64");
    // The first answer: entries 0 to 63, all of them. At the 64th frame it asks again,
    // from the epoch of the last it has; that entry comes again and is dropped.
    serve(&mut j, 0, &[]);
    assert_eq!(asks(&j.host), [0, epochs[63]]);
    // The second answer: entries 63 to 126, and the frame of entry 100 is lost. What
    // follows it is not the next of its chain: dropped. Only 63 frames came, so there
    // is no ask by count; 5 seconds after the last entry it took, it asks again from
    // that entry's epoch.
    serve(&mut j, epochs[63], &[100]);
    assert_eq!(asks(&j.host).len(), 2);
    j.host.tick(4);
    assert_eq!(asks(&j.host).len(), 2, "not before 5 seconds");
    j.host.tick(1);
    assert_eq!(asks(&j.host), [0, epochs[63], epochs[99]]);
    // The third answer: entries 99 to 130, but the frame of the re-root at its
    // parent's epoch (entry 129) is lost, so the add after it is dropped.
    serve(&mut j, epochs[99], &[same_at]);
    assert!(j.host.ready.is_none());
    j.host.tick(5);
    // It asks from entry 128's epoch, which is the lost re-root's epoch too: an ask
    // from one above would bring only the add, for ever.
    assert_eq!(epochs[128], epochs[same_at]);
    assert_eq!(asks(&j.host), [0, epochs[63], epochs[99], epochs[128]]);
    serve(&mut j, epochs[128], &[]);
    let text = status_of(&mut j.host);
    assert!(j.host.ready.is_some(), "{text}; {:?}", j.host.alarms);
    let machine = j.host.node.machine().expect("running");
    assert!(
        machine.log().holds(&same_id),
        "the re-root at its parent's epoch"
    );
    assert_eq!(machine.log().head_epoch(), epoch);
    assert_eq!(
        asks(&j.host).len(),
        4,
        "no ask once its add is on its chain"
    );
}

// ---------------------------------------------------------------------------------
// §9.2 step 8 (control draft 89; row CN162; interface v2.14): a joiner that hears
// nothing, and its handshake with the hub as a member. This crate's own reading
// until the reference has the row.
// ---------------------------------------------------------------------------------

/// How often the daemon was told to try the hub as a member.
fn tries(host: &Host) -> usize {
    host.trace
        .iter()
        .filter(|t| t.starts_with("TryAsMember"))
        .count()
}

#[test]
fn cn162_a_joiner_that_hears_nothing_tries_the_hub_as_a_member_and_joins_there() {
    // After J_REVEAL the join session ends with no J_DONE and no J_REFUSED.
    let mut kc = world(&["HUBS 2", H1000]);
    let mut j = joiner(&mut kc, Script::default());
    let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
    let hub_id = kc.world.state.hubs[0].peer_id;
    assert_eq!(tries(&j.host), 0);
    j.host.session_down(j.hub, 5);
    assert_eq!(tries(&j.host), 1, "the wait begins: {:?}", j.host.trace);
    assert!(status_of(&mut j.host).contains("asking for the log"));
    assert_eq!(asked(&j.host, GET_ENTRIES), 0, "no session to ask on yet");
    // The add is signed; the hub now answers a member's handshake.
    j.host.session_up(hub_id, 8);
    let asks: Vec<PeerId> = j
        .host
        .sent
        .iter()
        .filter(|(_, c, _)| *c == GET_ENTRIES)
        .map(|(to, _, _)| *to)
        .collect();
    assert_eq!(
        asks,
        [hub_id],
        "the log is asked for on the member's session"
    );
    for entry in &kc.world.chain {
        j.host
            .frame(hub_id, 8, ENTRY, &Frame::Entry(entry.encode()).encode().1);
    }
    j.host
        .frame(hub_id, 8, ENTRY, &Frame::Entry(add).encode().1);
    assert!(j.host.ready.is_some(), "{:?}", j.host.alarms);
    assert_eq!(
        j.host.node.machine().expect("running").log().head_epoch(),
        epoch
    );
    // The hub is a hub of its roster now: admitted, and never forgotten.
    assert!(j.host.admits.contains_key(&hub_id));
    assert!(!j.host.forgot.contains(&hub_id), "{:?}", j.host.forgot);
    assert_eq!(tries(&j.host), 1, "told once");
    // Its session is a running member's session: a heartbeat on it is taken.
    j.host
        .frame(hub_id, 8, HEARTBEAT, &kc.objects["h1000"].0.clone());
    assert_eq!(j.host.node.counts().heartbeats_accepted, 1);
}

#[test]
fn cn162_the_wait_begins_on_silence_and_on_j_refused_2_and_ends_with_a_forget() {
    // The session stays up and silent: the wait begins 600 seconds after J_REVEAL.
    let mut kc = world(&["HUBS 2", H1000]);
    let mut j = joiner(&mut kc, Script::default());
    let hub_id = kc.world.state.hubs[0].peer_id;
    j.host.tick(599);
    assert_eq!(tries(&j.host), 0, "not before 600 seconds");
    assert!(status_of(&mut j.host).contains("CHECK CODE"));
    j.host.tick(1);
    assert_eq!(tries(&j.host), 1, "at 600 seconds of silence");
    // No add is ever signed: after 600 further seconds it stops, forgets the hub it
    // was trying, and is no member.
    j.host.tick(599);
    assert!(status_of(&mut j.host).contains("asking for the log"));
    assert!(!j.host.forgot.contains(&hub_id));
    j.host.tick(2);
    assert!(status_of(&mut j.host).contains("refused, J_REFUSED code 2"));
    assert_eq!(
        j.host.forgot,
        [j.hub, hub_id],
        "the join's principal, then the hub it tried"
    );
    assert!(j.host.ready.is_none());
    // A member's session that comes up after that is none of the join's.
    j.host.sent.clear();
    j.host.session_up(hub_id, 8);
    assert_eq!(asked(&j.host, GET_ENTRIES), 0);

    // J_REFUSED 2 after J_REVEAL: the wait, as for silence.
    let mut kc = world(&["HUBS 2", H1000]);
    let mut j = joiner(&mut kc, Script::default());
    j.host.frame(j.hub, 5, J_REFUSED, &[2]);
    assert_eq!(tries(&j.host), 1);
    // A log that fails step 7 during the wait stops the join, and the hub is forgotten.
    let hub_id = kc.world.state.hubs[0].peer_id;
    j.host.session_up(hub_id, 8);
    let mut bad = kc.world.chain[1].encode();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    j.host.frame(
        hub_id,
        8,
        ENTRY,
        &Frame::Entry(kc.world.chain[0].encode()).encode().1,
    );
    j.host
        .frame(hub_id, 8, ENTRY, &Frame::Entry(bad).encode().1);
    assert!(status_of(&mut j.host).contains("join: stopped"));
    assert_eq!(j.host.forgot, [j.hub, hub_id]);
}

// ---------------------------------------------------------------------------------
// Control draft 91 (§9.2 step 8; row CN164): a joiner that has had `J_DONE` and whose
// join session ends before its log has passed step 7 goes on as a member. This crate's
// own reading until the reference has the row.
// ---------------------------------------------------------------------------------

/// `J_DONE` for the add at `epoch`, and the first `n` entries of the log.
fn done_and_some(j: &mut Joiner, kc: &Kc, epoch: u64, n: usize) {
    j.host
        .frame(j.hub, 5, J_DONE, &Frame::JDone(epoch).encode().1);
    for entry in kc.world.chain.iter().take(n) {
        j.host
            .frame(j.hub, 5, ENTRY, &Frame::Entry(entry.encode()).encode().1);
    }
}

#[test]
fn cn164_a_joiner_whose_join_session_ends_after_j_done_goes_on_as_a_member() {
    // The session ends in the middle of the fetch, and before the first entry.
    for had in [2usize, 0] {
        let mut kc = world(&["HUBS 2", H1000]);
        let mut j = joiner(&mut kc, Script::default());
        let (add, epoch) = add_entry(&kc, &j.record, &j.invite);
        let hub_id = kc.world.state.hubs[0].peer_id;
        done_and_some(&mut j, &kc, epoch, had);
        assert_eq!(tries(&j.host), 0, "had {had}");
        j.host.session_down(j.hub, 5);
        assert_eq!(tries(&j.host), 1, "had {had}: the wait begins");
        let text = status_of(&mut j.host);
        assert!(
            text.contains("the join session ended after J_DONE"),
            "{text}"
        );
        // The member's handshake is answered: the fetch is from the start.
        j.host.sent.clear();
        j.host.session_up(hub_id, 8);
        let asks: Vec<(PeerId, Vec<u8>)> = j
            .host
            .sent
            .iter()
            .filter(|(_, c, _)| *c == GET_ENTRIES)
            .map(|(to, _, body)| (*to, body.clone()))
            .collect();
        assert_eq!(asks.len(), 1, "had {had}");
        assert_eq!(asks[0].0, hub_id, "had {had}: on the member's session");
        assert_eq!(asks[0].1[..8], [0u8; 8], "had {had}: from epoch 0");
        for entry in &kc.world.chain {
            j.host
                .frame(hub_id, 8, ENTRY, &Frame::Entry(entry.encode()).encode().1);
        }
        j.host
            .frame(hub_id, 8, ENTRY, &Frame::Entry(add).encode().1);
        assert!(j.host.ready.is_some(), "had {had}: {:?}", j.host.alarms);
        assert_eq!(
            j.host.node.machine().expect("running").log().head_epoch(),
            epoch
        );
        assert!(!j.host.forgot.contains(&hub_id), "had {had}");
        assert_eq!(tries(&j.host), 1, "had {had}: told once");
    }
}

#[test]
fn cn164_with_no_log_in_600_seconds_it_stops_and_says_its_record_should_be_removed() {
    let mut kc = world(&["HUBS 2", H1000]);
    let mut j = joiner(&mut kc, Script::default());
    let (_, epoch) = add_entry(&kc, &j.record, &j.invite);
    let hub_id = kc.world.state.hubs[0].peer_id;
    done_and_some(&mut j, &kc, epoch, 1);
    j.host.tick(40);
    j.host.session_down(j.hub, 5);
    // 600 seconds from the moment the session ended, not from J_DONE.
    j.host.tick(599);
    assert!(status_of(&mut j.host).contains("asking for the log as a member"));
    assert_eq!(j.host.forgot, [j.hub], "the join's principal alone, so far");
    j.host.tick(1);
    let text = status_of(&mut j.host);
    let key: String = j
        .record
        .device
        .ed
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for words in [
        "join: stopped",
        "The add very likely exists",
        "an admin should remove the record",
        key.as_str(),
    ] {
        assert!(text.contains(words), "{words}: {text}");
    }
    assert!(!text.contains("J_REFUSED code 2"), "{text}");
    assert!(
        j.host
            .alarms
            .iter()
            .any(|a| a.contains("an admin should remove the record")),
        "{:?}",
        j.host.alarms
    );
    assert_eq!(j.host.forgot, [j.hub, hub_id]);
    assert!(j.host.ready.is_none());
    assert_eq!(
        j.host.node.next_deadline(),
        None,
        "it asks for no more time"
    );

    // A chain that fails step 7 on the member's session stops the join at once.
    let mut kc = world(&["HUBS 2", H1000]);
    let mut j = joiner(&mut kc, Script::default());
    let (_, epoch) = add_entry(&kc, &j.record, &j.invite);
    let hub_id = kc.world.state.hubs[0].peer_id;
    done_and_some(&mut j, &kc, epoch, 0);
    j.host.session_down(j.hub, 5);
    j.host.session_up(hub_id, 8);
    let mut bad = kc.world.chain[1].encode();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    j.host.frame(
        hub_id,
        8,
        ENTRY,
        &Frame::Entry(kc.world.chain[0].encode()).encode().1,
    );
    j.host
        .frame(hub_id, 8, ENTRY, &Frame::Entry(bad).encode().1);
    let text = status_of(&mut j.host);
    assert!(text.contains("join: stopped"), "{text}");
    assert!(!text.contains("an admin should remove"), "{text}");
    assert_eq!(j.host.forgot, [j.hub, hub_id]);
}
