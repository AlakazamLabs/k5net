//! "The machine an entry removes is sent it first" (control §2.4, draft 140; K5P §2,
//! draft 102; row CN199), on real nodes, one machine of the row at a time: this crate's
//! own cases, and at the end the reference's record `node-removed-is-sent-it-first`,
//! replayed machine by machine.
//!
//! A machine that accepts an entry which takes another machine's `peer_id` out of the
//! roster (a `0x02` that names it, or a `0x04` whose old `peer_id` it is) sends that
//! machine the entry and then its `HEAD`, and then erases. A node says its erasing as a
//! `Forget`, and the daemon carries the effects out in the order given (interface §4): so
//! what is held here is the order of the node's effects in the step in which the entry
//! is on the disk. For the machine X that the entry takes out:
//! - one `Send` of the `ENTRY` to X, the entry's own bytes;
//! - then one `Send` of a `HEAD` to X, which names that entry as the sender's head;
//! - then the `Forget` of X, and no `Send` to X after it.
//!
//! And for a machine whose own `peer_id` the entry replaces: the same two frames to
//! every peer it holds a session with, before anything of its own erasing.
//!
//! **Not shown here:** what K5P does with a frame for a session that is gone (the row's
//! "finds no session"), which is the daemon's and K5P's; and more than one node at a
//! time.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
#[path = "../../k5-signer/tests/ksworld/mod.rs"]
mod ksworld;
mod sim;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use judge::timecase::Kc;
use judge::{CoSigner, Token, hybrid, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change, SignedEntry};
use k5control::file::Message;
use k5control::frames::Frame;
use k5control::objects::Notice;
use k5control::state::peer_id;
use k5node::files;
use k5node::{FileId, Input, PeerId, Role};
use k5roster::log::tokens_needed;
use k5roster::reroot::Machine;
use k5signer::Records;
use ksworld::Ks;
use sim::setup::{disk, member, world};
use sim::{Host, P};

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;
const SUSPENSION: u8 = 0x15;
const SUBMIT: u8 = 0x17;
const GET_HELD: u8 = 0x25;
const HELD_END: u8 = 0x2B;
const H1000: &str = "HB h1000 s1 1000 0 on";

/// The seeds of alpha's device key, of its next key and of a key it does not hold.
const D: u8 = 0x26;
const D_NEXT: u8 = 0x30;
const D_OTHER: u8 = 0x31;

/// What the node says once when it is not in the roster it holds.
const SAID: &str = "is removed and admits no one, a hub included";

fn hex8(id: &PeerId) -> String {
    id.iter().take(8).map(|b| format!("{b:02x}")).collect()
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

/// The `0x04` that replaces the member `old`'s device key by the key of `seed`.
fn member_key(kc: &mut Kc, old: PeerId, seed: u8) -> (Vec<u8>, PeerId) {
    let device = hybrid(seed).public().clone();
    let members = &kc.world.state.members;
    let mut record = members
        .iter()
        .find(|m| m.peer_id == old)
        .expect("the member")
        .clone();
    record.device = device.clone();
    record.peer_id = peer_id(&P, &device);
    let new = record.peer_id;
    (
        entry(kc, &Change::ReplaceMemberKey(old, Box::new(record))),
        new,
    )
}

/// The `0x04` that replaces the hub `old`'s device key by the key of `seed`.
fn hub_key(kc: &mut Kc, old: PeerId, seed: u8) -> (Vec<u8>, PeerId) {
    let device = hybrid(seed).public().clone();
    let hubs = &kc.world.state.hubs;
    let mut record = hubs
        .iter()
        .find(|h| h.peer_id == old)
        .expect("the hub")
        .clone();
    record.device = device.clone();
    record.peer_id = peer_id(&P, &device);
    let new = record.peer_id;
    (
        entry(kc, &Change::ReplaceHubKey(old, Box::new(record))),
        new,
    )
}

/// A machine of the world, started from the world's log as it is now.
fn host(kc: &Kc, role: Role, me: PeerId) -> Host {
    let mut host = Host::new(role, me, disk(kc, Some((1_000, 1_000))));
    if role == Role::Member {
        host.device_seed = Some([D; 32]);
    }
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host
}

/// The entry arrives in an `ENTRY` frame from `from`, with nothing said or sent before.
fn deliver(host: &mut Host, from: PeerId, session: u32, bytes: &[u8]) {
    host.sent.clear();
    host.trace.clear();
    host.forgot.clear();
    host.frame(
        from,
        session,
        ENTRY,
        &Frame::Entry(bytes.to_vec()).encode().1,
    );
}

/// The entry is given from a file, with nothing said or sent before.
fn import(host: &mut Host, id: u64, entries: &[&[u8]]) {
    host.sent.clear();
    host.trace.clear();
    host.forgot.clear();
    let messages: Vec<Message> = entries
        .iter()
        .map(|bytes| Message {
            ctype: ENTRY,
            body: bytes.to_vec(),
        })
        .collect();
    host.give(Input::Imported {
        id,
        messages: &messages,
    });
}

/// Where in the node's effects the first line that begins so is.
fn at(host: &Host, what: &str) -> Option<usize> {
    host.trace.iter().position(|t| t.starts_with(what))
}

fn count(host: &Host, what: &str) -> usize {
    host.trace.iter().filter(|t| t.starts_with(what)).count()
}

fn send_of(to: &PeerId, ctype: u8) -> String {
    format!("Send {{ peer: {}, ctype: {ctype:#04x},", hex8(to))
}

/// The two frames went to `to`, the entry's own bytes and then a `HEAD` that names it,
/// one after the other; and where the returned place is.
fn the_two_frames(host: &Host, to: &PeerId, bytes: &[u8]) -> usize {
    let entry_at = at(host, &send_of(to, ENTRY))
        .unwrap_or_else(|| panic!("no ENTRY to {}: {:?}", hex8(to), host.trace));
    assert_eq!(
        at(host, &send_of(to, HEAD)),
        Some(entry_at + 1),
        "its HEAD right after the entry: {:?}",
        host.trace
    );
    let sent: Vec<&(PeerId, u8, Vec<u8>)> = host.sent.iter().filter(|(p, _, _)| p == to).collect();
    let (ctype, body) = (sent[0].1, &sent[0].2);
    assert_eq!(ctype, ENTRY);
    assert_eq!(
        body,
        &Frame::Entry(bytes.to_vec()).encode().1,
        "the entry's own bytes"
    );
    let id = SignedEntry::decode(bytes)
        .expect("an entry")
        .body
        .entry_id(&P);
    assert_eq!(sent[1].1, HEAD);
    match Frame::decode(HEAD, &sent[1].2) {
        Ok(Frame::Head { head, .. }) => assert_eq!(head, id, "the HEAD names that entry"),
        other => panic!("not a HEAD: {other:?}"),
    }
    entry_at
}

/// Control §2.4's order at a machine that holds a session with X: the entry, its
/// `HEAD`, then the `Forget`, and nothing to X after it.
fn sent_first(host: &Host, x: &PeerId, bytes: &[u8]) {
    let entry_at = the_two_frames(host, x, bytes);
    let forget = format!("Forget {{ peer: {} }}", hex8(x));
    let forget_at = at(host, &forget).unwrap_or_else(|| panic!("no Forget of X: {:?}", host.trace));
    assert!(
        entry_at + 1 < forget_at,
        "before the erasing: {:?}",
        host.trace
    );
    assert_eq!(count(host, &send_of(x, ENTRY)), 1, "once: {:?}", host.trace);
    assert_eq!(count(host, &send_of(x, HEAD)), 1, "once: {:?}", host.trace);
    let to_x = format!("Send {{ peer: {},", hex8(x));
    assert!(
        !host.trace[forget_at..].iter().any(|t| t.starts_with(&to_x)),
        "nothing to X after its Forget: {:?}",
        host.trace
    );
}

// ---------------------------------------------------------------------------------
// (a) a removed member that is current.
// ---------------------------------------------------------------------------------

#[test]
fn cn199_a_a_hub_sends_the_removed_member_the_entry_and_its_head_and_then_erases() {
    let mut kc = world(&["HUBS 2", H1000]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (m, q) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut hub = host(&kc, Role::Hub, ha);
    hub.session_up(m, 1);
    hub.session_up(q, 2);
    hub.session_up(hb, 3);
    let e6 = entry(&mut kc, &Change::Remove(m));
    deliver(&mut hub, hb, 3, &e6);
    sent_first(&hub, &m, &e6);
    // It is passed on to the rest as before: to Q, and not back to where it came from.
    assert_eq!(count(&hub, &send_of(&q, ENTRY)), 1, "{:?}", hub.trace);
    assert_eq!(count(&hub, &send_of(&hb, ENTRY)), 0, "{:?}", hub.trace);
    assert_eq!(
        count(&hub, &send_of(&q, HEAD)),
        0,
        "no HEAD by this rule to a machine the entry leaves in"
    );
}

#[test]
fn cn199_a_a_member_sends_it_too() {
    let mut kc = world(&["HUBS 2", H1000]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (m, q) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut bravo = host(&kc, Role::Member, q);
    bravo.session_up(ha, 1);
    bravo.session_up(hb, 2);
    bravo.session_up(m, 3);
    let e6 = entry(&mut kc, &Change::Remove(m));
    deliver(&mut bravo, ha, 1, &e6);
    sent_first(&bravo, &m, &e6);
}

#[test]
fn cn199_a_the_removed_member_applies_the_first_copy_and_sends_nothing() {
    let mut kc = world(&["HUBS 2", H1000]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (m, q) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut alpha = host(&kc, Role::Member, m);
    alpha.session_up(ha, 1);
    alpha.session_up(hb, 2);
    alpha.session_up(q, 3);
    let e6 = entry(&mut kc, &Change::Remove(m));
    deliver(&mut alpha, ha, 1, &e6);
    // Rule 6: every peer it admitted is forgotten, the three it held a session with
    // among them.
    for peer in [ha, hb, q] {
        assert!(alpha.forgot.contains(&peer), "{:?}", alpha.trace);
    }
    assert!(alpha.admits.is_empty(), "{:?}", alpha.trace);
    assert_eq!(
        count(&alpha, "Send {"),
        0,
        "it sends nothing: {:?}",
        alpha.trace
    );
    assert_eq!(
        alpha.alarms.iter().filter(|a| a.contains(SAID)).count(),
        1,
        "{:?}",
        alpha.alarms
    );
}

// ---------------------------------------------------------------------------------
// (b) a removed member that is one entry behind.
// ---------------------------------------------------------------------------------

#[test]
fn cn199_b_a_member_one_behind_applies_nothing_until_it_is_given_both_from_a_file() {
    let mut kc = world(&["HUBS 2", H1000]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (m, q) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut alpha = host(&kc, Role::Member, m);
    alpha.session_up(ha, 1);
    alpha.session_up(hb, 2);
    alpha.session_up(q, 3);
    let head_before = alpha.node.machine().expect("running").log().head();
    // E5, which never reaches M, and E6, which removes it.
    let charlie = member(&kc, "charlie");
    let e5 = entry(&mut kc, &Change::Remove(charlie));
    let e6 = entry(&mut kc, &Change::Remove(m));
    let last = kc.world.chain.last().expect("a chain");
    deliver(&mut alpha, ha, 1, &e6);
    let head = Frame::Head {
        epoch: last.body.epoch,
        head: last.body.entry_id(&P),
        reroot: alpha.node.machine().expect("running").log().last_reroot(),
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    alpha.frame(ha, 1, HEAD, &head);
    let log = alpha.node.machine().expect("running").log();
    assert_eq!(log.head(), head_before, "it applies nothing");
    assert!(
        log.state().members.iter().any(|r| r.peer_id == m),
        "still a member of the roster it holds"
    );
    assert!(alpha.forgot.is_empty(), "{:?}", alpha.trace);
    assert!(
        alpha
            .sent
            .iter()
            .any(|(to, ctype, _)| *to == ha && *ctype == GET_ENTRIES),
        "it asks for what it lacks: {:?}",
        alpha.trace
    );
    assert_eq!(alpha.alarms.iter().filter(|a| a.contains(SAID)).count(), 0);
    // Given both from a file, it applies both, and rule 6 holds from that step.
    import(&mut alpha, 7, &[&e5, &e6]);
    let log = alpha.node.machine().expect("running").log();
    assert_eq!(log.head(), last.body.entry_id(&P), "both applied");
    for peer in [ha, hb, q] {
        assert!(alpha.forgot.contains(&peer), "{:?}", alpha.trace);
    }
    assert_eq!(
        alpha.alarms.iter().filter(|a| a.contains(SAID)).count(),
        1,
        "{:?}",
        alpha.alarms
    );
}

// ---------------------------------------------------------------------------------
// (c) a removed hub.
// ---------------------------------------------------------------------------------

#[test]
fn cn199_c_a_hub_and_a_member_each_send_a_removed_hub_the_entry_first() {
    let mut kc = world(&["HUBS 2", H1000]);
    let (ha, g) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (m, q) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut hub = host(&kc, Role::Hub, ha);
    hub.session_up(g, 1);
    hub.session_up(m, 2);
    let mut bravo = host(&kc, Role::Member, q);
    bravo.session_up(ha, 1);
    bravo.session_up(g, 2);
    let e6 = entry(&mut kc, &Change::Remove(g));
    import(&mut hub, 7, &[&e6]);
    sent_first(&hub, &g, &e6);
    deliver(&mut bravo, ha, 1, &e6);
    sent_first(&bravo, &g, &e6);
}

// ---------------------------------------------------------------------------------
// (d) a `0x04`: nobody else knows which key the machine holds.
// ---------------------------------------------------------------------------------

#[test]
fn cn199_d_a_device_key_replacement_is_sent_to_the_old_peer_id_first() {
    let mut kc = world(&["HUBS 2", H1000]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let m = member(&kc, "alpha");
    let mut hub = host(&kc, Role::Hub, ha);
    hub.session_up(m, 1);
    hub.session_up(hb, 3);
    let (e6, new) = member_key(&mut kc, m, D_NEXT);
    deliver(&mut hub, hb, 3, &e6);
    sent_first(&hub, &m, &e6);
    // The record that takes its place is admitted after the old one is forgotten.
    let forget_at = at(&hub, &format!("Forget {{ peer: {} }}", hex8(&m))).expect("a Forget");
    let admit_at = at(&hub, &format!("Admit {{ peer: {}", hex8(&new)))
        .unwrap_or_else(|| panic!("no Admit of the new peer_id: {:?}", hub.trace));
    assert!(forget_at < admit_at, "{:?}", hub.trace);
}

/// The machine whose own `peer_id` the entry replaces sends the two frames to every
/// peer it holds a session with, before its own erasing: with the key it holds (it says
/// `OwnDeviceReplaced`, and the daemon starts it again), and with a key it does not
/// (rule 6: it forgets every peer).
#[test]
fn cn199_d_the_replaced_machine_sends_them_to_every_peer_before_its_own_erasing() {
    for holds_it in [true, false] {
        let mut kc = world(&["HUBS 2", H1000]);
        let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
        let (m, q) = (member(&kc, "alpha"), member(&kc, "bravo"));
        let mut alpha = Host::new(Role::Member, m, disk(&kc, Some((1_000, 1_000))));
        alpha.device_seed = Some([D; 32]);
        alpha.next = Some(peer_id(&P, hybrid(D_NEXT).public()));
        alpha.start();
        assert!(alpha.ready.is_some(), "{:?}", alpha.alarms);
        alpha.session_up(ha, 1);
        alpha.session_up(hb, 2);
        alpha.session_up(q, 3);
        let seed = if holds_it { D_NEXT } else { D_OTHER };
        let (e6, _) = member_key(&mut kc, m, seed);
        deliver(&mut alpha, ha, 1, &e6);
        assert_eq!(
            at(&alpha, "OwnDeviceReplaced").is_some(),
            holds_it,
            "{:?}",
            alpha.trace
        );
        // Its own erasing: the first `Forget` it says, or its replacement said.
        let own_erasing = at(&alpha, "Forget {")
            .into_iter()
            .chain(at(&alpha, "OwnDeviceReplaced"))
            .min()
            .unwrap_or_else(|| panic!("holds it {holds_it}: {:?}", alpha.trace));
        for peer in [ha, hb, q] {
            let entry_at = the_two_frames(&alpha, &peer, &e6);
            assert!(
                entry_at + 1 < own_erasing,
                "holds it {holds_it}: before its own erasing: {:?}",
                alpha.trace
            );
        }
        for peer in [ha, hb, q] {
            // Whichever key the entry names, every session it held is erased (control
            // §3.4, §6.3 rule 6): it forgets every peer.
            let forget_at = at(&alpha, &format!("Forget {{ peer: {} }}", hex8(&peer)))
                .unwrap_or_else(|| panic!("holds it {holds_it}: {:?}", alpha.trace));
            let to = format!("Send {{ peer: {},", hex8(&peer));
            assert!(
                !alpha.trace[forget_at..].iter().any(|t| t.starts_with(&to)),
                "nothing after its Forget: {:?}",
                alpha.trace
            );
        }
    }
}

/// A machine that an entry removes (`0x02`) sends nothing of its own: the rule for a
/// machine's own `peer_id` is a replacement's.
#[test]
fn a_machine_removed_by_a_0x02_sends_nothing_on_its_own_sessions() {
    let mut kc = world(&["HUBS 2", H1000]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let m = member(&kc, "alpha");
    let mut alpha = host(&kc, Role::Member, m);
    alpha.session_up(ha, 1);
    alpha.session_up(hb, 2);
    let e6 = entry(&mut kc, &Change::Remove(m));
    import(&mut alpha, 7, &[&e6]);
    assert_eq!(count(&alpha, "Send {"), 0, "{:?}", alpha.trace);
}

// ---------------------------------------------------------------------------------
// (e) a suspended member, at a hub's door.
// ---------------------------------------------------------------------------------

fn notice(kc: &Kc, peer: PeerId) -> Vec<u8> {
    let mut notice = Notice {
        network_id: kc.world.chain[0].body.entry_id(&P),
        notice_id: [7; 8],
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

#[test]
fn cn199_e_the_door_carries_the_entry_that_removes_the_suspended_machine() {
    let mut kc = world(&["HUBS 2", H1000]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (m, q) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut hub = host(&kc, Role::Hub, ha);
    hub.session_up(hb, 1);
    hub.session_up(q, 2);
    let against = notice(&kc, m);
    hub.frame(hb, 1, SUSPENSION, &against);
    assert_eq!(
        hub.admits.get(&m).map(|a| a.0),
        Some(true),
        "M is suspended at the hub: its session is the door's"
    );
    hub.session_up(m, 5);
    // Another entry is not passed on at the door: the door's list is as it was but for
    // the entry that takes that machine out.
    let charlie = member(&kc, "charlie");
    let other = entry(&mut kc, &Change::Remove(charlie));
    deliver(&mut hub, hb, 1, &other);
    assert_eq!(count(&hub, &send_of(&m, ENTRY)), 0, "{:?}", hub.trace);
    assert_eq!(count(&hub, &send_of(&q, ENTRY)), 1, "{:?}", hub.trace);
    let e6 = entry(&mut kc, &Change::Remove(m));
    deliver(&mut hub, hb, 1, &e6);
    sent_first(&hub, &m, &e6);
}

// ---------------------------------------------------------------------------------
// (f) a network's only hub, and its own `0x04`.
// ---------------------------------------------------------------------------------

#[test]
fn cn199_f_a_sole_hub_sends_its_own_replacement_to_every_member_before_it_erases() {
    let mut kc = world(&["HUBS 1", H1000]);
    let h = kc.hubs["ha"];
    let (m, q) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut hub = Host::new(Role::Hub, h, disk(&kc, Some((1_000, 1_000))));
    hub.next = Some(peer_id(&P, hybrid(D_NEXT).public()));
    hub.start();
    assert!(hub.ready.is_some(), "{:?}", hub.alarms);
    hub.session_up(m, 1);
    hub.session_up(q, 2);
    // A member of the same network, which holds a session with the hub.
    let mut alpha = host(&kc, Role::Member, m);
    alpha.session_up(h, 1);
    alpha.session_up(q, 2);
    let (e6, new) = hub_key(&mut kc, h, D_NEXT);
    // At the hub: to M and to Q, before it says its own replacement.
    import(&mut hub, 7, &[&e6]);
    assert!(
        at(&hub, "OwnDeviceReplaced").is_some(),
        "the hub holds that key: {:?}",
        hub.trace
    );
    let own_erasing = at(&hub, "Forget {")
        .into_iter()
        .chain(at(&hub, "OwnDeviceReplaced"))
        .min()
        .expect("its own erasing");
    for peer in [m, q] {
        let entry_at = the_two_frames(&hub, &peer, &e6);
        assert!(entry_at + 1 < own_erasing, "{:?}", hub.trace);
    }
    // At M: it applies E6 at once, sends the two frames on its session with the hub's
    // old peer_id, forgets it, and then admits the hub under its new peer_id.
    deliver(&mut alpha, h, 1, &e6);
    sent_first(&alpha, &h, &e6);
    let forget_at = at(&alpha, &format!("Forget {{ peer: {} }}", hex8(&h))).expect("a Forget");
    let admit_at = at(&alpha, &format!("Admit {{ peer: {}", hex8(&new)))
        .unwrap_or_else(|| panic!("no Admit of the hub's new peer_id: {:?}", alpha.trace));
    assert!(forget_at < admit_at, "{:?}", alpha.trace);
}

/// Control §3.4 and §2.4: from the step in which a machine applies its own replacement
/// it is its new `peer_id`, and every session it held is erased. The node, which runs as
/// the old one until the daemon has started it again, admits no one from that step. It
/// says a `Forget` for every peer it had admitted, after the two frames to each and
/// before `OwnDeviceReplaced`, which stays last; and it says no `Admit`, of its own new
/// `peer_id` or of anyone, in that step or after it. (The first node went on admitting
/// every peer, and its process answered a handshake for the new `peer_id` a moment
/// before it ended: the signer's machine was left holding a session with nobody.)
/// Mutation caught: "a machine that applied its own replacement goes on admitting".
#[test]
fn a_machine_that_applied_its_own_replacement_admits_no_one() {
    let mut kc = world(&["HUBS 1", H1000]);
    let h = kc.hubs["ha"];
    let (m, q) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut hub = Host::new(Role::Hub, h, disk(&kc, Some((1_000, 1_000))));
    hub.next = Some(peer_id(&P, hybrid(D_NEXT).public()));
    hub.start();
    assert!(hub.ready.is_some(), "{:?}", hub.alarms);
    hub.session_up(m, 1);
    hub.session_up(q, 2);
    let (e6, new) = hub_key(&mut kc, h, D_NEXT);
    // (`import` begins with an empty trace: what follows is that step's alone.)
    import(&mut hub, 7, &[&e6]);
    let step = &hub.trace[..];
    let place = |what: &str| step.iter().position(|t| t.starts_with(what));
    let said = place("OwnDeviceReplaced").unwrap_or_else(|| panic!("not said: {step:?}"));
    assert_eq!(said, step.len() - 1, "last in its step: {step:?}");
    for peer in [m, q] {
        let head_at = place(&send_of(&peer, HEAD))
            .unwrap_or_else(|| panic!("no HEAD to {}: {step:?}", hex8(&peer)));
        let forget_at = place(&format!("Forget {{ peer: {} }}", hex8(&peer)))
            .unwrap_or_else(|| panic!("no Forget of {}: {step:?}", hex8(&peer)));
        assert!(head_at < forget_at && forget_at < said, "{step:?}");
    }
    assert!(
        !step.iter().any(|t| t.starts_with("Admit {")),
        "it admits no one, its own new peer_id ({}) included: {step:?}",
        hex8(&new)
    );
    // And in the steps after it, while it still runs as the old `peer_id`.
    let before = hub.trace.len();
    hub.tick(120);
    assert!(
        !hub.trace[before..].iter().any(|t| t.starts_with("Admit {")),
        "nothing is admitted again: {:?}",
        &hub.trace[before..]
    );
}

// ---------------------------------------------------------------------------------
// A machine that is Behind makes this send too, and passes nothing else on.
// ---------------------------------------------------------------------------------

#[test]
fn a_hub_that_is_behind_sends_it_too_and_passes_nothing_else_on() {
    let mut kc = world(&["HUBS 2", H1000]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (m, q) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut hub = host(&kc, Role::Hub, ha);
    hub.session_up(m, 1);
    hub.session_up(q, 2);
    hub.session_up(hb, 3);
    let charlie = member(&kc, "charlie");
    let e5 = entry(&mut kc, &Change::Remove(charlie));
    let e6 = entry(&mut kc, &Change::Remove(m));
    let last = kc.world.chain.last().expect("a chain");
    // The other hub's HEAD shows a head two entries on: this one asks, and is Behind.
    let head = Frame::Head {
        epoch: last.body.epoch,
        head: last.body.entry_id(&P),
        reroot: hub.node.machine().expect("running").log().last_reroot(),
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    hub.sent.clear();
    hub.frame(hb, 3, HEAD, &head);
    assert!(
        hub.sent
            .iter()
            .any(|(to, ctype, _)| *to == hb && *ctype == GET_ENTRIES),
        "it asks: it is Behind"
    );
    deliver(&mut hub, hb, 3, &e5);
    assert_eq!(
        count(&hub, &send_of(&q, ENTRY)),
        0,
        "Behind, it passes nothing on: {:?}",
        hub.trace
    );
    deliver(&mut hub, hb, 3, &e6);
    sent_first(&hub, &m, &e6);
    assert_eq!(
        count(&hub, &send_of(&q, ENTRY)),
        0,
        "and nothing else is passed on: {:?}",
        hub.trace
    );
}

// ---------------------------------------------------------------------------------
// The signer's machine, which accepts an entry first: (c) and (f).
// ---------------------------------------------------------------------------------

fn defs(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| l.to_string()).collect()
}

/// The signer's node of a world, caught up with every hub it holds a session with.
fn signer(ks: &Ks) -> Host {
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    let me = machine
        .log()
        .state()
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("the roster has a signer's machine")
        .peer_id;
    let mut files_of = BTreeMap::new();
    files_of.insert(FileId::State, files::state(&P, &machine.saved()));
    files_of.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    files_of.insert(FileId::SignerTime, files::signer_time(&P, 1_000));
    let mut host = Host::new(Role::Signer, me, files_of);
    host.signer_seed = Some([0x24; 32]);
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    for (_, hub, _) in &ks.hubs {
        host.session_up(*hub, 10);
    }
    for (_, hub, _) in &ks.hubs {
        let log = host.node.machine().expect("running").log();
        let (epoch, head, base) = (log.head_epoch(), log.head(), log.last_reroot());
        let nonce = host
            .sent
            .iter()
            .rev()
            .find(|(to, ctype, _)| to == hub && *ctype == GET_HELD)
            .map(|(_, _, body)| match Frame::decode(GET_HELD, body) {
                Ok(Frame::GetHeld { nonce }) => nonce,
                _ => panic!("not a GET_HELD"),
            })
            .expect("the signer asked this hub what it holds");
        let frame = Frame::Head {
            epoch,
            head,
            reroot: base,
            est: 0,
            top: 0,
            frozen: false,
        }
        .encode()
        .1;
        host.frame(*hub, 10, HEAD, &frame);
        let end = Frame::HeldEnd {
            nonce,
            base,
            vetoes: Vec::new(),
            objected: Vec::new(),
            held: Vec::new(),
        }
        .encode()
        .1;
        host.frame(*hub, 10, HELD_END, &end);
    }
    host
}

/// A change on the signer's head, approved by two tokens and not co-signed: what a hub
/// carries to the signer in a `SUBMIT`.
fn approved(ks: &Ks, host: &Host, change: &Change) -> Vec<u8> {
    let log = host.node.machine().expect("running").log();
    let state = log.state();
    let after = apply(&P, state, change).expect("the change applies");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: ks.network,
        epoch: log.head_epoch() + 1,
        prev: log.head(),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let mut entry = signed_entry(state, body, &[Token::A, Token::B], None, CoSigner::Active);
    entry.cosign = None;
    entry.encode()
}

/// The co-signed entry the signer sent `to`, as it sent it.
fn cosigned(host: &Host, to: &PeerId) -> Vec<u8> {
    host.sent
        .iter()
        .find(|(p, ctype, _)| p == to && *ctype == ENTRY)
        .map(|(_, _, body)| match Frame::decode(ENTRY, body) {
            Ok(Frame::Entry(bytes)) => bytes,
            other => panic!("not an ENTRY: {other:?}"),
        })
        .unwrap_or_else(|| panic!("no ENTRY to {}: {:?}", hex8(to), host.trace))
}

/// (c): the signer's machine co-signs the removal of a hub G, and sends G the entry and
/// its `HEAD` before it publishes the entry and before it says its erasing. Its writes
/// are held between the co-signature and the disk: a second that passes meanwhile says
/// nothing of what the entry changed.
#[test]
fn cn199_c_the_signers_machine_sends_a_removed_hub_the_entry_before_it_erases() {
    let ks = Ks::new(&defs(&[
        "HUB h1 behind",
        "HUB h2 behind",
        "NHUBS 1",
        "SIGNER p0 1000 s1",
    ]));
    let mut host = signer(&ks);
    let (h1, g) = (ks.hubs[0].1, ks.hubs[1].1);
    let body = approved(&ks, &host, &Change::Remove(g));
    host.sent.clear();
    host.trace.clear();
    host.forgot.clear();
    host.hold_writes = true;
    host.frame(h1, 10, SUBMIT, &Frame::Submit(body).encode().1);
    // Its position is on the disk; the key is lent; the co-signed entry and the state
    // wait for the disk.
    host.land();
    host.quiet(2);
    let forget = format!("Forget {{ peer: {} }}", hex8(&g));
    assert_eq!(
        count(&host, &forget),
        0,
        "nothing is said of it before it is saved: {:?}",
        host.trace
    );
    assert_eq!(count(&host, &send_of(&g, ENTRY)), 0, "{:?}", host.trace);
    host.hold_writes = false;
    host.land();
    let e6 = cosigned(&host, &g);
    let entry_at = the_two_frames(&host, &g, &e6);
    assert_eq!(
        record_frames("(c)", "S"),
        [("G".to_string(), ENTRY), ("G".to_string(), HEAD)],
        "the reference's record: what S sends in (c)"
    );
    // Published to the hubs the state lists now, after G's copy.
    let to_h1 = at(&host, &send_of(&h1, ENTRY))
        .unwrap_or_else(|| panic!("not published: {:?}", host.trace));
    assert!(entry_at < to_h1, "{:?}", host.trace);
    // Its erasing is said in that step, after G's two frames, and once.
    let forget_at = at(&host, &forget).unwrap_or_else(|| panic!("{:?}", host.trace));
    assert!(entry_at + 1 < forget_at, "{:?}", host.trace);
    assert_eq!(count(&host, &forget), 1, "{:?}", host.trace);
    let to_g = format!("Send {{ peer: {},", hex8(&g));
    assert!(
        !host.trace[forget_at..].iter().any(|t| t.starts_with(&to_g)),
        "nothing to G after its Forget: {:?}",
        host.trace
    );
}

/// (f): one hub, whose device key the entry replaces. The signer's machine is the only
/// machine that holds the entry when it is co-signed, and sends it to the hub's old
/// `peer_id` first.
#[test]
fn cn199_f_the_signers_machine_sends_a_sole_hub_its_own_replacement() {
    let ks = Ks::new(&defs(&["HUB h1 behind", "NHUBS 1", "SIGNER p0 1000 s1"]));
    let mut host = signer(&ks);
    let h = ks.hubs[0].1;
    let mut record = host
        .node
        .machine()
        .expect("running")
        .log()
        .state()
        .hubs
        .iter()
        .find(|r| r.peer_id == h)
        .expect("the hub")
        .clone();
    record.device = hybrid(0xD9).public().clone();
    record.peer_id = peer_id(&P, &record.device);
    let body = approved(&ks, &host, &Change::ReplaceHubKey(h, Box::new(record)));
    host.sent.clear();
    host.trace.clear();
    host.forgot.clear();
    host.frame(h, 10, SUBMIT, &Frame::Submit(body).encode().1);
    let e6 = cosigned(&host, &h);
    let entry_at = the_two_frames(&host, &h, &e6);
    assert_eq!(
        record_frames("(f)", "S"),
        [("H".to_string(), ENTRY), ("H".to_string(), HEAD)],
        "the reference's record: what S sends in (f)"
    );
    host.quiet(1);
    let forget_at = at(&host, &format!("Forget {{ peer: {} }}", hex8(&h)))
        .unwrap_or_else(|| panic!("{:?}", host.trace));
    assert!(entry_at + 1 < forget_at, "{:?}", host.trace);
}

// ---------------------------------------------------------------------------------
// The reference's record, `node-removed-is-sent-it-first` (CN199), machine by machine.
//
// The record is of names, not bytes: a world of machines, an entry E6 that takes one of
// them out of the roster, and every frame with its sender, its receiver and what it is.
// Here each machine of a case is one real node of the test world, with the sessions
// the record gives it, given E6 as the record gives it (from a file where it says
// "given", in an `ENTRY` frame from the peer the record names where it says "a copy
// on"). **Compared:** the `ENTRY` and `HEAD` frames the node sends, to whom and in which
// order, against the record's frames from that machine; that each `ENTRY` is E6's own
// bytes and each `HEAD` names E6; the machine's head at the end; where the record has
// the machine under §6.3 rule 6, that it forgets every peer and says it once; where it
// has it become its new `peer_id`, that it says its replacement; and in (b) that the
// copy changes nothing and that the two entries from a file are both applied.
//
// **Not compared:** the frames' fates ("dropped: no session"), which are K5P's and the
// daemon's; the signer's machine S as a peer of a hub (the test world's roster lists no
// signer's machine: a frame to S is left out, a copy that came from S is given from a
// file, and what S itself sends is compared in the two signer tests above).
//
// **In (b), also compared:** the `GET_ENTRIES` the behind machine sends (control §4.1
// step 3, §8.2, §8; draft 141): to whom, how many, and which of them by name, in the
// instant of the copies and in each second after it until the file comes; and that the
// one ask by name is for E5.
// ---------------------------------------------------------------------------------

/// The `ENTRY` and `HEAD` frames the record has `from` send in a case: to whom, and
/// which, in the record's order.
fn record_frames(case: &str, from: &str) -> Vec<(String, u8)> {
    let file = json::vector("node/node-removed-is-sent-it-first");
    file.get("cases")
        .get(case)
        .get("frames (t, from, to, what, entry, fate)")
        .list()
        .iter()
        .map(Json::list)
        .filter(|row| row[1].text() == from)
        .filter_map(|row| {
            let ctype = match row[3].text() {
                "ENTRY" => ENTRY,
                "HEAD" => HEAD,
                _ => return None,
            };
            assert_eq!(row[4].text(), "E6", "every such frame is of E6");
            Some((row[2].text().to_string(), ctype))
        })
        .collect()
}

/// The whole seconds of one of the record's times: 7 of `7.001`.
fn whole_seconds(time: &str) -> u64 {
    time.split('.')
        .next()
        .expect("a time")
        .parse()
        .expect("seconds")
}

/// One case of the record.
fn replay(case: &str) {
    let file = json::vector("node/node-removed-is-sent-it-first");
    let case_json = file.get("cases").get(case);
    let tag = format!("CN199 {case}");
    let rows = |key: &str| -> Vec<Vec<String>> {
        case_json
            .get(key)
            .list()
            .iter()
            .map(|row| {
                row.list()
                    .iter()
                    .map(|cell| match cell {
                        Json::List(items) => items
                            .iter()
                            .map(|i| i.text().to_string())
                            .collect::<Vec<_>>()
                            .join(","),
                        other => other.text().to_string(),
                    })
                    .collect()
            })
            .collect()
    };
    let frames = rows("frames (t, from, to, what, entry, fate)");
    let sessions = rows("sessions at the end (ends, kind, erased at)");
    let lines = rows("lines (t, machine, what)");

    // The world, and the machine E6 takes out.
    let one_hub = case == "(f)";
    let mut kc = world(&[
        match case {
            "(f)" => "HUBS 1",
            "(c)" => "HUBS 3",
            _ => "HUBS 2",
        },
        H1000,
    ]);
    let mut ids: BTreeMap<&str, PeerId> = BTreeMap::new();
    ids.insert("M", member(&kc, "alpha"));
    ids.insert("Q", member(&kc, "bravo"));
    if one_hub {
        ids.insert("H", kc.hubs["ha"]);
    } else {
        ids.insert("H1", kc.hubs["ha"]);
        ids.insert("H2", kc.hubs["hb"]);
    }
    if case == "(c)" {
        ids.insert("G", kc.hubs["hc"]);
    }
    let out = match case {
        "(c)" => "G",
        "(f)" => "H",
        _ => "M",
    };
    let replaced = matches!(case, "(d)" | "(f)");
    let name_of = |id: &PeerId, ids: &BTreeMap<&str, PeerId>| -> Option<String> {
        ids.iter()
            .find(|(_, v)| *v == id)
            .map(|(name, _)| name.to_string())
    };

    // The machines replayed: every sender of an `ENTRY` or a `HEAD` that the world has,
    // and the machine taken out.
    let mut names: Vec<String> = Vec::new();
    for row in &frames {
        if matches!(row[3].as_str(), "ENTRY" | "HEAD")
            && ids.contains_key(row[1].as_str())
            && !names.contains(&row[1])
        {
            names.push(row[1].clone());
        }
    }
    if !names.iter().any(|n| n == out) {
        names.push(out.to_string());
    }

    // A machine's node, with the sessions the record gives it.
    let build = |name: &str, kc: &Kc| -> Host {
        let me = ids[name];
        let is_hub = name.starts_with('H') || name == "G";
        let role = if is_hub { Role::Hub } else { Role::Member };
        let mut host = Host::new(role, me, disk(kc, Some((1_000, 1_000))));
        if !is_hub {
            host.device_seed = Some([D; 32]);
        }
        if name == out && replaced {
            host.next = Some(peer_id(&P, hybrid(D_NEXT).public()));
        }
        host.start();
        assert!(host.ready.is_some(), "{tag}: {name}: {:?}", host.alarms);
        let mut session = 0;
        for row in &sessions {
            let ends: Vec<&str> = row[0].split('-').collect();
            let Some(peer) = (match (ends[0] == name, ends[1] == name) {
                (true, _) => Some(ends[1]),
                (_, true) => Some(ends[0]),
                _ => None,
            }) else {
                continue;
            };
            let Some(peer) = ids.get(peer) else {
                continue;
            };
            if row[1] == "door" && session == 0 {
                // The notice is in force at this machine before its door sessions.
                let against = notice(kc, ids["M"]);
                host.give(Input::Imported {
                    id: 3,
                    messages: &[Message {
                        ctype: SUSPENSION,
                        body: against,
                    }],
                });
            }
            session += 1;
            host.session_up(*peer, session);
        }
        host
    };

    // The number of `name`'s session with `peer`: its place among `name`'s sessions,
    // as `build` brought them up.
    let session_of = |name: &str, peer: &str| -> Option<u32> {
        let mut session = 0;
        for row in &sessions {
            let ends: Vec<&str> = row[0].split('-').collect();
            let other = match (ends[0] == name, ends[1] == name) {
                (true, _) => ends[1],
                (_, true) => ends[0],
                _ => continue,
            };
            if !ids.contains_key(other) {
                continue;
            }
            session += 1;
            if other == peer {
                return Some(session);
            }
        }
        None
    };

    // (b): M is built one entry before the others.
    let mut hosts: BTreeMap<String, Host> = BTreeMap::new();
    let mut e5: Option<Vec<u8>> = None;
    if case == "(b)" {
        hosts.insert("M".to_string(), build("M", &kc));
        let charlie = member(&kc, "charlie");
        e5 = Some(entry(&mut kc, &Change::Remove(charlie)));
    }
    for name in &names {
        if !hosts.contains_key(name) {
            hosts.insert(name.clone(), build(name, &kc));
        }
    }
    let (e6, new) = match case {
        "(d)" => {
            let (bytes, new) = member_key(&mut kc, ids["M"], D_NEXT);
            (bytes, Some(new))
        }
        "(f)" => {
            let (bytes, new) = hub_key(&mut kc, ids["H"], D_NEXT);
            (bytes, Some(new))
        }
        _ => (entry(&mut kc, &Change::Remove(ids[out])), None),
    };
    let e6_id = SignedEntry::decode(&e6)
        .expect("an entry")
        .body
        .entry_id(&P);

    for name in &names {
        let host = hosts.get_mut(name).expect("built");
        let who = format!("{tag}: {name}");
        // How E6 comes to it, by its own line of the record.
        let its_line = lines
            .iter()
            .find(|row| &row[1] == name && row[2].contains("E6"))
            .unwrap_or_else(|| panic!("{who}: no line of E6"));
        let head_before = host.node.machine().expect("running").log().head();
        if its_line[2].contains("(given)") {
            import(host, 7, &[&e6]);
        } else {
            let at = its_line[2]
                .find("(a copy on ")
                .expect("a copy on a session")
                + 11;
            let on = its_line[2][at..].split(')').next().expect("a session");
            let from = on
                .split('-')
                .find(|end| *end != name.as_str())
                .expect("the other end");
            if ids.contains_key(from) {
                let session = session_of(name, from)
                    .unwrap_or_else(|| panic!("{who}: no session with the sender"));
                deliver(host, ids[from], session, &e6);
            } else {
                // The copy came from S, which this world's roster does not have: the
                // same entry, given from a file.
                assert_eq!(from, "S", "{who}: every other sender is in the world");
                import(host, 7, &[&e6]);
            }
        }
        // The frames it sends, against the record's.
        let sent: Vec<(String, u8)> = host
            .sent
            .iter()
            .filter(|(_, ctype, _)| *ctype == ENTRY || *ctype == HEAD)
            .filter_map(|(to, ctype, _)| name_of(to, &ids).map(|n| (n, *ctype)))
            .collect();
        let want: Vec<(String, u8)> = record_frames(case, name)
            .into_iter()
            .filter(|(to, _)| ids.contains_key(to.as_str()))
            .collect();
        assert_eq!(
            sent, want,
            "{who}: its ENTRY and HEAD frames: {:?}",
            host.trace
        );
        for (_, ctype, body) in &host.sent {
            match (*ctype, Frame::decode(*ctype, body)) {
                (ENTRY, Ok(Frame::Entry(bytes))) => assert_eq!(bytes, e6, "{who}: E6's bytes"),
                (HEAD, Ok(Frame::Head { head, .. })) => {
                    assert_eq!(head, e6_id, "{who}: the HEAD names E6")
                }
                _ => {}
            }
        }
        // What became of it, by its lines.
        // (b): the copy is above its head and its `prev` is not held: kept, not applied
        // (control §4.1 step 3, draft 141).
        let applied = !its_line[2].contains("is not held: kept");
        let head = host.node.machine().expect("running").log().head();
        assert_eq!(head == e6_id, applied, "{who}: whether it applied E6");
        if !applied {
            assert_eq!(head, head_before, "{who}: it applies nothing");
            assert!(host.forgot.is_empty(), "{who}: {:?}", host.trace);
            // The rest of what reaches it in that instant, in the record's order: the
            // `HEAD` behind the first copy, then each other sender's copy and `HEAD`.
            let last = kc.world.chain.last().expect("a chain");
            let head_frame = Frame::Head {
                epoch: last.body.epoch,
                head: e6_id,
                reroot: host.node.machine().expect("running").log().last_reroot(),
                est: 0,
                top: 0,
                frozen: false,
            }
            .encode()
            .1;
            let to_it: Vec<&Vec<String>> = frames
                .iter()
                .filter(|row| &row[2] == name && matches!(row[3].as_str(), "ENTRY" | "HEAD"))
                .collect();
            assert_eq!(to_it[0][3], "ENTRY", "{who}: the first copy is given above");
            for row in &to_it[1..] {
                let from = row[1].as_str();
                let session = session_of(name, from).expect("a session with the sender");
                match row[3].as_str() {
                    "ENTRY" => host.frame(
                        ids[from],
                        session,
                        ENTRY,
                        &Frame::Entry(e6.clone()).encode().1,
                    ),
                    _ => host.frame(ids[from], session, HEAD, &head_frame),
                }
            }
            let head = host.node.machine().expect("running").log().head();
            assert_eq!(head, head_before, "{who}: no copy is applied");
            // Its asks (control §8.2, §8): to whom, how many, and in which second, against
            // the record's `GET_ENTRIES` frames from it. The record's instants are 1 ms
            // after a whole second; the node's clock goes by seconds.
            // Each ask is to whom, and whether it is by name (a step of the walk the
            // kept copy starts: asked once) or for the entries above its head (the
            // catch-up a `HEAD` starts: sent again by §8).
            let asks_of = |second: u64| -> Vec<(String, bool)> {
                let mut to: Vec<(String, bool)> = frames
                    .iter()
                    .filter(|row| &row[1] == name && row[3].starts_with("GET_ENTRIES"))
                    .filter(|row| whole_seconds(&row[0]) == second)
                    .map(|row| (row[2].clone(), row[3] == "GET_ENTRIES by name"))
                    .collect();
                to.sort();
                to
            };
            let asked_now = |host: &Host| -> Vec<(String, bool)> {
                let mut to: Vec<(String, bool)> = host
                    .sent
                    .iter()
                    .filter(|(_, ctype, _)| *ctype == GET_ENTRIES)
                    .filter_map(|(to, ctype, body)| {
                        let by_name = match Frame::decode(*ctype, body) {
                            Ok(Frame::GetEntries { want, .. }) => want != [0; 32],
                            other => panic!("not a GET_ENTRIES: {other:?}"),
                        };
                        name_of(to, &ids).map(|n| (n, by_name))
                    })
                    .collect();
                to.sort();
                to
            };
            assert!(!asks_of(0).is_empty(), "{who}: the record has it ask");
            assert_eq!(
                asked_now(host),
                asks_of(0),
                "{who}: its first asks: {:?}",
                host.trace
            );
            // The ask by name is for the entry the record names: E5, the copy's `prev`.
            let by_name: Vec<&Vec<String>> = frames
                .iter()
                .filter(|row| &row[1] == name && row[3] == "GET_ENTRIES by name")
                .collect();
            assert_eq!(by_name.len(), 1, "{who}: one ask by name, never sent again");
            assert_eq!(by_name[0][4], "E5", "{who}: for E5");
            let e5_id = SignedEntry::decode(e5.as_ref().expect("(b) has E5"))
                .expect("an entry")
                .body
                .entry_id(&P);
            let wanted: Vec<[u8; 32]> = host
                .sent
                .iter()
                .filter(|(_, ctype, _)| *ctype == GET_ENTRIES)
                .filter_map(|(_, ctype, body)| match Frame::decode(*ctype, body) {
                    Ok(Frame::GetEntries { want, .. }) if want != [0; 32] => Some(want),
                    _ => None,
                })
                .collect();
            assert_eq!(wanted, [e5_id], "{who}: the entry it asks for by name");
            // From a file, at the second the record's later lines give; until then each
            // ask is sent again as the record has it, and in no other second.
            let later: Vec<&Vec<String>> = lines
                .iter()
                .filter(|row| &row[1] == name && row[2].contains("(from a file)"))
                .collect();
            assert_eq!(later.len(), 2, "{who}: E5 and E6 from a file");
            let file_at = whole_seconds(&later[0][0]);
            let mut all = asks_of(0).len();
            for second in 1..file_at {
                host.sent.clear();
                host.quiet(1);
                assert_eq!(
                    asked_now(host),
                    asks_of(second),
                    "{who}: its asks {second} s after the first"
                );
                all += asks_of(second).len();
            }
            let in_the_record = frames
                .iter()
                .filter(|row| &row[1] == name && row[3].starts_with("GET_ENTRIES"))
                .count();
            assert_eq!(
                all, in_the_record,
                "{who}: every ask of the record is counted"
            );
            host.quiet(1);
            let e5 = e5.as_ref().expect("(b) has E5");
            import(host, 8, &[e5, &e6]);
            let head = host.node.machine().expect("running").log().head();
            assert_eq!(head, e6_id, "{who}: both applied");
        }
        let under_rule_6 = lines
            .iter()
            .any(|row| &row[1] == name && row[2].starts_with("is not in the roster it holds"));
        assert_eq!(
            host.alarms.iter().filter(|a| a.contains(SAID)).count(),
            usize::from(under_rule_6),
            "{who}: {:?}",
            host.alarms
        );
        if under_rule_6 {
            assert!(host.admits.is_empty(), "{who}: it admits no one");
        }
        let becomes_new = lines
            .iter()
            .any(|row| &row[1] == name && row[2].contains("from this step: every session"));
        assert_eq!(
            count(host, "OwnDeviceReplaced"),
            usize::from(becomes_new),
            "{who}: {:?}",
            host.trace
        );
        if becomes_new {
            let said = format!(
                "OwnDeviceReplaced {{ {} }}",
                hex8(&new.expect("a new peer_id"))
            );
            assert!(at(host, &said).is_some(), "{who}: {:?}", host.trace);
        }
        // The head the record gives it at the end.
        let at_the_end = case_json.get("heads at the end").get(name).text();
        assert_eq!(at_the_end, "E6", "{who}: the record has it at E6");
        assert_eq!(
            host.node.machine().expect("running").log().head(),
            e6_id,
            "{who}: its head at the end"
        );
    }
}

#[test]
fn cn199_a_on_the_references_record() {
    replay("(a)");
}

#[test]
fn cn199_b_on_the_references_record() {
    replay("(b)");
}

#[test]
fn cn199_c_on_the_references_record() {
    replay("(c)");
}

#[test]
fn cn199_d_on_the_references_record() {
    replay("(d)");
}

#[test]
fn cn199_e_on_the_references_record() {
    replay("(e)");
}

#[test]
fn cn199_f_on_the_references_record() {
    replay("(f)");
}

#[test]
fn the_record_has_these_cases() {
    let file = json::vector("node/node-removed-is-sent-it-first");
    let Json::Object(cases) = file.get("cases") else {
        panic!("the cases are an object");
    };
    let names: Vec<&str> = cases.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "(a)",
            "(b)",
            "(c)",
            "(d)",
            "(e)",
            "(f)",
            "(e) on the K5P clock: the hub and its suspended member's door",
        ]
    );
}
