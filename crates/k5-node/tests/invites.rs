//! Slice 4d: invites at a hub (control §9.1, drafts 37 and 63; rows CN15, CN15b, CN145).
//!
//! The reference's SL-CN15 gives the `INVITE_RESULT` bytes of four steps; no node-level
//! record of the reference stands behind the lifetimes or the remembered nonces yet:
//! those cases are this crate's own reading of the spec.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::json;
use judge::timecase::Kc;
use judge::{CoSigner, Token, hybrid, hybrid_sign, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5control::frames::Frame;
use k5control::objects::Invite;
use k5node::{Input, JoinFrom, PeerId, Role, SessionKind};
use k5p_crypto::Provider;
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const ENTRY: u8 = 0x12;
const INVITE: u8 = 0x19;
const INVITE_RESULT: u8 = 0x28;
const H1000: &str = "HB h1000 s1 1000 0 on";

/// The world's admin machine: a member whose role is admin.
fn admin(kc: &Kc) -> PeerId {
    kc.world
        .state
        .members
        .iter()
        .find(|m| m.role == 1)
        .expect("the world has a member whose role is admin")
        .peer_id
}

fn name(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..text.len()].copy_from_slice(text.as_bytes());
    out
}

/// A signed invite numbered `n` (its id, nonce, name and addresses all follow `n`), by
/// `issuer`, approved by token A and co-signed by the active signer key; its `join_psk`.
fn invite(kc: &Kc, issuer: PeerId, n: u8, life: u16) -> (Invite, [u8; 32]) {
    let join_psk = [n; 32];
    let state = &kc.world.state;
    let mut v6 = [0u8; 16];
    v6[..6].copy_from_slice(&[0x20, 0x01, 0x00, 0x02, 0x00, 0x00]);
    // Its own /64 and an address inside the network's prefixes (control §3.3).
    v6[6] = 0x40;
    v6[7] = n;
    v6[15] = 1;
    let mut invite = Invite {
        network_id: kc.world.chain[0].body.entry_id(&P),
        invite_id: [n; 8],
        psk_commit: P.hash(&[b"k5p join commit", &join_psk[..]]),
        name: name(&format!("guest{n}")),
        role: 2,
        v4: [198, 18, 0, 100 + n],
        v6,
        life,
        epoch: 0,
        nonce: [n; 16],
        issuer,
        approval: (0, [0; 64]),
        signer_sig: Box::new([0; 3373]),
    };
    let index = state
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

fn frame_of(invite: &Invite, join_psk: [u8; 32]) -> Vec<u8> {
    Frame::Invite {
        invite: invite.encode(),
        join_psk,
    }
    .encode()
    .1
}

/// A hub with a session with the admin (1) and with bravo (2).
fn hub(kc: &Kc) -> (Host, PeerId, PeerId) {
    let mut host = started(Role::Hub, kc.hubs["ha"], disk(kc, Some((1000, 1000))));
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    let (issuer, bravo) = (admin(kc), member(kc, "bravo"));
    assert_ne!(issuer, bravo);
    host.session_up(issuer, 1);
    host.session_up(bravo, 2);
    host.sent.clear();
    host.trace.clear();
    (host, issuer, bravo)
}

/// Sends an `INVITE` and returns the code of the one `INVITE_RESULT` that answers it,
/// which must go to the sender and name the invite.
fn send(host: &mut Host, from: PeerId, session: u32, invite: &Invite, psk: [u8; 32]) -> u8 {
    host.sent.clear();
    host.frame(from, session, INVITE, &frame_of(invite, psk));
    assert_eq!(host.sent.len(), 1, "every INVITE is answered, once");
    let (to, ctype, body) = &host.sent[0];
    assert_eq!((*to, *ctype), (from, INVITE_RESULT));
    match Frame::decode(INVITE_RESULT, body) {
        Ok(Frame::InviteResult { invite_id, code }) if invite_id == invite.invite_id => code,
        other => panic!("not this invite's result: {other:?}"),
    }
}

fn said(host: &Host, what: &str) -> usize {
    host.trace
        .iter()
        .filter(|line| line.starts_with(what))
        .count()
}

/// `secs` seconds pass on a running daemon.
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
}

fn join_up(host: &mut Host, invite_id: [u8; 8], session: u32) -> PeerId {
    let mut peer = [0u8; 16];
    peer[..8].copy_from_slice(&invite_id);
    host.give(Input::SessionUp {
        peer,
        session,
        kind: SessionKind::Join,
        roster: (0, [0; 8]),
        join: Some(JoinFrom {
            static_key: [0x5A; 32],
            addr: [0; 16],
            port: 40000,
        }),
    });
    peer
}

#[test]
fn cn15_each_refusal_has_its_code_and_a_refused_invite_leaves_nothing() {
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, issuer, bravo) = hub(&kc);
    let (inv, psk) = invite(&kc, issuer, 1, 300);
    // 1: from a member other than its issuer; and by an issuer that is no admin.
    assert_eq!(send(&mut host, bravo, 2, &inv, psk), 1);
    let (by_bravo, psk_b) = invite(&kc, bravo, 2, 300);
    assert_eq!(send(&mut host, bravo, 2, &by_bravo, psk_b), 1);
    // 2: the token's approval does not verify; the signer's signature does not.
    let mut bad = inv.clone();
    bad.approval.1[0] ^= 1;
    bad.signer_sig = hybrid_sign(&hybrid(0x24), b"k5r invite", &bad.signed_part());
    assert_eq!(send(&mut host, issuer, 1, &bad, psk), 2);
    let mut bad = inv.clone();
    bad.signer_sig[0] ^= 1;
    assert_eq!(send(&mut host, issuer, 1, &bad, psk), 2);
    // 3: a join_psk that is not the one committed to.
    let mut other = psk;
    other[0] ^= 1;
    assert_eq!(send(&mut host, issuer, 1, &inv, other), 3);
    // 4: a name in use; an address in use.
    let taken = kc.world.state.members[0].clone();
    for change in 0..3 {
        let (mut used, psk_u) = invite(&kc, issuer, 3, 300);
        match change {
            0 => used.name = taken.name,
            1 => used.v4 = taken.v4,
            // Another address in a member's /64 is that member's too.
            _ => {
                used.v6 = taken.v6;
                used.v6[15] ^= 0x10;
            }
        }
        used.approval.1 = Token::A.sign(b"k5r invite", &used.approved_part());
        used.signer_sig = hybrid_sign(&hybrid(0x24), b"k5r invite", &used.signed_part());
        assert_eq!(
            send(&mut host, issuer, 1, &used, psk_u),
            4,
            "change {change}"
        );
    }
    // Nothing was held, and no nonce remembered: the good one is held now.
    assert_eq!(said(&host, "Invite {"), 0);
    assert_eq!(host.node.counts().invites_refused, 8);
    assert_eq!(send(&mut host, issuer, 1, &inv, psk), 0);
    assert_eq!(said(&host, "Invite {"), 1);
    // 5: the same one again; the first stays held.
    assert_eq!(send(&mut host, issuer, 1, &inv, psk), 5);
    assert_eq!(said(&host, "Invite {"), 1);
    assert_eq!(said(&host, "InviteOver {"), 0);
    // When more than one refusal fits, the lowest code is the answer (draft 63): the
    // held invite again with a wrong join_psk is 3, not 5.
    assert_eq!(send(&mut host, issuer, 1, &inv, other), 3);
    // A machine that is no hub holds no invite and answers nothing.
    let mut alpha = started(
        Role::Member,
        member(&kc, "bravo"),
        disk(&kc, Some((1000, 1000))),
    );
    alpha.session_up(issuer, 1);
    alpha.sent.clear();
    alpha.frame(issuer, 1, INVITE, &frame_of(&inv, psk));
    assert!(alpha.sent.is_empty());
    assert_eq!(alpha.node.counts().invites_refused, 1);
}

#[test]
fn cn15b_the_65th_live_invite_is_refused_and_can_be_sent_again() {
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, issuer, _) = hub(&kc);
    for n in 1..=64u8 {
        // The first lives 10 seconds, the others 600.
        let (inv, psk) = invite(&kc, issuer, n, if n == 1 { 10 } else { 600 });
        assert_eq!(send(&mut host, issuer, 1, &inv, psk), 0, "invite {n}");
    }
    let (inv, psk) = invite(&kc, issuer, 65, 600);
    assert_eq!(send(&mut host, issuer, 1, &inv, psk), 6);
    assert_eq!(said(&host, "Invite {"), 64);
    // One of the 64 ends; the same INVITE is held: its nonce was not remembered.
    pass(&mut host, 10);
    assert_eq!(said(&host, "InviteOver {"), 1);
    assert_eq!(send(&mut host, issuer, 1, &inv, psk), 0);
}

#[test]
fn an_invites_life_unbound_and_bound() {
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, issuer, _) = hub(&kc);
    // Unbound: it ends `life` seconds after receipt, on the hub's own clock.
    let (one, psk1) = invite(&kc, issuer, 1, 120);
    let (two, psk2) = invite(&kc, issuer, 2, 120);
    assert_eq!(send(&mut host, issuer, 1, &one, psk1), 0);
    assert_eq!(send(&mut host, issuer, 1, &two, psk2), 0);
    pass(&mut host, 100);
    // The second is bound now: a join session of its principal comes up.
    join_up(&mut host, two.invite_id, 9);
    pass(&mut host, 19);
    assert_eq!(said(&host, "InviteOver {"), 0);
    pass(&mut host, 1);
    assert_eq!(said(&host, "InviteOver { 0101010101010101"), 1);
    assert_eq!(said(&host, "InviteOver {"), 1);
    // Bound, with no decision: 600 seconds after it was bound.
    pass(&mut host, 579);
    assert_eq!(said(&host, "InviteOver {"), 1);
    pass(&mut host, 1);
    assert_eq!(said(&host, "InviteOver { 0202020202020202"), 1);
    assert_eq!(host.node.counts().invites_ended, 2);
    // The node asks for a tick when the next invite ends.
    let (three, psk3) = invite(&kc, issuer, 3, 7);
    assert_eq!(send(&mut host, issuer, 1, &three, psk3), 0);
    let due = host.node.next_deadline().expect("a deadline");
    assert!(due <= host.ms + 7_000, "{due} against {}", host.ms);
    // A restart loses every invite.
    let again = started(Role::Hub, kc.hubs["ha"], host.files.clone());
    assert_eq!(again.node.counts().invites_held, 0);
}

/// The entry that adds a member with the invite's name and addresses, on the world's
/// head: two tokens, co-signed.
fn add_entry(kc: &mut Kc, invite: &Invite) -> Vec<u8> {
    let mut record = kc.world.member("delta", "kd");
    record.name = invite.name;
    record.v4 = invite.v4;
    record.v6 = invite.v6;
    let state = kc.world.state.clone();
    let change = Change::AddMember(Box::new(record));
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
    signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active).encode()
}

#[test]
fn cn145_which_nonces_a_hub_has_held() {
    let mut kc = world(&["HUBS 3", H1000]);
    let (mut host, issuer, _) = hub(&kc);
    // An invite is used: its add entry is accepted, and the invite ends.
    let (used, psk_u) = invite(&kc, issuer, 100, 600);
    assert_eq!(send(&mut host, issuer, 1, &used, psk_u), 0);
    let entry = add_entry(&mut kc, &used);
    host.frame(issuer, 1, ENTRY, &entry);
    assert_eq!(said(&host, "InviteOver { 6464646464646464"), 1);
    // Sent again with no restart, 4 and 5 both fit: the lowest code.
    assert_eq!(send(&mut host, issuer, 1, &used, psk_u), 4);
    // The hub restarts: the nonce is forgotten, and it is refused by its name.
    let mut again = started(Role::Hub, kc.hubs["ha"], host.files.clone());
    again.session_up(issuer, 1);
    assert_eq!(send(&mut again, issuer, 1, &used, psk_u), 4);
    // 65 invites end unused one after another.
    let all: Vec<(Invite, [u8; 32])> = (1..=65u8).map(|n| invite(&kc, issuer, n, 1)).collect();
    for (n, (inv, psk)) in all.iter().enumerate() {
        assert_eq!(send(&mut again, issuer, 1, inv, *psk), 0, "invite {n}");
        pass(&mut again, 1);
        // Ended unused, and among the last 64 that ended: held before.
        assert_eq!(
            send(&mut again, issuer, 1, inv, *psk),
            5,
            "invite {n} again"
        );
    }
    // The first one's nonce is forgotten: the same INVITE is held again. The second
    // one's is still refused.
    assert_eq!(send(&mut again, issuer, 1, &all[1].0, all[1].1), 5);
    assert_eq!(send(&mut again, issuer, 1, &all[0].0, all[0].1), 0);
}

#[test]
fn cn23_a_join_frame_on_the_wrong_kind_of_session_is_dropped_and_the_session_stays() {
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, issuer, bravo) = hub(&kc);
    let (inv, psk) = invite(&kc, issuer, 1, 300);
    assert_eq!(send(&mut host, issuer, 1, &inv, psk), 0);
    let joiner = join_up(&mut host, inv.invite_id, 9);
    host.sent.clear();
    // The joiner's range on a member session.
    for ctype in 0x20..=0x24u8 {
        host.frame(bravo, 2, ctype, &[0; 32]);
    }
    assert_eq!(host.node.counts().join_wrong_session, 5);
    // The issuer's range on a join session.
    for ctype in 0x1B..=0x1Eu8 {
        host.frame(joiner, 9, ctype, &[0; 41]);
    }
    assert_eq!(host.node.counts().join_wrong_session, 9);
    assert!(host.sent.is_empty());
    // Both sessions stay: the member's still carries an INVITE.
    let (two, psk2) = invite(&kc, issuer, 2, 300);
    assert_eq!(send(&mut host, issuer, 1, &two, psk2), 0);
    assert_eq!(host.node.counts().no_session, 0);
}

/// The invite again with these changes, approved and co-signed again.
fn changed(invite: &Invite, change: impl Fn(&mut Invite)) -> Invite {
    let mut invite = invite.clone();
    change(&mut invite);
    invite.approval.1 = Token::A.sign(b"k5r invite", &invite.approved_part());
    invite.signer_sig = hybrid_sign(&hybrid(0x24), b"k5r invite", &invite.signed_part());
    invite
}

#[test]
fn cn146_free_is_by_the_slash_64_and_excludes_the_hubs_own_live_invites() {
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, issuer, _) = hub(&kc);
    // Another address inside a member's /64 is not free.
    let taken = kc.world.state.members[0].clone();
    let (base, psk) = invite(&kc, issuer, 1, 60);
    let inside = changed(&base, |i| {
        i.v6 = taken.v6;
        i.v6[15] ^= 0x10;
    });
    assert_eq!(send(&mut host, issuer, 1, &inside, psk), 4);
    // The first is held. A second invite under another invite_id for its name, for
    // its v4, for another address in its /64: each refused, 4.
    assert_eq!(send(&mut host, issuer, 1, &base, psk), 0);
    let (other, psk2) = invite(&kc, issuer, 2, 60);
    let same_name = changed(&other, |i| i.name = base.name);
    let same_v4 = changed(&other, |i| i.v4 = base.v4);
    let same_64 = changed(&other, |i| {
        i.v6 = base.v6;
        i.v6[15] ^= 0x10;
    });
    for (n, second) in [&same_name, &same_v4, &same_64].into_iter().enumerate() {
        assert_eq!(send(&mut host, issuer, 1, second, psk2), 4, "second {n}");
    }
    assert_eq!(said(&host, "Invite {"), 1);
    // The first one's own invite_id again: 5, with its own nonce and with another;
    // the first stays held.
    assert_eq!(send(&mut host, issuer, 1, &base, psk), 5);
    let other_nonce = changed(&base, |i| i.nonce = [0xEE; 16]);
    assert_eq!(send(&mut host, issuer, 1, &other_nonce, psk), 5);
    assert_eq!(said(&host, "InviteOver {"), 0);
    // After the first ends unused, the second for its name is held.
    pass(&mut host, 60);
    assert_eq!(said(&host, "InviteOver {"), 1);
    assert_eq!(send(&mut host, issuer, 1, &same_name, psk2), 0);
}

const INVITE_END: u8 = 0x2C;

/// Sends an `INVITE_END` and returns the code of the one `INVITE_RESULT` that answers
/// it, which must go to the sender and name that invite.
fn end(host: &mut Host, from: PeerId, session: u32, invite_id: [u8; 8]) -> u8 {
    host.sent.clear();
    let (ctype, body) = Frame::InviteEnd { invite_id }.encode();
    assert_eq!(ctype, INVITE_END);
    host.frame(from, session, ctype, &body);
    assert_eq!(host.sent.len(), 1, "every INVITE_END is answered, once");
    let (to, ctype, body) = &host.sent[0];
    assert_eq!((*to, *ctype), (from, INVITE_RESULT));
    match Frame::decode(INVITE_RESULT, body) {
        Ok(Frame::InviteResult {
            invite_id: id,
            code,
        }) if id == invite_id => code,
        other => panic!("not this invite's result: {other:?}"),
    }
}

#[test]
fn cn149_an_invite_withdrawn_is_gone_at_once_and_cannot_come_back() {
    // Control draft 66, §9.1 "Withdrawing".
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, issuer, _) = hub(&kc);
    let (one, psk1) = invite(&kc, issuer, 1, 600);
    assert_eq!(send(&mut host, issuer, 1, &one, psk1), 0);
    // Another invite for the same name, with its own id, code and nonce: the name is
    // taken at this hub while the first lives (draft 64).
    let other = changed(&invite(&kc, issuer, 2, 600).0, |i| {
        i.name = one.name;
    });
    let psk2 = [2; 32];
    assert_eq!(send(&mut host, issuer, 1, &other, psk2), 4);
    // Withdrawn by its issuer: ended at once, and the daemon is told.
    host.trace.clear();
    assert_eq!(end(&mut host, issuer, 1, one.invite_id), 7);
    assert_eq!(said(&host, "InviteOver {"), 1);
    // The withdrawn INVITE again, before any new invite holds its name: its nonce is
    // remembered, code 5 (control draft 67's CN149 names both orders).
    assert_eq!(send(&mut host, issuer, 1, &one, psk1), 5);
    // The name is free since the withdrawal: a new invite for it is held.
    assert_eq!(send(&mut host, issuer, 1, &other, psk2), 0);
    // The withdrawn INVITE again, after: now its name is in use at this hub, and the
    // lowest code wins (§9.1): 4, not 5.
    assert_eq!(send(&mut host, issuer, 1, &one, psk1), 4);
    // Withdrawn a second time: the hub remembers that this member withdrew it, and
    // says 7 again (control draft 99; CN167).
    assert_eq!(end(&mut host, issuer, 1, one.invite_id), 7);
}

#[test]
fn cn167_an_invite_end_sent_again_is_answered_7_again_and_changes_nothing() {
    // Control §9.1 "Withdrawing", step 2 (draft 99). The codes of (a), (b), (c) and
    // (f) are read from the reference's record `node-invite-repeat`; the world and the
    // invites are this harness's. ((d) and (e), and (a) with the issuer real, are
    // `join_ref`'s.)
    let record = json::vector("node/node-invite-repeat");
    let code = |case: &str, key: &str| record.get(case).get(key).number() as u8;
    let again = code("(a)", "the repeat 1 s later");
    let other = code("(b)", "charlie's INVITE_END for that invite_id");
    let forgotten = code("(c)", "I's repeat after 64 others ended");
    let ran_out = code("(f)", "I's INVITE_END for an invite that ran out");
    assert_eq!(
        (again, other, forgotten, ran_out),
        (7, 8, 8, 8),
        "the record"
    );
    assert_eq!(
        record.get("(c)").get("ended invites remembered").number(),
        64
    );
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, issuer, bravo) = hub(&kc);
    let (one, psk1) = invite(&kc, issuer, 1, 300);
    assert_eq!(send(&mut host, issuer, 1, &one, psk1), 0);
    assert_eq!(
        end(&mut host, issuer, 1, one.invite_id),
        code("(a)", "first answer (lost)")
    );
    // (a) The answer was lost; the issuer sends it again a second later.
    let before = host.node.counts();
    host.trace.clear();
    pass(&mut host, 1);
    assert_eq!(end(&mut host, issuer, 1, one.invite_id), again);
    let after = host.node.counts();
    assert_eq!(after.invites_ended, before.invites_ended);
    assert_eq!(after.invites_held, before.invites_held);
    assert_eq!(after.invites_refused, before.invites_refused);
    assert_eq!(
        said(&host, "InviteOver {"),
        0,
        "nothing ended a second time"
    );
    // Its nonce is remembered as before: the same INVITE again is code 5.
    assert_eq!(send(&mut host, issuer, 1, &one, psk1), 5);
    // (b) Another member did not withdraw it: 8.
    assert_eq!(end(&mut host, bravo, 2, one.invite_id), other);
    // And an id nobody withdrew, from the issuer: 8.
    assert_eq!(end(&mut host, issuer, 1, [0x77; 8]), 8);
    // (f) One that ran out by its life was not withdrawn: 8.
    let (two, psk2) = invite(&kc, issuer, 2, 30);
    assert_eq!(send(&mut host, issuer, 1, &two, psk2), 0);
    pass(&mut host, 31);
    assert_eq!(end(&mut host, issuer, 1, two.invite_id), ran_out);
    // Still 7 for the withdrawn one: one other invite has ended since.
    assert_eq!(end(&mut host, issuer, 1, one.invite_id), 7);
    // (c) 64 others end (63 more): it is forgotten with its nonce, 8.
    for n in 10..73 {
        let (more, psk) = invite(&kc, issuer, n, 300);
        assert_eq!(send(&mut host, issuer, 1, &more, psk), 0, "invite {n}");
        assert_eq!(end(&mut host, issuer, 1, more.invite_id), 7, "invite {n}");
        let last = n == 72;
        assert_eq!(
            end(&mut host, issuer, 1, one.invite_id),
            if last { forgotten } else { again },
            "after {} others ended",
            n - 8
        );
    }
    // The newest withdrawn one is remembered.
    assert_eq!(end(&mut host, issuer, 1, [72; 8]), 7);
}

#[test]
fn cn150_an_invite_end_that_ends_nothing() {
    let kc = world(&["HUBS 3", H1000]);
    let (mut host, issuer, bravo) = hub(&kc);
    let (one, psk1) = invite(&kc, issuer, 1, 300);
    let (two, psk2) = invite(&kc, issuer, 2, 300);
    assert_eq!(send(&mut host, issuer, 1, &one, psk1), 0);
    assert_eq!(send(&mut host, issuer, 1, &two, psk2), 0);
    host.trace.clear();
    // From a member that is not the invite's issuer.
    assert_eq!(end(&mut host, bravo, 2, one.invite_id), 1);
    // For an id the hub does not hold.
    assert_eq!(end(&mut host, issuer, 1, [0x77; 8]), 8);
    // For one withdrawn a moment before (draft 99): 7 again to the member that withdrew
    // it, 8 to another admin member.
    let (three, psk3) = invite(&kc, issuer, 3, 300);
    assert_eq!(send(&mut host, issuer, 1, &three, psk3), 0);
    assert_eq!(end(&mut host, issuer, 1, three.invite_id), 7);
    assert_eq!(end(&mut host, issuer, 1, three.invite_id), 7);
    assert_eq!(end(&mut host, bravo, 2, three.invite_id), 8);
    host.trace.clear();
    // For an invite that is bound: the join goes on.
    let joiner = join_up(&mut host, two.invite_id, 9);
    assert_eq!(end(&mut host, issuer, 1, two.invite_id), 8);
    // On a join session: dropped and counted, with no answer.
    let before = host.node.counts().join_wrong_session;
    host.sent.clear();
    let (ctype, body) = Frame::InviteEnd {
        invite_id: one.invite_id,
    }
    .encode();
    host.frame(joiner, 9, ctype, &body);
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().join_wrong_session, before + 1);
    // Nothing ended: both invites are still held (the same INVITE again is code 5, and
    // no InviteOver was said), and the unbound one still ends when its life is out.
    assert_eq!(said(&host, "InviteOver {"), 0);
    assert_eq!(send(&mut host, issuer, 1, &one, psk1), 5);
    assert_eq!(send(&mut host, issuer, 1, &two, psk2), 5);
    pass(&mut host, 301);
    assert_eq!(end(&mut host, issuer, 1, one.invite_id), 8);
    // A malformed one (a byte short) is counted and not answered.
    host.sent.clear();
    let malformed = host.node.counts().malformed;
    host.frame(issuer, 1, INVITE_END, &[1; 7]);
    assert!(host.sent.is_empty());
    assert_eq!(host.node.counts().malformed, malformed + 1);
}

#[test]
fn cn150_an_invite_end_on_a_restricted_or_a_control_only_session_is_dropped_and_counted() {
    // Control §9.1 "Withdrawing" and §8.1's last column: neither kind of session
    // carries an INVITE_END, or an INVITE. Nothing is answered, a counter moves, the
    // invite stays, and the session stays.
    for kind in [SessionKind::Restricted, SessionKind::ControlOnly] {
        let kc = world(&["HUBS 3", H1000]);
        let (mut host, issuer, _) = hub(&kc);
        let (one, psk1) = invite(&kc, issuer, 1, 300);
        assert_eq!(send(&mut host, issuer, 1, &one, psk1), 0);
        // The issuer's other session with this hub, of that kind.
        host.give(Input::SessionUp {
            peer: issuer,
            session: 7,
            kind,
            roster: (0, [0; 8]),
            join: None,
        });
        host.sent.clear();
        host.trace.clear();
        let before = host.node.counts();
        let (ctype, body) = Frame::InviteEnd {
            invite_id: one.invite_id,
        }
        .encode();
        host.frame(issuer, 7, ctype, &body);
        let (two, psk2) = invite(&kc, issuer, 2, 300);
        host.frame(issuer, 7, INVITE, &frame_of(&two, psk2));
        let after = host.node.counts();
        assert!(host.sent.is_empty(), "{kind:?}: no answer");
        assert_eq!(after.not_carried, before.not_carried + 2, "{kind:?}");
        assert_eq!(after.invites_held, before.invites_held, "{kind:?}");
        assert_eq!(after.invites_ended, before.invites_ended, "{kind:?}");
        assert_eq!(said(&host, "InviteOver {"), 0, "{kind:?}");
        // The invite is still held, and the session still carries what it may: a HEAD.
        assert_eq!(send(&mut host, issuer, 1, &one, psk1), 5);
        let none = host.node.counts().no_session;
        host.frame(issuer, 7, 0x10, &[0; 40]);
        assert_eq!(host.node.counts().no_session, none);
        assert_eq!(host.node.counts().not_carried, after.not_carried);
        // On its member session the same INVITE_END ends it.
        assert_eq!(end(&mut host, issuer, 1, one.invite_id), 7);
    }
}
