//! The limits on what a machine keeps (§4.1; NEG-CN32's first two variants, built
//! here as the reference laid them out; the third, 5,000 entries, is `limits_long.rs`), and what a frozen machine counts as removed.
//! Every entry is validly approved and co-signed, as a compromised signer key's would be.
//!
//! NEG-CN32's fourth variant (a re-root is still accepted, and the freeze ends) waits
//! for the re-root module.

mod judge;

use judge::{CoSigner, P, Token, World, hybrid, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change, SignedEntry};
use k5control::state::{State, peer_id};
use k5roster::log::{Limit, Log, MAX_WALK_PEER, MAX_WALK_STEPS, Outcome};

/// A machine at the state after CV2's e1, and that state with its entry's id and epoch.
fn machine() -> (Log, World, State, [u8; 32], u64) {
    let world = World::new();
    let log = Log::start(&P, world.chain.clone()).expect("the chain replays");
    let state = world.state.clone();
    let head = world.chain[1].body.entry_id(&P);
    let epoch = world.chain[1].body.epoch;
    (log, world, state, head, epoch)
}

/// An entry with `change` on a parent, approved by `tokens`, co-signed by the active
/// signer key: its bytes, its id and the state after it.
fn entry(
    network_id: [u8; 32],
    parent: &State,
    parent_id: [u8; 32],
    parent_epoch: u64,
    change: &Change,
    tokens: &[Token],
) -> (Vec<u8>, [u8; 32], State) {
    let after = apply(&P, parent, change).expect("the change applies");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id,
        epoch: parent_epoch + 1,
        prev: parent_id,
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let signed: SignedEntry = signed_entry(parent, body, tokens, None, CoSigner::Active);
    let id = signed.body.entry_id(&P);
    (signed.encode(), id, after)
}

/// A lease change that sets the lease of role 4 to `seconds`: a different body for
/// every value.
fn lease(parent: &State, seconds: u32) -> Change {
    let mut leases = parent.leases;
    leases[3] = seconds;
    Change::SetLeases(leases)
}

const AB: &[Token] = &[Token::A, Token::B];

#[test]
fn neg_cn32_v1_three_bodies_for_one_position() {
    let (mut log, world, e1, e1_id, epoch) = machine();
    let network_id = world.chain[0].body.entry_id(&P);
    let bodies: Vec<_> = [601, 602, 603]
        .iter()
        .map(|s| entry(network_id, &e1, e1_id, epoch, &lease(&e1, *s), AB))
        .collect();
    // The first becomes the head.
    assert_eq!(log.give(&P, &bodies[0].0), [Outcome::Accept(bodies[0].1)]);
    // The second is kept: a fork proof on its own chain; frozen.
    assert_eq!(
        log.give(&P, &bodies[1].0),
        [Outcome::Keep(bodies[1].1), Outcome::Freeze(e1_id)]
    );
    assert_eq!(log.frozen(), Some(e1_id));
    // The third is not kept: two bodies are held for that position already.
    assert_eq!(
        log.give(&P, &bodies[2].0),
        [Outcome::NotKept(bodies[2].1, Limit::Bodies)]
    );
    assert!(!log.holds(&bodies[2].1));
    assert_eq!(log.head(), bodies[0].1);
}

#[test]
fn neg_cn32_v2_a_ninth_branch() {
    // An own chain c2..c10 on e1, then nine forks, one at each of its positions (on e1,
    // c2, ..., c9), each a lease change.
    let (mut log, world, e1, e1_id, epoch) = machine();
    let network_id = world.chain[0].body.entry_id(&P);
    let mut places = vec![(e1.clone(), e1_id, epoch)];
    for n in 2..=10u32 {
        let (state, id, at) = places[places.len() - 1].clone();
        let (bytes, new_id, after) = entry(network_id, &state, id, at, &lease(&state, 600 + n), AB);
        assert_eq!(log.give(&P, &bytes), [Outcome::Accept(new_id)], "c{n}");
        places.push((after, new_id, at + 1));
    }
    for (n, (state, id, at)) in places[..9].iter().enumerate() {
        let (bytes, fork, _) = entry(
            network_id,
            state,
            *id,
            *at,
            &lease(state, 700 + n as u32),
            AB,
        );
        let got = log.give(&P, &bytes);
        match n {
            0 => assert_eq!(got, [Outcome::Keep(fork), Outcome::Freeze(e1_id)]),
            1..=7 => assert_eq!(got, [Outcome::Keep(fork)], "branch {}", n + 1),
            _ => assert_eq!(
                got,
                [
                    Outcome::Alarm(Limit::Branches),
                    Outcome::NotKept(fork, Limit::Branches)
                ],
                "the ninth branch"
            ),
        }
    }
    // The same ninth branch offered again: not kept again, and the alarm is NOT raised
    // again; the repeat is counted. Another ninth branch: its own alarm, once.
    {
        let (state, id, at) = &places[8];
        let (bytes, fork, _) = entry(network_id, state, *id, *at, &lease(state, 708), AB);
        assert_eq!(log.alarm_repeats(), 0);
        for repeats in 1..=3 {
            assert_eq!(
                log.give(&P, &bytes),
                [Outcome::NotKept(fork, Limit::Branches)]
            );
            assert_eq!(log.alarm_repeats(), repeats);
        }
        let (bytes, other, _) = entry(network_id, state, *id, *at, &lease(state, 799), AB);
        assert_eq!(
            log.give(&P, &bytes),
            [
                Outcome::Alarm(Limit::Branches),
                Outcome::NotKept(other, Limit::Branches)
            ]
        );
        assert_eq!(
            log.give(&P, &bytes),
            [Outcome::NotKept(other, Limit::Branches)]
        );
        assert_eq!(log.alarm_repeats(), 4);
    }
    // Past the limit a REMOVAL is still kept: a frozen machine must know every member
    // any branch removes. (bravo, on the ninth position, by tokC alone.)
    let (state, id, at) = &places[8];
    let bravo = world.id_in(state, "bravo");
    let (bytes, removal, _) = entry(
        network_id,
        state,
        *id,
        *at,
        &Change::Remove(bravo),
        &[Token::C],
    );
    assert_eq!(log.give(&P, &bytes), [Outcome::Keep(removal)]);
    assert!(log.removed_on_branches(&P).contains(&bravo));
    assert_eq!(log.head(), places[9].1, "its own chain is untouched");
    // Variant 4: a two-token re-root of the base, above the machine's head.
    judge::a_reroot_is_still_accepted(&log, &world, 1_000);
}

#[test]
fn frozen_a_key_replacement_on_another_branch_takes_the_old_peer_id_out() {
    // the authors' ruling for §4.2: a `0x04` on a held branch counts as removing the OLD
    // peer_id. Own chain: a lease change. The other branch: bravo's device key replaced.
    let (mut log, world, e1, e1_id, epoch) = machine();
    let network_id = world.chain[0].body.entry_id(&P);
    let (own, own_id, _) = entry(network_id, &e1, e1_id, epoch, &lease(&e1, 601), AB);
    assert_eq!(log.give(&P, &own), [Outcome::Accept(own_id)]);

    let bravo = world.id_in(&e1, "bravo");
    let mut record = e1
        .members
        .iter()
        .find(|m| m.peer_id == bravo)
        .expect("bravo is a member")
        .clone();
    // A new device TEST key for bravo: seed 2F repeated.
    record.device = hybrid(0x2F).public().clone();
    record.peer_id = peer_id(&P, &record.device);
    let rekey = Change::ReplaceMemberKey(bravo, Box::new(record.clone()));
    let (bytes, fork, _) = entry(network_id, &e1, e1_id, epoch, &rekey, AB);
    assert_eq!(
        log.give(&P, &bytes),
        [Outcome::Keep(fork), Outcome::Freeze(e1_id)]
    );
    assert_eq!(log.removed_on_branches(&P), [bravo]);
    // The new peer_id is on the other branch only: not in the state at its own head.
    assert!(
        !log.state()
            .members
            .iter()
            .any(|m| m.peer_id == record.peer_id)
    );
    assert!(log.state().members.iter().any(|m| m.peer_id == bravo));
}

#[test]
fn an_ask_put_off_goes_out_when_the_peers_next_round_begins() {
    // §4.1: "When a round's 64 steps are used, an entry that arrives is still kept
    // (within the 256) and the ask for its parent waits for that peer's next round."
    // A branch of 70 above the head, given from its tip down to its second entry.
    let (mut log, world, mut state, mut parent, mut epoch) = machine();
    let network_id = world.chain[0].body.entry_id(&P);
    let mut branch = Vec::new();
    for i in 0..70u32 {
        let change = lease(&state, 700 + i);
        let (bytes, id, after) = entry(network_id, &state, parent, epoch, &change, AB);
        branch.push((bytes, id));
        (state, parent, epoch) = (after, id, epoch + 1);
    }
    let peer = [0xA1; 16];
    assert_eq!(log.ask_due_in(), None);
    let (mut asked, mut later) = (0u32, 0u32);
    for (bytes, id) in branch[1..].iter().rev() {
        match log.give_from(&P, bytes, Some(peer))[..] {
            [Outcome::Keep(kept), Outcome::Want(_)] if kept == *id => asked += 1,
            [Outcome::Keep(kept), Outcome::WantLater(_)] if kept == *id => later += 1,
            ref other => panic!("{other:?}"),
        }
    }
    assert_eq!((asked, later), (MAX_WALK_STEPS, 5));
    // The round is full and has 60 seconds to run: nothing can go yet.
    assert_eq!(log.asks_due(), []);
    assert_eq!(log.ask_due_in(), Some(60));
    log.tick(59);
    assert_eq!(log.asks_due(), []);
    assert_eq!(log.ask_due_in(), Some(1));
    // The next round: one ask, for the one parent that what the peer gave still lacks
    // (the other four that were put off arrived by themselves).
    log.tick(1);
    assert_eq!(log.asks_due(), [(peer, branch[0].1)]);
    assert_eq!(log.ask_due_in(), None);
    assert_eq!(log.asks_due(), []);
    // A peer whose session ended has nothing left to ask.
    let other = [0xB2; 16];
    let (mut log, ..) = machine();
    for (bytes, _) in branch[1..].iter().rev() {
        log.give_from(&P, bytes, Some(other));
    }
    assert_eq!(log.forget_walk(&other), 69);
    log.tick(60);
    assert_eq!(log.asks_due(), []);
    assert_eq!(log.ask_due_in(), None);
}

#[test]
fn a_walk_back_is_64_steps_a_round_and_256_entries_a_peer() {
    // §4.1, "Limits on a walk". A branch of 300 valid entries above the head, given
    // from its tip downwards by one peer: each has a parent the machine does not hold.
    let (mut log, world, mut state, mut parent, mut epoch) = machine();
    let network_id = world.chain[0].body.entry_id(&P);
    let mut branch = Vec::new();
    for i in 0..300u32 {
        let change = lease(&state, 700 + i);
        let (bytes, id, after) = entry(network_id, &state, parent, epoch, &change, AB);
        branch.push((bytes, id));
        (state, parent, epoch) = (after, id, epoch + 1);
    }
    let peer = Some([0xA1; 16]);
    let (mut asked, mut later, mut refused) = (0u32, 0u32, 0usize);
    // From the tip down to the second entry: the first stays back.
    for (bytes, id) in branch[1..].iter().rev() {
        match log.give_from(&P, bytes, peer)[..] {
            [Outcome::Keep(kept), Outcome::Want(_)] if kept == *id => asked += 1,
            [Outcome::Keep(kept), Outcome::WantLater(_)] if kept == *id => later += 1,
            [Outcome::NotKept(not, Limit::WalkPeer)] if not == *id => refused += 1,
            ref other => panic!("{other:?}"),
        }
    }
    assert_eq!(asked, MAX_WALK_STEPS, "64 steps in the round");
    assert_eq!(
        later as usize,
        MAX_WALK_PEER - 64,
        "kept, and asked for in a later round"
    );
    assert_eq!(
        refused,
        299 - MAX_WALK_PEER,
        "past 256 for one peer: not kept"
    );
    assert_eq!(log.in_memory_only(), MAX_WALK_PEER);
    // Another peer has its own round and its own 256.
    let other = Some([0xB2; 16]);
    let (bytes, id) = &branch[1];
    assert!(matches!(
        log.give_from(&P, bytes, other)[..],
        [Outcome::Keep(kept), Outcome::Want(_)] if kept == *id
    ));
    // 59 seconds: the first peer's round has not ended. 60: it has.
    log.tick(59);
    let (bytes, id) = &branch[2];
    assert_eq!(
        log.give_from(&P, bytes, peer),
        [Outcome::NotKept(*id, Limit::WalkPeer)]
    );
    // The peer's session ends: what it gave in the walk is dropped, and nothing was
    // ever written to disk.
    assert_eq!(log.forget_walk(&[0xA1; 16]), MAX_WALK_PEER);
    assert_eq!(log.in_memory_only(), 1);
    assert!(log.saved().kept.is_empty());
    // A second later the round is over and the peer is asked again. (An entry whose
    // parent the machine already holds in memory, from anyone, is kept and nothing is
    // asked for: here the third entry, whose parent the other peer gave.)
    log.tick(1);
    assert_eq!(log.give_from(&P, bytes, peer), [Outcome::Keep(*id)]);
    let (bytes, id) = &branch[5];
    assert!(matches!(
        log.give_from(&P, bytes, peer)[..],
        [Outcome::Keep(kept), Outcome::Want(_)] if kept == *id
    ));
    // A walk that takes no step for 600 seconds has ended without a proof: what its
    // peer gave is dropped. (The other peer's one entry came 60 s before the first
    // peer's two.)
    log.tick(539);
    assert_eq!(log.in_memory_only(), 3);
    log.tick(1);
    assert_eq!(log.in_memory_only(), 2, "the other peer's walk has ended");
    assert!(matches!(
        log.give_from(&P, &branch[1].0, other)[..],
        [Outcome::Keep(_), Outcome::Want(_)]
    ));
    // The entry that stands on the head arrives: the walk has reached what the machine
    // holds, and everything it kept that connects is accepted in turn.
    let out = log.give_from(&P, &branch[0].0, peer);
    assert_eq!(out[0], Outcome::Accept(branch[0].1));
    assert_eq!(log.head(), branch[2].1, "the three that connect");
    assert_eq!(
        log.in_memory_only(),
        1,
        "the sixth still waits for its parent"
    );
}

#[test]
fn two_co_signed_bodies_on_one_parent_are_a_fork_proof_whatever_their_epochs() {
    // §4.1: a fork proof is two signed entries with one `prev`, "each passing §2.4
    // steps 2-4 against the state at B". Step 1 holds the epoch rule, so a second body
    // with a WRONG epoch, co-signed all the same, is a proof: the signer signed two
    // bodies for one position, and that is the evidence.
    let (mut log, world, e1, e1_id, epoch) = machine();
    let network_id = world.chain[0].body.entry_id(&P);
    let (c2, c2_id, _) = entry(network_id, &e1, e1_id, epoch, &lease(&e1, 601), AB);
    assert_eq!(log.give(&P, &c2), [Outcome::Accept(c2_id)]);
    // Another body on e1, a removal of bravo, with an epoch far above its parent's + 1.
    let bravo = world.id_in(&e1, "bravo");
    let (x, x_id, _) = entry(
        network_id,
        &e1,
        e1_id,
        epoch + 1_000_000,
        &Change::Remove(bravo),
        &[Token::C],
    );
    assert_eq!(
        log.give(&P, &x),
        [Outcome::Keep(x_id), Outcome::Freeze(e1_id)],
        "kept, and it freezes the machine"
    );
    // It is a proof half and NOT a valid entry: it removes nobody, and it does not
    // stand in the way of a re-root (its epoch is a million above the head's).
    assert!(log.removed_on_branches(&P).is_empty());
    assert!(!log.carried_removals().contains(&bravo));
    assert_eq!(
        log.highest(),
        (epoch + 1, c2_id),
        "the highest VALID entry is its head"
    );
    judge::a_reroot_is_still_accepted(&log, &world, epoch + 3);
    // The same body with its parent's epoch + 1 is a valid entry: bravo is out.
    let (mut log, _, _, _, _) = machine();
    log.give(&P, &c2);
    let (y, y_id, _) = entry(
        network_id,
        &e1,
        e1_id,
        epoch,
        &Change::Remove(bravo),
        &[Token::C],
    );
    assert_eq!(
        log.give(&P, &y),
        [Outcome::Keep(y_id), Outcome::Freeze(e1_id)]
    );
    assert_eq!(log.removed_on_branches(&P), [bravo]);
    assert!(log.carried_removals().contains(&bravo));
    // An entry on the HEAD that fails only the epoch rule is not accepted and not
    // rejected (§2.4, draft 47): it is kept, and the machine freezes when a sibling is
    // accepted, as it would had the two come in the other order.
    let (mut log, _, _, _, _) = machine();
    let (z, z_id, _) = entry(network_id, &e1, e1_id, epoch + 7, &lease(&e1, 777), AB);
    assert_eq!(log.give(&P, &z), [Outcome::Keep(z_id)]);
    assert!(log.holds(&z_id));
    assert_eq!(
        log.give(&P, &c2),
        [Outcome::Accept(c2_id), Outcome::Freeze(e1_id)]
    );
}

#[test]
fn of_the_entries_kept_beside_the_chain_only_a_judged_one_is_saved() {
    // §4.1: "entries fetched in a walk are held in memory only". Two entries above the
    // head, E1 and then E2, and E2 is given first: its parent is not held.
    let (mut log, world, mut state, mut parent, mut epoch) = machine();
    let network_id = world.chain[0].body.entry_id(&P);
    let (state0, parent0, epoch0) = (state.clone(), parent, epoch);
    let mut pair = Vec::new();
    for i in 0..2u32 {
        let change = lease(&state, 800 + i);
        let (bytes, id, after) = entry(network_id, &state, parent, epoch, &change, AB);
        pair.push((bytes, id));
        (state, parent, epoch) = (after, id, epoch + 1);
    }
    let peer = [0xA1; 16];
    let before = log.saved();
    let (e1, id1) = &pair[0];
    let (e2, id2) = &pair[1];
    match log.give_from(&P, e2, Some(peer))[..] {
        [Outcome::Keep(kept), Outcome::Want(want)] if kept == *id2 && want == *id1 => {}
        ref other => panic!("{other:?}"),
    }
    assert!(!log.saves(id2), "kept in a walk: in memory only");
    assert_eq!(log.saved(), before, "nothing of it is in what is written");
    assert!(!log.saves(id1), "an entry it does not hold");
    // Its parent comes: both are applied, in order, and neither is kept beside the chain.
    match log.give_from(&P, e1, Some(peer))[..] {
        [Outcome::Accept(first), Outcome::Accept(second)] if first == *id1 && second == *id2 => {}
        ref other => panic!("{other:?}"),
    }
    assert!(
        !log.saves(id1) && !log.saves(id2),
        "on the chain, not beside it"
    );
    assert_eq!(log.saved().chain.len(), before.chain.len() + 2);
    assert!(log.saved().kept.is_empty());
    // A judged entry beside the chain is saved: another body on E1's parent.
    let other = lease(&state0, 900);
    let (sibling, sibling_id, _) = entry(network_id, &state0, parent0, epoch0, &other, AB);
    let did = log.give_from(&P, &sibling, Some(peer));
    assert!(
        did.iter()
            .any(|d| matches!(d, Outcome::Keep(kept) if *kept == sibling_id)),
        "{did:?}"
    );
    assert!(log.saves(&sibling_id), "judged: among what is saved");
    assert_eq!(log.saved().kept, [sibling]);
}
