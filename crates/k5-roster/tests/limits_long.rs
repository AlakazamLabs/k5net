//! NEG-CN32's third variant (§4.1): a branch of 5,000 valid entries, of which the first
//! 4,096 are kept. It makes and judges 5,000 signed entries, so it is built only with
//! the `long-tests` feature and run by `scripts/check.sh` in the `fuzz` profile.

mod judge;

use judge::{CoSigner, P, Token, World, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change, SignedEntry};
use k5control::state::State;
use k5roster::log::{Limit, Log, MAX_BRANCH, MAX_WALK_PEER, Outcome};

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
fn neg_cn32_v3_a_branch_of_5000_entries() {
    // An own chain c2 on e1, then b1..b5000 on another branch, b1 on e1.
    let (mut log, world, e1, e1_id, epoch) = machine();
    let network_id = world.chain[0].body.entry_id(&P);
    let (c2, c2_id, _) = entry(network_id, &e1, e1_id, epoch, &lease(&e1, 601), AB);
    assert_eq!(log.give(&P, &c2), [Outcome::Accept(c2_id)]);

    let (mut state, mut id, mut at) = (e1.clone(), e1_id, epoch);
    let (mut kept, mut not_kept, mut alarms) = (0usize, 0usize, 0usize);
    let mut first_not_kept = None;
    let (mut walking, mut wanted) = (0usize, Vec::new());
    for n in 1..=5000u32 {
        // Leases from 1,000 up: none equals c2's.
        let (bytes, new_id, after) =
            entry(network_id, &state, id, at, &lease(&state, 1000 + n), AB);
        for outcome in log.give(&P, &bytes) {
            match outcome {
                Outcome::Keep(got) => {
                    assert_eq!(got, new_id);
                    if first_not_kept.is_some() {
                        // Past the limit its parent is not held: it is held in memory
                        // for the walk, as on any machine (§4.2, draft 58).
                        walking += 1;
                    } else {
                        kept += 1;
                    }
                }
                // The walk asks once, for the parent the limit did not keep: every
                // later parent is one it holds in memory.
                Outcome::Want(parent) => wanted.push((n, parent)),
                Outcome::Freeze(parent) => assert_eq!((n, parent), (1, e1_id)),
                Outcome::Alarm(Limit::BranchLength) => alarms += 1,
                Outcome::NotKept(got, limit) => {
                    assert_eq!(got, new_id);
                    not_kept += 1;
                    first_not_kept.get_or_insert(n);
                    // The first past the limit is refused for the length. Those after it
                    // have no parent that is held and are a walk's entries, in memory,
                    // until 256 are held for that source.
                    let want = if n as usize == MAX_BRANCH + 1 {
                        Limit::BranchLength
                    } else {
                        Limit::WalkPeer
                    };
                    assert_eq!(limit, want, "b{n}");
                }
                other => panic!("b{n}: {other:?}"),
            }
        }
        (state, id, at) = (after, new_id, at + 1);
    }
    assert_eq!((kept, not_kept), (4096, 648), "the first 4,096 are kept");
    // b4097 is not kept (the length); b4098 to b4353 are 256 walk entries; the rest
    // are past the walk's own limit. What this costs is what any invented chain costs:
    // the walk's limits bound it, and none of it is saved.
    assert_eq!(walking, MAX_WALK_PEER);
    assert_eq!(log.in_memory_only(), MAX_WALK_PEER);
    assert_eq!(
        wanted.len(),
        1,
        "one ask, for the entry the limit did not keep"
    );
    assert_eq!(wanted[0].0, 4098);
    assert_eq!(first_not_kept, Some(4097));
    assert_eq!(alarms, 1, "one alarm for the branch");
    assert_eq!(log.alarm_repeats(), 0, "only b4097 met the length limit");
    assert_eq!(log.frozen(), Some(e1_id));
    assert_eq!(log.head(), c2_id);
    // Variant 4: a two-token re-root of the base, above every entry it holds.
    judge::a_reroot_is_still_accepted(&log, &world, 100_000);
}
