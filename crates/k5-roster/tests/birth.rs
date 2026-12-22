//! Entry 0, the network's birth, is judged whole (control §2.1, §2.2, §2.3 row `0x00`,
//! §3.2): by `k5roster::log::judge_birth`, and so at every start of a machine from a
//! chain, new or saved. The network's id covers the body alone; these tests leave the
//! body, and the id, as they are and spoil a signature.

mod judge;

use judge::{P, World, bad_births};
use k5control::entry::Change;
use k5roster::log::{Why, judge_birth};
use k5roster::reroot::Machine;

#[test]
fn entry_0_is_judged_whole_by_itself_and_at_every_start() {
    let world = World::new();
    let good = &world.chain[0];
    let born = judge_birth(&P, good).expect("CV1's entry 0 is a network's birth");
    assert_eq!(good.approvals.len(), 3, "CV1 has three tokens");
    assert_eq!(born.hash(&P), good.body.state_hash);
    let machine = Machine::start(&P, world.chain.clone(), None).expect("a machine");
    let saved = machine.saved();
    assert!(
        Machine::restore(&P, &saved, None).is_ok(),
        "a start from what it saved"
    );
    let bad = bad_births(good);
    assert_eq!(bad.len(), 5);
    for (what, entry, why) in bad {
        assert_eq!(
            entry.body.entry_id(&P),
            good.body.entry_id(&P),
            "{what}: the network's id is the good one's and says nothing of it"
        );
        assert_eq!(judge_birth(&P, &entry).err(), Some(why), "{what}: judged");
        // A machine that is given a chain.
        let mut chain = world.chain.clone();
        chain[0] = entry.clone();
        assert_eq!(
            Machine::start(&P, chain, None).err(),
            Some(why),
            "{what}: at a start from a chain"
        );
        // A machine that starts from what is on its disk.
        let mut on_disk = saved.clone();
        on_disk.log.chain[0] = entry.encode();
        assert_eq!(
            Machine::restore(&P, &on_disk, None).err(),
            Some(why),
            "{what}: at a start from what was saved"
        );
    }
}

#[test]
fn what_an_entry_0s_body_must_be() {
    let world = World::new();
    let good = &world.chain[0];
    // A network id, a parent or an epoch that are not a birth's.
    let mut bad = good.clone();
    bad.body.network_id[0] = 1;
    assert_eq!(judge_birth(&P, &bad).err(), Some(Why::Network));
    let mut bad = good.clone();
    bad.body.prev[0] = 1;
    assert_eq!(judge_birth(&P, &bad).err(), Some(Why::Epoch));
    let mut bad = good.clone();
    bad.body.epoch = 1;
    assert_eq!(judge_birth(&P, &bad).err(), Some(Why::Epoch));
    // A state hash that is not its state's.
    let mut bad = good.clone();
    bad.body.state_hash[0] ^= 1;
    assert_eq!(judge_birth(&P, &bad).err(), Some(Why::StateHash));
    // An ordinary entry is no birth: CV2's e1.
    assert_eq!(
        judge_birth(&P, &world.chain[1]).err(),
        Some(Why::Network),
        "its network id is not zeros"
    );
    // A signer generation that is not 1 (§3.2), the state hash made to fit.
    let Ok(Change::Birth(mut born)) = good.body.change(&P) else {
        panic!("a birth");
    };
    born.signer_gen = 2;
    let mut bad = good.clone();
    bad.body.change = Change::Birth(born.clone()).encode().1;
    bad.body.state_hash = born.hash(&P);
    assert!(
        matches!(judge_birth(&P, &bad).err(), Some(Why::Change(_))),
        "gen 2 at a birth"
    );
}
