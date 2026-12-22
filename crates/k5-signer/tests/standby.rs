//! The standby key's side of a switch (control §4.3: "the standby medium keeps a record
//! of every `prev` it has signed a re-root for, and never signs a second one for the same
//! `prev`"), on the world of the reference's record of job 78's group A
//! (`vectors/control/ref/node/audit78-group-a.json`), row CN93-CN52, the standby's half
//! (CN52).
//!
//! **How strong the tie to the record is.** The base state is the record's own `p0`
//! (replayed from the three signed entries the record gives). The switches are BUILT
//! here from the row's words ("a switch at p0, then a second, different switch at p0,
//! then the first again"); the record gives no bytes for them, and its outcome is three
//! phrases, compared as phrases. What this crate adds to the record is asserted beside
//! them: the first switch, as co-signed here, is APPLIED by a real machine at `p0`.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;

use judge::json::{self, Json};
use judge::{P, Token, hybrid};
use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::sig::FreshBytes;
use k5control::state::State;
use k5roster::reroot::{Did, Machine};
use k5signer::{Standby, StandbyRecords, StandbyRefusal};

/// Fresh bytes that are never the same twice: a second signature over one object would
/// differ from the first, so "the same co-signature" can only be the stored one.
#[derive(Default)]
struct Counting(u8);

impl FreshBytes for Counting {
    fn fill(&mut self, out: &mut [u8; 32]) {
        self.0 += 1;
        *out = [self.0; 32];
    }
}

fn record() -> Json {
    json::vector("node/audit78-group-a")
}

struct At {
    network: [u8; 32],
    p0: [u8; 32],
    p0_epoch: u64,
    chain: Vec<SignedEntry>,
    state: State,
}

fn at_p0() -> At {
    let file = record();
    let world = file.get("world");
    let chain: Vec<SignedEntry> = ["e0", "e1", "add-hub2"]
        .iter()
        .map(|name| {
            let bytes = world.get("chain").get(name).get("signed_entry").bytes();
            SignedEntry::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"))
        })
        .collect();
    let p0 = world.get("chain").get("add-hub2");
    let machine = Machine::start(&P, chain.clone(), None).expect("the record's chain");
    let at = At {
        network: world.get("network_id").array(),
        p0: p0.get("entry_id").array(),
        p0_epoch: p0.get("epoch").number(),
        state: machine.log().state().clone(),
        chain,
    };
    assert_eq!(machine.log().head(), at.p0, "the record's p0");
    assert_eq!(at.state.signer.ed, hybrid(0x24).public().ed, "s1 is active");
    assert_eq!(
        at.state.standby.ed,
        hybrid(0x25).public().ed,
        "s2 is the standby"
    );
    at
}

/// A two-token re-root (tokA and tokB, by key record) on `prev` whose state is `state`,
/// as it is given to the standby medium: with no co-signature.
fn reroot(at: &At, prev: [u8; 32], epoch: u64, state: &State) -> Vec<u8> {
    let change = Change::Reroot {
        lower: false,
        time: 1000,
        base_epoch: 0,
        vetoes: Vec::new(),
        state: Box::new(state.clone()),
    };
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: at.network,
        epoch,
        prev,
        change_type,
        change: bytes,
        state_hash: state.hash(&P),
    };
    let object = body.encode();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = [Token::A, Token::B]
        .iter()
        .map(|t| (t.record(), t.sign(body.approval_label(), &object)))
        .collect();
    approvals.sort();
    SignedEntry {
        body,
        approvals: approvals
            .into_iter()
            .map(|(record, sig)| Approval::Keyed(record, sig))
            .collect(),
        device_sig: None,
        cosign: None,
    }
    .encode()
}

/// `p0`'s state with s2 active, gen 2, and the test key of seed `next` as the next
/// standby.
fn switched(at: &At, next: u8) -> State {
    let mut state = at.state.clone();
    state.signer = hybrid(0x25).public().clone();
    state.standby = hybrid(next).public().clone();
    state.signer_gen = at.state.signer_gen + 1;
    state
}

/// CN52: the standby medium co-signs a switch at `p0`; a second, different switch at
/// `p0` is refused; the first again gets the same co-signature, the stored bytes. And
/// the co-signed switch is one a real machine at `p0` applies.
#[test]
fn cn52_the_standby_key_signs_one_re_root_for_a_prev() {
    let row = record()
        .get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == "CN93-CN52")
        .expect("the row")
        .clone();
    let theirs = row.get("standby");
    let at = at_p0();
    let key = hybrid(0x25);
    let mut fresh = Counting::default();
    let mut medium = Standby::start(StandbyRecords::default());
    let first = reroot(&at, at.p0, at.p0_epoch + 1, &switched(&at, 0x61));
    let second = reroot(&at, at.p0, at.p0_epoch + 1, &switched(&at, 0x62));
    assert_ne!(first, second, "a second, different switch");

    let signed = medium
        .cosign(&P, &key, &mut fresh, &at.state, &first)
        .expect("the first switch is co-signed");
    assert_eq!(theirs.get("first").text(), "co-signed");
    assert!(!signed.again);
    let entry = SignedEntry::decode(&signed.entry).expect("an entry");
    entry
        .verify_cosign(key.public())
        .expect("co-signed by the standby key");
    // A real machine at p0 applies it.
    let mut machine = Machine::start(&P, at.chain.clone(), None).expect("a machine");
    let did = machine.give(&P, &signed.entry);
    assert!(
        did.contains(&Did::Apply(signed.entry_id)),
        "a machine at p0 applies the switch: {did:?}"
    );
    assert_eq!(machine.log().state().signer.ed, key.public().ed);

    assert_eq!(
        medium.cosign(&P, &key, &mut fresh, &at.state, &second),
        Err(StandbyRefusal::PrevSigned)
    );
    assert_eq!(theirs.get("second, same prev").text(), "refused");
    assert_eq!(StandbyRefusal::PrevSigned.code(), 4);

    let again = medium
        .cosign(&P, &key, &mut fresh, &at.state, &first)
        .expect("the first again");
    assert_eq!(theirs.get("first again").text(), "the same co-signature");
    assert!(again.again);
    assert_eq!(
        again.entry, signed.entry,
        "the stored bytes, not a new signature"
    );
    // One position, for p0, and it is the first's.
    assert_eq!(medium.records().positions.len(), 1);
    assert_eq!(medium.records().positions[0].prev, at.p0);
    assert_eq!(medium.records().positions[0].entry_id, signed.entry_id);
}

/// The id is saved before anything is signed, and a saved id counts: a medium that
/// stopped between saving and signing, started again from its record, refuses another
/// switch for that `prev` and signs the one it saved. A switch on ANOTHER `prev` is its
/// own position.
#[test]
fn the_prev_is_saved_before_the_signature_and_survives_a_restart() {
    let at = at_p0();
    let key = hybrid(0x25);
    let mut fresh = Counting::default();
    let mut medium = Standby::start(StandbyRecords::default());
    let first = reroot(&at, at.p0, at.p0_epoch + 1, &switched(&at, 0x61));
    let second = reroot(&at, at.p0, at.p0_epoch + 1, &switched(&at, 0x62));
    assert_eq!(medium.prepare(&P, &key, &at.state, &first), Ok(None));
    assert_eq!(medium.records().positions.len(), 1, "saved");
    assert!(medium.records().positions[0].signed.is_none(), "not signed");
    // It stops here; what it wrote is what it starts from.
    let mut medium = Standby::start(medium.records().clone());
    assert_eq!(
        medium.cosign(&P, &key, &mut fresh, &at.state, &second),
        Err(StandbyRefusal::PrevSigned),
        "a saved prev counts, signed or not"
    );
    let signed = medium
        .cosign(&P, &key, &mut fresh, &at.state, &first)
        .expect("the one it saved is signed");
    assert!(!signed.again);
    assert!(medium.records().positions[0].signed.is_some());
    // Another prev (here e1, an entry below p0): its own position.
    let e1 = at.chain[1].body.entry_id(&P);
    let elsewhere = reroot(&at, e1, 2, &switched(&at, 0x63));
    medium
        .cosign(&P, &key, &mut fresh, &at.state, &elsewhere)
        .expect("a switch on another prev");
    assert_eq!(medium.records().positions.len(), 2);
}

/// What the standby key signs: only a re-root, only one whose state names it as active;
/// and, against the base state its caller gives, only if it is that state's standby,
/// the gen is that state's + 1 and the next standby is neither of that state's signer
/// keys. Nothing is saved for a refusal, so the right switch for that `prev` is still
/// signed afterwards.
#[test]
fn what_the_standby_key_does_not_sign() {
    let at = at_p0();
    let key = hybrid(0x25);
    let mut fresh = Counting::default();
    let mut medium = Standby::start(StandbyRecords::default());
    let epoch = at.p0_epoch + 1;
    let mut refused = |bytes: &[u8], key: &k5control::sig::HybridSecret| {
        let got = medium.cosign(&P, key, &mut Counting::default(), &at.state, bytes);
        assert!(medium.records().positions.is_empty(), "nothing is saved");
        got.expect_err("refused")
    };
    // Bytes that are no entry; an ordinary entry (the record's own p0).
    assert_eq!(refused(&[0x01, 0x02], &key), StandbyRefusal::Malformed);
    assert_eq!(
        refused(&at.chain[2].encode(), &key),
        StandbyRefusal::NotReroot
    );
    // A re-root that keeps s1 active; one that names a stranger.
    assert_eq!(
        refused(&reroot(&at, at.p0, epoch, &at.state), &key),
        StandbyRefusal::NotThisKey
    );
    let mut stranger = switched(&at, 0x61);
    stranger.signer = hybrid(0x5E).public().clone();
    assert_eq!(
        refused(&reroot(&at, at.p0, epoch, &stranger), &key),
        StandbyRefusal::NotThisKey
    );
    // A key that is not the base's standby, asked to make itself active.
    assert_eq!(
        refused(&reroot(&at, at.p0, epoch, &stranger), &hybrid(0x5E)),
        StandbyRefusal::NotStandby
    );
    // The gen: the base's own, and two above.
    for wrong in [at.state.signer_gen, at.state.signer_gen + 2] {
        let mut state = switched(&at, 0x61);
        state.signer_gen = wrong;
        assert_eq!(
            refused(&reroot(&at, at.p0, epoch, &state), &key),
            StandbyRefusal::Gen,
            "gen {wrong}"
        );
    }
    // The next standby: the old active key is refused by this rule; the standby itself
    // would be one key named twice in a state, which does not decode.
    assert_eq!(
        refused(&reroot(&at, at.p0, epoch, &switched(&at, 0x24)), &key),
        StandbyRefusal::NextStandby
    );
    assert_eq!(
        refused(&reroot(&at, at.p0, epoch, &switched(&at, 0x25)), &key),
        StandbyRefusal::Malformed
    );
    // After all of those, the right switch for p0 is signed.
    medium
        .cosign(
            &P,
            &key,
            &mut fresh,
            &at.state,
            &reroot(&at, at.p0, epoch, &switched(&at, 0x61)),
        )
        .expect("the switch is co-signed");
}
