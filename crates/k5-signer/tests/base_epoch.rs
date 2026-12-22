//! The signer and a re-root's `base_epoch` (control §4.3: "its `base_epoch` is the
//! epoch of the signer's own last re-root (0 if none)"), on the world of the reference's
//! record of job 78's group A (`vectors/control/ref/node/audit78-group-a.json`), row
//! CN93-CN52, the signer's side.
//!
//! **How strong the tie to the record is.** The world is the record's own: the signer
//! starts from the three signed entries the record gives and its head must be the
//! record's `p0`. The re-root is BUILT here from the row's words ("a two-token re-root at
//! p0 naming base_epoch 5 (the signer's last re-root is entry 0: 0)") with the harness's
//! test keys; the record gives no bytes for it. What is compared is the signer's code
//! with the record's `signer_code`.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;

use judge::json::{self, Json};
use judge::{P, Token};
use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::sig::FreshBytes;
use k5control::state::State;
use k5roster::reroot::Machine;
use k5signer::{Code, Event, Records, Signer, Via};

struct Zeros;

impl FreshBytes for Zeros {
    fn fill(&mut self, out: &mut [u8; 32]) {
        *out = [0; 32];
    }
}

fn record() -> Json {
    json::vector("node/audit78-group-a")
}

/// The record's chain to `p0`, its network, `p0`'s id and epoch, and a signer that
/// holds the chain and has caught up from the first hub of `p0`'s state.
fn signer_at_p0() -> (Signer, [u8; 32], [u8; 32], u64) {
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
    let (p0_id, p0_epoch): ([u8; 32], u64) = (p0.get("entry_id").array(), p0.get("epoch").number());
    let machine = Machine::start(&P, chain, None).expect("the record's chain");
    assert_eq!(machine.log().head(), p0_id, "the record's p0");
    assert_eq!(machine.log().head_epoch(), p0_epoch);
    assert_eq!(
        machine.log().last_reroot(),
        machine.log().network_id(),
        "the signer's last re-root is entry 0"
    );
    assert_eq!(machine.log().last_reroot_epoch(), 0);
    let hub = machine.log().state().hubs[0].peer_id;
    let mut signer = Signer::start(machine, Some(Records::default()), 1000);
    assert_eq!(signer.hub_answers(&P, hub, p0_id, &[]), [Event::CaughtUp]);
    (signer, world.get("network_id").array(), p0_id, p0_epoch)
}

/// A two-token re-root (tokA and tokB, by key record) on `prev` whose state is `state`,
/// naming `base_epoch`: as it is submitted, with no co-signature.
fn reroot(
    network: [u8; 32],
    prev: [u8; 32],
    epoch: u64,
    state: &State,
    base_epoch: u64,
) -> Vec<u8> {
    let change = Change::Reroot {
        lower: false,
        time: 1000,
        base_epoch,
        vetoes: Vec::new(),
        state: Box::new(state.clone()),
    };
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: network,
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

/// CN93, the signer's side: a re-root at `p0` naming `base_epoch` 5, while the signer's
/// last re-root is entry 0, is not co-signed: `SUBMIT_RESULT` 3, the record's
/// `signer_code`. Nothing is saved for the position.
#[test]
fn cn93_a_reroot_naming_a_base_epoch_that_is_not_the_signers_is_refused() {
    let row = record()
        .get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == "CN93-CN52")
        .expect("the row")
        .clone();
    let (mut signer, network, p0, p0_epoch) = signer_at_p0();
    let state = signer.machine().log().state().clone();
    let key = judge::hybrid(0x24);
    let false_base = reroot(network, p0, p0_epoch + 1, &state, 5);
    let before = signer.records().clone();
    let answer = signer.submit(&P, &key, &mut Zeros, &false_base, Via::Network);
    assert_eq!(answer.code, Code::BadChange);
    assert_eq!(
        u64::from(answer.code as u8),
        row.get("signer_code").number(),
        "the record's signer_code"
    );
    assert!(answer.entry.is_none(), "nothing is co-signed");
    assert_eq!(
        signer.records(),
        &before,
        "nothing is saved for the position"
    );
    assert_eq!(signer.machine().log().head(), p0, "its head has not moved");
}

/// The same re-root naming `base_epoch` 0, which is the epoch of the signer's last
/// re-root (it has none): co-signed. So the refusal above is for the 5 and nothing else
/// about the entry. And a second re-root on it: its `base_epoch` must be the first's
/// epoch, and 0 is now refused.
#[test]
fn a_reroot_naming_the_signers_own_last_reroot_is_co_signed() {
    let (mut signer, network, p0, p0_epoch) = signer_at_p0();
    let state = signer.machine().log().state().clone();
    let key = judge::hybrid(0x24);
    let first = reroot(network, p0, p0_epoch + 1, &state, 0);
    let answer = signer.submit(&P, &key, &mut Zeros, &first, Via::Network);
    assert_eq!(answer.code, Code::Accepted, "base_epoch 0 with no re-root");
    let cosigned = answer.entry.expect("the co-signed entry");
    let r1 = SignedEntry::decode(&cosigned)
        .expect("an entry")
        .body
        .entry_id(&P);
    assert_eq!(
        signer.machine().log().head(),
        r1,
        "the signer applies what it co-signs"
    );
    assert_eq!(signer.machine().log().last_reroot_epoch(), p0_epoch + 1);
    // On its own re-root: 0 is no longer the epoch of its last re-root.
    let stale = reroot(network, r1, p0_epoch + 2, &state, 0);
    let answer = signer.submit(&P, &key, &mut Zeros, &stale, Via::Network);
    assert_eq!(
        answer.code,
        Code::BadChange,
        "base_epoch 0 after a re-root at 3"
    );
    let right = reroot(network, r1, p0_epoch + 2, &state, p0_epoch + 1);
    let answer = signer.submit(&P, &key, &mut Zeros, &right, Via::Network);
    assert_eq!(
        answer.code,
        Code::Accepted,
        "base_epoch 3 after a re-root at 3"
    );
}
