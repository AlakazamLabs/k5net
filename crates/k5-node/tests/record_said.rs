//! What the node tells the daemon of a peer whose record changes while its answer
//! stands (control §3.4: "Every other machine uses the new record from the moment it
//! accepts the entry"). An `Admit` carries the peer's record, and it is the only thing
//! that does: K5P learns a peer's static keys, and the data loop a hub's addresses,
//! from it. So an entry that changes a record and nothing else must say `Admit` again.
//!
//! One real node, member `bravo`, with the test world's chain. The test gives it
//! entries as from a file.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::{CoSigner, Token, hybrid, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change, SignedEntry};
use k5control::file::Message;
use k5control::state::State;
use k5node::{Input, PeerId, Role};
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const ENTRY: u8 = 0x12;

fn hex8(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// How many `Admit`s the node has said of `peer`.
fn admits_of(host: &Host, peer: &PeerId) -> usize {
    let start = format!("Admit {{ peer: {}", hex8(peer));
    host.trace.iter().filter(|t| t.starts_with(&start)).count()
}

/// The next entry on `chain`, of `change`.
fn next(chain: &[SignedEntry], state: &State, change: &Change) -> (Body, State) {
    let after = apply(&P, state, change).expect("the change applies");
    let last = chain.last().expect("a chain");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: chain[0].body.entry_id(&P),
        epoch: last.body.epoch + 1,
        prev: last.body.entry_id(&P),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    (body, after)
}

fn give(host: &mut Host, id: u64, entry: &SignedEntry) {
    let messages = [Message {
        ctype: ENTRY,
        body: entry.encode(),
    }];
    host.give(Input::Imported {
        id,
        messages: &messages,
    });
    assert_eq!(
        host.node.machine().expect("a running node").log().head(),
        entry.body.entry_id(&P),
        "the entry is applied"
    );
}

/// alpha rotates its static keys (a binding, `0x03`). bravo's answer for alpha does not
/// change; its record does. bravo's node says `Admit` of alpha again, once, with the new
/// keys. An entry that changes nothing of alpha says nothing of it.
#[test]
fn a_peers_binding_is_said_again_with_its_new_keys() {
    let kc = world(&["HUBS 1"]);
    let (alpha, bravo) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut b = started(Role::Member, bravo, disk(&kc, Some((1_000, 1_000))));
    let before = b
        .records
        .get(&alpha)
        .expect("alpha is said at the start")
        .clone();
    let (answer, said) = (b.admits[&alpha], admits_of(&b, &alpha));
    assert_eq!(said, 1, "once, at the start");

    let (s, ek_s) = kc.world.key("kd");
    let state = kc.world.state.clone();
    let record = state
        .members
        .iter()
        .find(|m| m.peer_id == alpha)
        .expect("alpha's record");
    let change = Change::Binding {
        peer_id: alpha,
        counter: record.counter + 1,
        s,
        ek_s: ek_s.clone(),
        suites: record.suites,
    };
    let (body, after) = next(&kc.world.chain, &state, &change);
    // Signed by alpha's device key, with no token, and co-signed.
    let binding = signed_entry(&state, body, &[], Some(&hybrid(0x26)), CoSigner::Active);
    give(&mut b, 2, &binding);

    let now = b.records.get(&alpha).expect("alpha is still said");
    assert_ne!(now.static_key, before.static_key, "another static key");
    assert_eq!(now.static_key, s, "alpha's new S");
    assert_eq!(&now.kem_key[..], &ek_s[..], "alpha's new ekS");
    assert_eq!(b.admits[&alpha], answer, "the answer is what it was");
    assert_eq!(admits_of(&b, &alpha), 2, "said once more, and once only");

    // An entry that changes nothing of alpha's record: nothing is said of alpha.
    let mut chain = kc.world.chain.clone();
    chain.push(binding);
    let mut leases = after.leases;
    leases[3] = leases[3].saturating_add(1);
    let (body, _) = next(&chain, &after, &Change::SetLeases(leases));
    let other = signed_entry(&after, body, &[Token::A, Token::B], None, CoSigner::Active);
    give(&mut b, 3, &other);
    assert_eq!(admits_of(&b, &alpha), 2, "nothing more of alpha");
}

/// A hub's record changes (`0x05`: another port). The answer for the hub stands; the
/// `Admit` is said again with the new address.
#[test]
fn a_hubs_changed_address_is_said_again() {
    let kc = world(&["HUBS 1"]);
    let (hub, bravo) = (kc.hubs["ha"], member(&kc, "bravo"));
    let mut b = started(Role::Member, bravo, disk(&kc, Some((1_000, 1_000))));
    let before = b
        .records
        .get(&hub)
        .expect("the hub is said at the start")
        .clone();
    let said = admits_of(&b, &hub);
    let state = kc.world.state.clone();
    let mut record = state
        .hubs
        .iter()
        .find(|h| h.peer_id == hub)
        .expect("the hub's record")
        .clone();
    record.port4 = record.port4.wrapping_add(1);
    let port = record.port4;
    let (body, _) = next(&kc.world.chain, &state, &Change::SetHub(Box::new(record)));
    let entry = signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active);
    give(&mut b, 2, &entry);
    let now = b.records.get(&hub).expect("the hub is still said");
    assert_eq!(
        now.hub_addr.expect("a hub's addresses").port4,
        port,
        "the new port"
    );
    assert_ne!(now.hub_addr, before.hub_addr);
    assert_eq!(admits_of(&b, &hub), said + 1, "said once more");
}
