//! Control §4.1, "entries fetched in a walk are held in memory only ... So a peer that
//! invents chains costs a bounded amount and stores nothing", at the node: an entry it
//! keeps in a walk back, whose parent it does not hold, is not among what it saves, and
//! the node writes nothing for it. (Until this was held, the node wrote its whole state
//! again, unchanged, once for each such entry.) An entry kept beside the chain that is
//! judged is saved, as before.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::{CoSigner, Token, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change, SignedEntry};
use k5control::frames::Frame;
use k5control::state::State;
use k5node::{FileId, PeerId, Role};
use k5roster::log::tokens_needed;
use sim::setup::{disk, member, world};
use sim::{Host, P};

const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;
const H1000: &str = "HB h1000 s1 1000 0 on";

/// An entry with `change` on a parent: its state, its id and its epoch.
fn on(network: [u8; 32], parent: &State, prev: [u8; 32], epoch: u64, change: &Change) -> Vec<u8> {
    let after = apply(&P, parent, change).expect("the change applies");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: network,
        epoch: epoch + 1,
        prev,
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let tokens = [Token::A, Token::B];
    let need = tokens_needed(parent, change);
    signed_entry(parent, body, &tokens[..need], None, CoSigner::Active).encode()
}

fn id_of(bytes: &[u8]) -> [u8; 32] {
    SignedEntry::decode(bytes)
        .expect("an entry")
        .body
        .entry_id(&P)
}

/// The member `alpha`, started from the world's log, with a session with hub `ha`.
fn alpha(disk_of: std::collections::BTreeMap<FileId, Vec<u8>>, me: PeerId, hub: PeerId) -> Host {
    let mut host = Host::new(Role::Member, me, disk_of);
    host.device_seed = Some([0x26; 32]);
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host.session_up(hub, 1);
    host.sent.clear();
    host.trace.clear();
    host
}

fn give(host: &mut Host, from: PeerId, session: u32, bytes: &[u8]) {
    host.sent.clear();
    host.trace.clear();
    host.frame(
        from,
        session,
        ENTRY,
        &Frame::Entry(bytes.to_vec()).encode().1,
    );
}

fn state_writes(host: &Host) -> usize {
    host.trace
        .iter()
        .filter(|t| t.starts_with("Write {") && t.contains(", state,"))
        .count()
}

fn head(host: &Host) -> [u8; 32] {
    host.node.machine().expect("running").log().head()
}

/// The head is E4. E5 and E6 are two entries above it, and E6 is given first.
#[test]
fn an_entry_kept_in_a_walk_back_makes_no_write_and_is_gone_after_a_restart() {
    let kc = world(&["HUBS 2", H1000]);
    let (ha, m) = (kc.hubs["ha"], member(&kc, "alpha"));
    let network = kc.world.chain[0].body.entry_id(&P);
    let last = kc.world.chain.last().expect("a chain");
    let (e4, epoch) = (last.body.entry_id(&P), last.body.epoch);
    let state = kc.world.state.clone();
    let first = Change::Remove(member(&kc, "charlie"));
    let e5 = on(network, &state, e4, epoch, &first);
    let after = apply(&P, &state, &first).expect("it applies");
    let e6 = on(
        network,
        &after,
        id_of(&e5),
        epoch + 1,
        &Change::Remove(member(&kc, "bravo")),
    );

    let mut host = alpha(disk(&kc, Some((1_000, 1_000))), m, ha);
    let saved = host.files[&FileId::State].clone();
    give(&mut host, ha, 1, &e6);
    // Kept, and its parent asked for by name, once; nothing applied.
    assert_eq!(head(&host), e4, "E6 does not extend its head");
    let asks: Vec<[u8; 32]> = host
        .sent
        .iter()
        .filter(|(to, ctype, _)| *to == ha && *ctype == GET_ENTRIES)
        .map(|(_, _, body)| match Frame::decode(GET_ENTRIES, body) {
            Ok(Frame::GetEntries { want, .. }) => want,
            other => panic!("not a GET_ENTRIES: {other:?}"),
        })
        .collect();
    assert_eq!(asks, [id_of(&e5)], "its parent, by name, once");
    // Nothing is written for it, and what is on the disk is as it was.
    assert_eq!(state_writes(&host), 0, "{:?}", host.trace);
    assert_eq!(host.files[&FileId::State], saved, "the saved state");
    // A restart loses it: given E5 now, the machine applies E5 and stops there.
    host.crash();
    host.session_up(ha, 2);
    give(&mut host, ha, 2, &e5);
    assert_eq!(head(&host), id_of(&e5), "the kept E6 was in memory only");
    assert_eq!(state_writes(&host), 1, "an applied entry is saved");

    // Without the restart the kept entry is applied when its parent comes, and that
    // step saves both.
    let mut host = alpha(disk(&kc, Some((1_000, 1_000))), m, ha);
    give(&mut host, ha, 1, &e6);
    assert_eq!(state_writes(&host), 0, "{:?}", host.trace);
    give(&mut host, ha, 1, &e5);
    assert_eq!(head(&host), id_of(&e6), "E5, and then the E6 it kept");
    assert_eq!(state_writes(&host), 1, "{:?}", host.trace);
    host.crash();
    assert_eq!(head(&host), id_of(&e6), "both were on the disk");
}

/// A judged entry kept beside the chain is saved, as before: a machine frozen by two
/// bodies on one parent is given an entry on the other branch.
#[test]
fn a_judged_entry_kept_beside_the_chain_is_written_and_survives_a_restart() {
    let kc = world(&["HUBS 2", H1000]);
    let (ha, m) = (kc.hubs["ha"], member(&kc, "alpha"));
    let network = kc.world.chain[0].body.entry_id(&P);
    let last = kc.world.chain.last().expect("a chain");
    let (e4, epoch) = (last.body.entry_id(&P), last.body.epoch);
    let state = kc.world.state.clone();
    let (one, other) = (
        Change::Remove(member(&kc, "charlie")),
        Change::Remove(member(&kc, "bravo")),
    );
    let e5a = on(network, &state, e4, epoch, &one);
    let e5b = on(network, &state, e4, epoch, &other);
    let after_b = apply(&P, &state, &other).expect("it applies");
    let e6b = on(network, &after_b, id_of(&e5b), epoch + 1, &one);

    let mut host = alpha(disk(&kc, Some((1_000, 1_000))), m, ha);
    give(&mut host, ha, 1, &e5a);
    assert_eq!(head(&host), id_of(&e5a));
    give(&mut host, ha, 1, &e5b);
    assert!(
        host.node
            .machine()
            .expect("running")
            .log()
            .frozen()
            .is_some(),
        "two co-signed bodies on one parent: frozen"
    );
    // On the other branch, its parent held beside the chain: judged, kept, and saved.
    give(&mut host, ha, 1, &e6b);
    assert_eq!(head(&host), id_of(&e5a), "frozen, it applies nothing");
    assert!(
        host.node
            .machine()
            .expect("running")
            .log()
            .holds(&id_of(&e6b)),
        "kept"
    );
    assert_eq!(state_writes(&host), 1, "{:?}", host.trace);
    host.crash();
    assert!(
        host.node
            .machine()
            .expect("running")
            .log()
            .holds(&id_of(&e6b)),
        "a judged kept entry is on the disk"
    );
}
