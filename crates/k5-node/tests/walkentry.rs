//! The reference's record of an entry above the head whose `prev` is not held (control
//! §4.1 step 3 and §8.2, draft 141; row CN200; `node-walk-at-the-entry`), replayed on a
//! real node.
//!
//! The record is of names, not bytes: a member M, Synced at E4, with a session with a
//! hub H and with a member Q; H holds E5 and E6. One real node is M (member `alpha`);
//! the test is H and Q, and gives M every frame the record has them send it, in the
//! record's order: an `ENTRY` of the entry named, a `HEAD` that names it, a
//! `GET_ENTRIES` for the entries above the head named.
//!
//! **Compared:** every `ENTRY`, `HEAD` and `GET_ENTRIES` M sends, in order, against the
//! record's frames from M: to whom, which frame, and the entry it is of (an `ENTRY`'s
//! own bytes; the head a `HEAD` names; for a `GET_ENTRIES` by name the entry wanted, and
//! for one by position the head it asks above); and M's head at the end.
//!
//! **Not compared:** the instants (the record's frames are 1 ms on their way; the node
//! answers in the step it is given a frame), and what Q and H do with what M sends
//! them, which is theirs.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use judge::{CoSigner, Token, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5control::frames::Frame;
use k5control::state::State;
use k5node::{PeerId, Role};
use k5roster::log::tokens_needed;
use sim::setup::{disk, member, world};
use sim::{Host, P};

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;
const H1000: &str = "HB h1000 s1 1000 0 on";

/// An ordinary entry on a parent: the lease of one role set to `seconds`. Its bytes, its
/// id and the state after it.
fn on(
    network: [u8; 32],
    parent: &State,
    prev: [u8; 32],
    epoch: u64,
    seconds: u32,
) -> (Vec<u8>, [u8; 32], State) {
    let mut leases = parent.leases;
    leases[3] = seconds;
    let change = Change::SetLeases(leases);
    let after = apply(&P, parent, &change).expect("the change applies");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: network,
        epoch: epoch + 1,
        prev,
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let id = body.entry_id(&P);
    let tokens = [Token::A, Token::B];
    let need = tokens_needed(parent, &change);
    let signed = signed_entry(parent, body, &tokens[..need], None, CoSigner::Active);
    (signed.encode(), id, after)
}

/// The record's entries by name: the id, the epoch, and the bytes of one M can be given.
type Named<'a> = BTreeMap<&'a str, ([u8; 32], u64, Option<&'a Vec<u8>>)>;

/// One case of the record.
fn replay(case: &str) {
    let file = json::vector("node/node-walk-at-the-entry");
    let case_json = file.get("cases").get(case);
    let tag = format!("CN200 {case}");
    let frames: Vec<Vec<String>> = case_json
        .get("frames (t, from, to, what, entry, fate)")
        .list()
        .iter()
        .map(|row| {
            row.list()
                .iter()
                .map(|cell| cell.text().to_string())
                .collect()
        })
        .collect();

    // The world: E4 is its head; E5 and E6 are two ordinary entries above it.
    let kc = world(&["HUBS 2", H1000]);
    let network = kc.world.chain[0].body.entry_id(&P);
    let last = kc.world.chain.last().expect("a chain");
    let (e4, epoch4) = (last.body.entry_id(&P), last.body.epoch);
    let (e5, e5_id, after5) = on(network, &kc.world.state, e4, epoch4, 4_000);
    let (e6, e6_id, _) = on(network, &after5, e5_id, epoch4 + 1, 5_000);
    let entries: Named = [
        ("E4", (e4, epoch4, None)),
        ("E5", (e5_id, epoch4 + 1, Some(&e5))),
        ("E6", (e6_id, epoch4 + 2, Some(&e6))),
    ]
    .into_iter()
    .collect();
    let ids: BTreeMap<&str, PeerId> = [
        ("M", member(&kc, "alpha")),
        ("H", kc.hubs["ha"]),
        ("Q", member(&kc, "bravo")),
    ]
    .into_iter()
    .collect();
    let sessions: BTreeMap<&str, u32> = [("H", 1), ("Q", 2)].into_iter().collect();

    let mut m = Host::new(Role::Member, ids["M"], disk(&kc, Some((1_000, 1_000))));
    m.device_seed = Some([0x26; 32]);
    m.start();
    assert!(m.ready.is_some(), "{tag}: {:?}", m.alarms);
    m.session_up(ids["H"], sessions["H"]);
    m.session_up(ids["Q"], sessions["Q"]);
    assert_eq!(
        m.node.machine().expect("running").log().head(),
        e4,
        "{tag}: M is at E4"
    );
    m.sent.clear();
    m.trace.clear();

    // Every frame the record has H or Q send M, in its order.
    let reroot = m.node.machine().expect("running").log().last_reroot();
    for row in frames.iter().filter(|row| row[2] == "M") {
        let (from, what, entry) = (row[1].as_str(), row[3].as_str(), row[4].as_str());
        let (id, entry_epoch, bytes) = entries[entry];
        let (ctype, body) = match what {
            "ENTRY" => (
                ENTRY,
                Frame::Entry(bytes.expect("an entry M can be given").clone())
                    .encode()
                    .1,
            ),
            "HEAD" => (
                HEAD,
                Frame::Head {
                    epoch: entry_epoch,
                    head: id,
                    reroot,
                    est: 0,
                    top: 0,
                    frozen: false,
                }
                .encode()
                .1,
            ),
            "GET_ENTRIES" => (
                GET_ENTRIES,
                Frame::GetEntries {
                    from_epoch: entry_epoch + 1,
                    count: 64,
                    want: [0; 32],
                }
                .encode()
                .1,
            ),
            other => panic!("{tag}: a frame to M this replay does not know: {other}"),
        };
        m.frame(ids[from], sessions[from], ctype, &body);
    }

    // What M sent, against the record's frames from M.
    let name_of_peer = |id: &PeerId| -> String {
        ids.iter()
            .find(|(_, v)| *v == id)
            .map(|(name, _)| name.to_string())
            .unwrap_or_else(|| panic!("{tag}: M sent to a machine the record does not have"))
    };
    let name_of_entry = |id: &[u8; 32]| -> String {
        entries
            .iter()
            .find(|(_, v)| &v.0 == id)
            .map(|(name, _)| name.to_string())
            .unwrap_or_else(|| panic!("{tag}: an entry the record does not have"))
    };
    let name_of_epoch = |epoch: u64| -> String {
        entries
            .iter()
            .find(|(_, v)| v.1 == epoch)
            .map(|(name, _)| name.to_string())
            .unwrap_or_else(|| panic!("{tag}: an epoch the record does not have"))
    };
    let sent: Vec<(String, String, String)> = m
        .sent
        .iter()
        .filter(|(_, ctype, _)| matches!(*ctype, ENTRY | HEAD | GET_ENTRIES))
        .map(|(to, ctype, body)| {
            let (what, entry) = match Frame::decode(*ctype, body) {
                Ok(Frame::Entry(bytes)) => {
                    let entry = entries
                        .iter()
                        .find(|(_, v)| v.2 == Some(&bytes))
                        .map(|(name, _)| name.to_string())
                        .unwrap_or_else(|| panic!("{tag}: an ENTRY of no entry of the record"));
                    ("ENTRY".to_string(), entry)
                }
                Ok(Frame::Head { head, .. }) => ("HEAD".to_string(), name_of_entry(&head)),
                Ok(Frame::GetEntries {
                    from_epoch, want, ..
                }) => {
                    if want == [0; 32] {
                        // By position: the entries above the head it names.
                        ("GET_ENTRIES".to_string(), name_of_epoch(from_epoch - 1))
                    } else {
                        ("GET_ENTRIES by name".to_string(), name_of_entry(&want))
                    }
                }
                other => panic!("{tag}: a frame this replay cannot read: {other:?}"),
            };
            (name_of_peer(to), what, entry)
        })
        .collect();
    let want: Vec<(String, String, String)> = frames
        .iter()
        .filter(|row| row[1] == "M")
        .map(|row| (row[2].clone(), row[3].clone(), row[4].clone()))
        .collect();
    assert!(!want.is_empty(), "{tag}: the record has M send");
    assert_eq!(sent, want, "{tag}: M's frames, in order: {:?}", m.trace);

    // M's head at the end.
    let at_the_end = case_json.get("heads at the end").get("M").text();
    assert_eq!(
        name_of_entry(&m.node.machine().expect("running").log().head()),
        at_the_end,
        "{tag}: M's head at the end"
    );
}

#[test]
fn cn200_a_on_the_references_record() {
    replay("(a) the ENTRY of E6 alone");
}

#[test]
fn cn200_b_on_the_references_record() {
    replay("(b) the ENTRY of E6, then H's HEAD");
}

#[test]
fn the_record_has_these_two_cases() {
    let file = json::vector("node/node-walk-at-the-entry");
    let Json::Object(cases) = file.get("cases") else {
        panic!("the cases are an object");
    };
    let names: Vec<&str> = cases.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "(a) the ENTRY of E6 alone",
            "(b) the ENTRY of E6, then H's HEAD",
        ]
    );
}
