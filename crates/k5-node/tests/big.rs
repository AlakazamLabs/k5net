//! Slice 2c: large entries on the wire (control §8.1, "Large entries"), on the
//! reference's own large re-root (`ref/tier1/cv11.json`, the object `big4`: 221,017
//! bytes, seven parts, on e1 of the reference's chain).
//!
//! No node-level record of the reference stands behind these: each case is this
//! crate's own reading of the spec, on the reference's bytes.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use k5control::entry::SignedEntry;
use k5control::file;
use k5control::frames::Frame;
use k5control::state::State;
use k5node::files;
use k5node::{Answer, Command, ExportKind, FileId, Input, PeerId, Role};
use k5roster::fetch::PART;
use k5roster::reroot::{Did, Machine};
use sim::{Host, P};

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const ENTRY_BIG: u8 = 0x26;
const PARTS: u8 = 0x27;

fn object<'a>(file: &'a Json, name: &str) -> &'a Json {
    file.get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == name)
        .unwrap_or_else(|| panic!("no object {name}"))
}

/// The reference's e0 and e1, its large re-root on e1, and two disks: one of a machine
/// at e1, one of a machine that has applied the re-root.
struct World {
    big: Vec<u8>,
    id: [u8; 32],
    before: BTreeMap<FileId, Vec<u8>>,
    after: BTreeMap<FileId, Vec<u8>>,
    /// A hub of the state after the re-root, and a member that is in both states: one
    /// of role 1, which the state's rule ("role 1 to any") connects with every member
    /// but the signer's machine.
    hub: PeerId,
    member: PeerId,
    /// Two other members, for the peers of these tests: a node takes a session only
    /// with a peer it admits (policy §2). `a` is in both states, so a hub of the state
    /// after admits it too; `b` is a member of the state before.
    a: PeerId,
    b: PeerId,
}

fn world() -> World {
    let (cv1, cv2, cv11) = (
        json::vector("tier1/cv1"),
        json::vector("tier1/cv2"),
        json::vector("tier1/cv11"),
    );
    let chain: Vec<SignedEntry> = [object(&cv1, "e0"), object(&cv2, "e1")]
        .iter()
        .map(|o| SignedEntry::decode(&o.get("signed_entry").bytes()).expect("an entry"))
        .collect();
    let at_e1 = State::decode(&P, &object(&cv2, "e1").get("state").bytes()).expect("a state");
    let big4 = object(&cv11, "big4");
    let (big, id) = (
        big4.get("signed_entry").bytes(),
        big4.get("entry_id").array(),
    );
    assert_eq!(big.len(), 221_017);
    let mut machine = Machine::start(&P, chain, None).expect("the reference's chain replays");
    let mut before = BTreeMap::new();
    before.insert(FileId::State, files::state(&P, &machine.saved()));
    assert_eq!(machine.give(&P, &big)[0], Did::Apply(id));
    let mut after = BTreeMap::new();
    after.insert(FileId::State, files::state(&P, &machine.saved()));
    let now = machine.log().state();
    let hub = now.hubs[0].peer_id;
    let in_both = |id: &PeerId| {
        now.members.iter().any(|m| &m.peer_id == id) && !now.hubs.iter().any(|h| &h.peer_id == id)
    };
    let member = at_e1
        .members
        .iter()
        .find(|m| m.role == 1 && in_both(&m.peer_id))
        .expect("a member of role 1 in both states")
        .peer_id;
    let others: Vec<PeerId> = at_e1
        .members
        .iter()
        .filter(|m| m.role != 5 && m.peer_id != member)
        .map(|m| m.peer_id)
        .collect();
    let a = *others
        .iter()
        .find(|id| in_both(id))
        .expect("another member of both states");
    let b = *others
        .iter()
        .find(|id| **id != a)
        .expect("a third member of the state before");
    World {
        big,
        id,
        before,
        after,
        hub,
        member,
        a,
        b,
    }
}

fn started(role: Role, me: PeerId, disk: &BTreeMap<FileId, Vec<u8>>) -> Host {
    let mut host = Host::new(role, me, disk.clone());
    host.start();
    host
}

fn head_of(host: &Host) -> [u8; 32] {
    host.node.machine().expect("a running node").log().head()
}

fn announce(w: &World) -> Vec<u8> {
    Frame::EntryBig {
        entry_id: w.id,
        length: w.big.len() as u32,
    }
    .encode()
    .1
}

/// The part of the large entry at `offset`, as its holder would send it.
fn part(w: &World, offset: u32) -> Vec<u8> {
    let to = (offset as usize + PART as usize).min(w.big.len());
    Frame::EntryPart {
        entry_id: w.id,
        offset,
        data: w.big[offset as usize..to].to_vec(),
    }
    .encode()
    .1
}

/// The `GET_PART` asks in what the host has sent, and whom each went to; the list is
/// taken.
fn asks(host: &mut Host) -> Vec<(PeerId, u32)> {
    let sent = std::mem::take(&mut host.sent);
    sent.iter()
        .filter(|(_, ctype, _)| *ctype == PARTS)
        .map(
            |(peer, _, body)| match Frame::decode(PARTS, body).expect("a 0x27 frame") {
                Frame::GetPart { offset, .. } => (*peer, offset),
                other => panic!("{other:?}"),
            },
        )
        .collect()
}

/// A member at e1 with a session with each of `peers`, nothing sent yet.
fn member_with(w: &World, peers: &[PeerId]) -> Host {
    let mut host = started(Role::Member, w.member, &w.before);
    for peer in peers {
        host.session_up_at(*peer, 1, 0);
    }
    host.sent.clear();
    host
}

/// Serves parts from `peer` from `offset` on, as long as the member asks that peer for
/// the next one; returns the offset it asked for last (of anyone), if any.
fn serve(w: &World, host: &mut Host, peer: PeerId, mut offset: u32) -> Option<(PeerId, u32)> {
    loop {
        host.frame(peer, 1, PARTS, &part(w, offset));
        match asks(host)[..] {
            [] => return None,
            [(to, next)] if to == peer => offset = next,
            [other] => return Some(other),
            ref many => panic!("one ask outstanding at a time: {many:?}"),
        }
    }
}

#[test]
fn a_large_re_root_is_fetched_from_a_hub_in_seven_parts_and_applied() {
    let w = world();
    let mut hub = started(Role::Hub, w.hub, &w.after);
    let mut member = started(Role::Member, w.member, &w.before);
    let hub_epoch = hub.node.machine().expect("running").log().head_epoch();
    hub.session_up_at(w.member, 1, 0);
    member.session_up_at(w.hub, 1, hub_epoch);
    // Frames are carried between the two until neither has one to send.
    let mut carried: Vec<(bool, u8, Vec<u8>)> = Vec::new();
    for _ in 0..1_000 {
        let from_hub = std::mem::take(&mut hub.sent);
        let from_member = std::mem::take(&mut member.sent);
        if from_hub.is_empty() && from_member.is_empty() {
            break;
        }
        for (to, ctype, body) in from_hub {
            assert_eq!(to, w.member);
            carried.push((true, ctype, body.clone()));
            member.frame(w.hub, 1, ctype, &body);
        }
        for (to, ctype, body) in from_member {
            assert_eq!(to, w.hub);
            carried.push((false, ctype, body.clone()));
            hub.frame(w.member, 1, ctype, &body);
        }
    }
    // The hub answered the member's GET_ENTRIES with ENTRY_BIG in the ENTRY's place.
    let announced: Vec<&Vec<u8>> = carried
        .iter()
        .filter(|(from_hub, ctype, _)| *from_hub && *ctype == ENTRY_BIG)
        .map(|(_, _, body)| body)
        .collect();
    // (Once for the GET_ENTRIES by position, and once more by name: the hub's HEAD
    // names it as its last re-root, which the member asks for, §8.1.)
    assert!(!announced.is_empty());
    assert!(announced.iter().all(|body| **body == announce(&w)));
    assert!(
        carried
            .iter()
            .any(|(from_hub, ctype, _)| !from_hub && *ctype == GET_ENTRIES)
    );
    // Seven asks, in order, each answered before the next went out.
    let mut offsets = Vec::new();
    let mut outstanding = false;
    for (from_hub, ctype, body) in &carried {
        if *ctype != PARTS {
            continue;
        }
        match Frame::decode(PARTS, body).expect("a 0x27 frame") {
            Frame::GetPart { entry_id, offset } => {
                assert!(!from_hub && !outstanding && entry_id == w.id);
                outstanding = true;
                offsets.push(offset);
            }
            Frame::EntryPart { offset, data, .. } => {
                assert!(*from_hub && outstanding);
                assert_eq!(Some(&offset), offsets.last());
                let whole = offset as usize + data.len() == w.big.len();
                assert!(data.len() == PART as usize || whole);
                outstanding = false;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(offsets, (0..7).map(|n| n * PART).collect::<Vec<u32>>());
    // The joined bytes hashed to the id, were treated as an ENTRY, and the file is gone.
    assert_eq!(head_of(&member), w.id);
    assert_eq!(head_of(&member), head_of(&hub));
    assert!(!member.files.contains_key(&FileId::Fetch(w.id)));
    let counts = member.node.counts();
    assert_eq!(
        (counts.parts_asked, counts.parts_taken, counts.fetches_done),
        (7, 7, 1)
    );
    assert_eq!((counts.part_misses, counts.fetch_bars), (0, 0));
    assert_eq!(hub.node.counts().parts_given, 7);
    // Synced again, by the re-root's own row: no HEAD goes out for it (control §8.2,
    // draft 122; before that draft the member sent one HEAD to its session here).
    assert_eq!(member.node.behind_of(), None, "Synced by the re-root");
    let last_part = carried
        .iter()
        .rposition(|(_, ctype, _)| *ctype == PARTS)
        .expect("parts");
    assert!(
        carried[last_part..]
            .iter()
            .all(|(from_hub, ctype, _)| *from_hub || *ctype != HEAD),
        "no HEAD from the member after the re-root's last part"
    );
    // What it now holds it gives in its turn: ENTRY_BIG, and a part when asked.
    member.sent.clear();
    let (_, ask) = Frame::GetEntries {
        from_epoch: 0,
        count: 1,
        want: w.id,
    }
    .encode();
    member.frame(w.hub, 1, GET_ENTRIES, &ask);
    assert_eq!(member.sent, [(w.hub, ENTRY_BIG, announce(&w))]);
}

#[test]
fn an_announcer_that_stops_is_left_after_five_seconds_and_the_next_carries_on() {
    let w = world();
    let mut member = member_with(&w, &[w.a, w.b]);
    member.frame(w.a, 1, ENTRY_BIG, &announce(&w));
    assert_eq!(asks(&mut member), [(w.a, 0)]);
    // A second announcer of that id with that length: nothing more is asked.
    member.frame(w.b, 1, ENTRY_BIG, &announce(&w));
    assert_eq!(asks(&mut member), []);
    // Three parts from A, then nothing.
    for n in 0..3 {
        member.frame(w.a, 1, PARTS, &part(&w, n * PART));
        assert_eq!(asks(&mut member), [(w.a, (n + 1) * PART)]);
    }
    member.tick(4);
    assert_eq!(asks(&mut member), []);
    // Five seconds: the same offset from the next announcer; the parts it has are kept.
    member.tick(1);
    assert_eq!(asks(&mut member), [(w.b, 3 * PART)]);
    assert_eq!(member.files[&FileId::Fetch(w.id)].len(), 3 * PART as usize);
    // A's part, late: not the one asked for any more.
    member.frame(w.a, 1, PARTS, &part(&w, 3 * PART));
    assert_eq!(member.node.counts().parts_dropped, 1);
    assert_eq!(serve(&w, &mut member, w.b, 3 * PART), None);
    assert_eq!(head_of(&member), w.id);
    let counts = member.node.counts();
    assert_eq!((counts.parts_taken, counts.part_misses), (7, 1));
    assert_eq!((counts.fetch_bars, counts.fetches_done), (0, 1));
    assert!(!member.files.contains_key(&FileId::Fetch(w.id)));
}

#[test]
fn a_part_nobody_asked_for_is_not_taken_and_three_wrong_parts_bar_their_sender() {
    let w = world();
    let mut member = member_with(&w, &[w.a, w.b]);
    // Nothing large is ever taken unasked.
    member.frame(w.a, 1, PARTS, &part(&w, 0));
    assert_eq!(member.node.counts().parts_dropped, 1);
    assert!(!member.files.contains_key(&FileId::Fetch(w.id)));
    member.frame(w.a, 1, ENTRY_BIG, &announce(&w));
    member.frame(w.b, 1, ENTRY_BIG, &announce(&w));
    assert_eq!(asks(&mut member), [(w.a, 0)]);
    // From the peer that was not asked: dropped.
    member.frame(w.b, 1, PARTS, &part(&w, 0));
    assert_eq!(member.node.counts().parts_dropped, 2);
    // At another offset, twice, and one of the wrong length: three misses, and A is
    // asked for nothing large for 600 seconds. The fetch moves to B.
    member.frame(w.a, 1, PARTS, &part(&w, PART));
    member.frame(w.a, 1, PARTS, &part(&w, 2 * PART));
    assert_eq!(asks(&mut member), []);
    let (_, short) = Frame::EntryPart {
        entry_id: w.id,
        offset: 0,
        data: w.big[..100].to_vec(),
    }
    .encode();
    member.frame(w.a, 1, PARTS, &short);
    assert_eq!(asks(&mut member), [(w.b, 0)]);
    let counts = member.node.counts();
    assert_eq!((counts.part_misses, counts.fetch_bars), (3, 1));
    assert_eq!(counts.parts_taken, 0);
    assert!(member.alarms.iter().any(|a| a.contains("600 seconds")));
    assert_eq!(serve(&w, &mut member, w.b, 0), None);
    assert_eq!(head_of(&member), w.id);
    // A barred peer's announcement starts nothing (here of another, invented entry).
    let (_, invented) = Frame::EntryBig {
        entry_id: [7; 32],
        length: 300_000,
    }
    .encode();
    member.frame(w.a, 1, ENTRY_BIG, &invented);
    assert_eq!(asks(&mut member), []);
}

#[test]
fn bytes_that_do_not_hash_to_the_id_are_deleted_and_their_one_sender_barred() {
    let w = world();
    let mut flipped = World {
        big: w.big.clone(),
        before: w.before.clone(),
        after: w.after.clone(),
        ..w
    };
    // One byte of the body, in the third part.
    flipped.big[2 * PART as usize + 9] ^= 1;
    let mut member = member_with(&flipped, &[w.a]);
    let old = head_of(&member);
    member.frame(w.a, 1, ENTRY_BIG, &announce(&flipped));
    assert_eq!(asks(&mut member), [(w.a, 0)]);
    assert_eq!(serve(&flipped, &mut member, w.a, 0), None);
    assert_eq!(head_of(&member), old, "nothing was given to the machine");
    assert!(!member.files.contains_key(&FileId::Fetch(flipped.id)));
    let counts = member.node.counts();
    assert_eq!((counts.fetches_done, counts.fetches_deleted), (0, 1));
    assert_eq!((counts.parts_taken, counts.fetch_bars), (7, 1));
    // Barred: its next announcement of it is not followed.
    member.frame(w.a, 1, ENTRY_BIG, &announce(&flipped));
    assert_eq!(asks(&mut member), []);
}

#[test]
fn a_crash_in_the_middle_of_a_fetch_begins_it_again_from_nothing() {
    let w = world();
    let mut member = member_with(&w, &[w.a]);
    member.frame(w.a, 1, ENTRY_BIG, &announce(&w));
    for n in 0..3 {
        member.frame(w.a, 1, PARTS, &part(&w, n * PART));
    }
    assert_eq!(member.files[&FileId::Fetch(w.id)].len(), 3 * PART as usize);
    // The process dies. At start the daemon deletes every fetch file, and the node
    // remembers no fetch.
    member.crash();
    assert!(!member.files.contains_key(&FileId::Fetch(w.id)));
    member.session_up_at(w.a, 2, 0);
    member.sent.clear();
    member.frame(w.a, 2, PARTS, &part(&w, 3 * PART));
    assert_eq!(member.node.counts().parts_dropped, 1);
    assert_eq!(asks(&mut member), []);
    // Announced again, it is fetched from offset 0.
    member.frame(w.a, 2, ENTRY_BIG, &announce(&w));
    assert_eq!(asks(&mut member), [(w.a, 0)]);
    loop {
        let offset = member
            .files
            .get(&FileId::Fetch(w.id))
            .map_or(0, |f| f.len() as u32);
        member.frame(w.a, 2, PARTS, &part(&w, offset));
        if asks(&mut member).is_empty() {
            break;
        }
    }
    assert_eq!(head_of(&member), w.id);
}

#[test]
fn a_fetch_ends_when_its_only_announcer_goes_or_a_part_cannot_be_written() {
    let w = world();
    let mut member = member_with(&w, &[w.a, w.b]);
    member.frame(w.a, 1, ENTRY_BIG, &announce(&w));
    member.frame(w.a, 1, PARTS, &part(&w, 0));
    assert_eq!(asks(&mut member), [(w.a, 0), (w.a, PART)]);
    assert!(member.files.contains_key(&FileId::Fetch(w.id)));
    // Its last session ends: no announcer is left, and the fetch is given up.
    member.session_down(w.a, 1);
    assert!(!member.files.contains_key(&FileId::Fetch(w.id)));
    assert_eq!(member.node.counts().fetches_deleted, 1);
    member.frame(w.b, 1, PARTS, &part(&w, PART));
    assert_eq!(member.node.counts().parts_dropped, 1);
    // From B, and the disk refuses the second part: given up, B is not barred, and an
    // alarm says so.
    member.frame(w.b, 1, ENTRY_BIG, &announce(&w));
    assert_eq!(asks(&mut member), [(w.b, 0)]);
    member.frame(w.b, 1, PARTS, &part(&w, 0));
    member.fail.insert(FileId::Fetch(w.id));
    member.frame(w.b, 1, PARTS, &part(&w, PART));
    assert!(!member.files.contains_key(&FileId::Fetch(w.id)));
    assert!(
        member
            .alarms
            .iter()
            .any(|a| a.contains("could not be written"))
    );
    assert_eq!(member.node.counts().fetch_bars, 0);
    member.fail.clear();
    member.sent.clear();
    // Announced again, it is fetched again, whole.
    member.frame(w.b, 1, ENTRY_BIG, &announce(&w));
    assert_eq!(asks(&mut member), [(w.b, 0)]);
    assert_eq!(serve(&w, &mut member, w.b, 0), None);
    assert_eq!(head_of(&member), w.id);
}

#[test]
fn announcements_that_are_not_followed_and_asks_that_are_not_answered() {
    let w = world();
    // One it holds; one of 17 MB; one of an ENTRY's size: no GET_PART.
    let mut holder = started(Role::Hub, w.hub, &w.after);
    holder.session_up_at(w.a, 1, 0);
    holder.sent.clear();
    holder.frame(w.a, 1, ENTRY_BIG, &announce(&w));
    assert_eq!(asks(&mut holder), []);
    for length in [17_000_000u32, 196_608] {
        // The codec refuses to build these: the bytes are written here.
        let mut body = vec![9u8; 32];
        body.extend_from_slice(&length.to_le_bytes());
        let malformed = holder.node.counts().malformed;
        holder.frame(w.a, 1, ENTRY_BIG, &body);
        assert_eq!(holder.node.counts().malformed, malformed + 1);
        assert_eq!(asks(&mut holder), []);
    }
    // GET_PART: 32 parts a second per session. An ask over that is held, one a session,
    // the newest: of the other 8 here, 7 are dropped and counted, and the last is
    // answered when the next second begins (control §8.2, draft 87; CN160).
    let get = |offset: u32| {
        Frame::GetPart {
            entry_id: w.id,
            offset,
        }
        .encode()
        .1
    };
    for _ in 0..40 {
        holder.frame(w.a, 1, PARTS, &get(0));
    }
    assert_eq!(holder.sent.len(), 32);
    assert_eq!(holder.sent[0], (w.a, PARTS, part(&w, 0)));
    assert_eq!(holder.node.counts().parts_refused, 7);
    holder.sent.clear();
    holder.tick(1);
    let parts: Vec<_> = std::mem::take(&mut holder.sent)
        .into_iter()
        .filter(|(_, ctype, _)| *ctype == PARTS)
        .collect();
    assert_eq!(
        parts,
        [(w.a, PARTS, part(&w, 0))],
        "the kept ask, at the next second"
    );
    // The last part is the short one; an offset past the end, and an entry it does not
    // hold, are not answered.
    holder.frame(w.a, 1, PARTS, &get(6 * PART));
    assert_eq!(holder.sent, [(w.a, PARTS, part(&w, 6 * PART))]);
    assert_eq!(
        holder.sent[0].2.len(),
        1 + 32 + 4 + w.big.len() - 6 * PART as usize
    );
    holder.sent.clear();
    holder.frame(w.a, 1, PARTS, &get(7 * PART));
    let (_, unknown) = Frame::GetPart {
        entry_id: [7; 32],
        offset: 0,
    }
    .encode();
    holder.frame(w.a, 1, PARTS, &unknown);
    assert_eq!(holder.sent, []);
    // Seven dropped for a newer kept ask, an offset past the end, an entry it does not
    // hold.
    assert_eq!(holder.node.counts().parts_refused, 9);
}

#[test]
fn a_large_entry_is_exported_as_its_announcement_and_parts_and_imported_whole() {
    // Control §5.1: "a file of an entry too large for one frame holds its `ENTRY_BIG`
    // frame and its parts."
    let w = world();
    let mut holder = started(Role::Hub, w.hub, &w.after);
    holder.give(Input::Command {
        id: 5,
        cmd: Command::Export {
            kind: ExportKind::Entry,
            id: &w.id,
        },
    });
    let Answer::File { bytes, .. } = holder.answers[0].1.clone() else {
        panic!("a file: {:?}", holder.answers);
    };
    let messages = file::read(&bytes).expect("the file reads");
    let types: Vec<u8> = messages.iter().map(|m| m.ctype).collect();
    assert_eq!(
        types,
        [ENTRY_BIG, PARTS, PARTS, PARTS, PARTS, PARTS, PARTS, PARTS]
    );
    let mut member = started(Role::Member, w.member, &w.before);
    member.give(Input::Imported {
        id: 6,
        messages: &messages,
    });
    assert_eq!(member.answers, [(6, Answer::Done("1: applied".into()))]);
    assert_eq!(head_of(&member), w.id);
    // A file whose parts do not hash to the id: refused whole, nothing taken.
    let mut bad = messages.clone();
    let at = bad[3].body.len() - 1;
    bad[3].body[at] ^= 1;
    let mut other = started(Role::Member, w.member, &w.before);
    let before = head_of(&other);
    other.give(Input::Imported {
        id: 7,
        messages: &bad,
    });
    assert!(matches!(&other.answers[..], [(7, Answer::Refused(_))]));
    assert_eq!(head_of(&other), before);
}

// ---------------------------------------------------------------------------------
// Slice 6: a joiner whose log has an entry too large for one frame (control §9.2 step
// 7 with §8.1). The log is the reference's e0, e1 and its large re-root, and then the
// joiner's add entry, built here on the re-root's state with the harness's TEST keys.
// ---------------------------------------------------------------------------------

#[test]
fn a_joiner_fetches_a_large_entry_of_the_log_in_parts_and_joins() {
    use judge::{CoSigner, Token, signed_entry};
    use k5control::apply::apply;
    use k5control::entry::{Body, Change};
    use k5control::objects::{Invite, JoinKeys, JoinLine, normalize_code};
    use k5control::state::{Member, peer_id};
    use k5node::SessionKind;
    const ENTRY: u8 = 0x12;
    const J_NONCE: u8 = 0x21;
    const J_DONE: u8 = 0x23;
    let w = world();
    let (cv1, cv2, cv8) = (
        json::vector("tier1/cv1"),
        json::vector("tier1/cv2"),
        json::vector("tier1/cv8-invite"),
    );
    let small: Vec<Vec<u8>> = [object(&cv1, "e0"), object(&cv2, "e1")]
        .iter()
        .map(|o| o.get("signed_entry").bytes())
        .collect();
    let after = files::read_state(&P, &w.after[&FileId::State]).expect("the state after");
    let machine = Machine::restore(&P, &after, None).expect("it restores");
    let state = machine.log().state().clone();
    let network_id = machine.log().network_id();
    // The joiner: keys of its own (the large re-root's state already has the
    // reference's delta); the fields an invite fills are CV8's.
    // Seeds that are no one byte repeated: the large state's many members use those.
    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = 0xC0 ^ (i as u8).wrapping_mul(7);
    }
    let device = k5control::sig::HybridSecret::from_seed(&P, &seed).expect("a key pair");
    let mut dh = seed;
    dh[0] ^= 0x55;
    let mut kem = [0u8; 64];
    for (i, byte) in kem.iter_mut().enumerate() {
        *byte = 0x3D ^ (i as u8).wrapping_mul(11);
    }
    let (s, ek_s) = {
        use k5p_crypto::Provider;
        (P.dh_public(&dh), Box::new(P.kem_keygen(&kem).ek))
    };
    let invite = Invite::decode(&object(&cv8, "inv1").get("invite").bytes()).expect("an invite");
    let completed = Member {
        peer_id: peer_id(&P, device.public()),
        name: invite.name,
        role: invite.role,
        v4: invite.v4,
        v6: invite.v6,
        device: device.public().clone(),
        s,
        ek_s: ek_s.clone(),
        counter: 0,
        suites: 1,
    };
    let change = Change::AddMember(Box::new(completed.clone()));
    let added = apply(&P, &state, &change).expect("the member is added on the re-root's state");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id,
        epoch: machine.log().head_epoch() + 1,
        prev: w.id,
        change_type,
        change: bytes,
        state_hash: added.hash(&P),
    };
    let epoch = body.epoch;
    let add = signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active).encode();
    // The join, to the check code, with the hub as the test's script.
    let mut host = Host::new(Role::Member, completed.peer_id, BTreeMap::new());
    host.device_seed = Some(seed);
    host.start();
    host.node.own_record(device.public().clone(), s, ek_s, 1);
    host.node.seed(&[9; 32]);
    let hub_record = state.hubs[0].clone();
    let mut addr = [0u8; 16];
    addr[10..].copy_from_slice(&[0xff, 0xff, 198, 18, 0, 1]);
    let line = JoinLine {
        code: normalize_code("0123456789ABCDEFGHJK").expect("a code"),
        addr,
        port: 5000,
        hub_s: hub_record.s,
        network_id,
    };
    host.give(Input::Command {
        id: 1,
        cmd: Command::Join {
            line: &line.write(),
        },
    });
    assert!(
        matches!(&host.answers[0].1, Answer::Done(_)),
        "{:?}",
        host.answers
    );
    let keys = JoinKeys::derive(&P, &network_id, &line.code).expect("keys");
    let mut hub = [0u8; 16];
    hub[..8].copy_from_slice(&keys.invite_id);
    host.give(Input::SessionUp {
        peer: hub,
        session: 5,
        kind: SessionKind::Join,
        roster: (0, [0; 8]),
        join: None,
    });
    let nonce = Frame::JNonce {
        n_a: [0x2B; 32],
        head: w.id,
        name: invite.name,
        role: invite.role,
        v4: invite.v4,
        v6: invite.v6,
        hub: Change::SetHub(Box::new(hub_record)).encode().1,
    }
    .encode()
    .1;
    host.frame(hub, 5, J_NONCE, &nonce);
    host.frame(hub, 5, J_DONE, &Frame::JDone(epoch).encode().1);
    host.sent.clear();
    // The log: two entries in frames, the large one announced, and the add entry,
    // which comes while the large one is still being fetched and is not taken yet.
    for entry in &small {
        host.frame(hub, 5, ENTRY, &Frame::Entry(entry.clone()).encode().1);
    }
    host.frame(hub, 5, ENTRY_BIG, &announce(&w));
    host.frame(hub, 5, ENTRY, &Frame::Entry(add.clone()).encode().1);
    assert!(host.ready.is_none());
    // It asks for the parts, one after another, and is served each. (What it sent is
    // read and left in place here: `asks` would take the frames that follow too.)
    let mut parts = 0;
    loop {
        let asked: Vec<u32> = host
            .sent
            .iter()
            .filter(|(_, ctype, _)| *ctype == PARTS)
            .filter_map(|(_, _, body)| match Frame::decode(PARTS, body) {
                Ok(Frame::GetPart { offset, .. }) => Some(offset),
                _ => None,
            })
            .collect();
        let Some(offset) = asked.get(parts).copied() else {
            break;
        };
        host.frame(hub, 5, PARTS, &part(&w, offset));
        parts += 1;
        assert!(parts < 100, "the fetch does not end");
    }
    assert_eq!(
        parts,
        w.big.len().div_ceil(PART as usize),
        "every part, once"
    );
    // The joined bytes hashed to the id: it is the third entry, and the log is asked
    // for again from ITS epoch, not one above (§9.2 step 7, control draft 83: a re-root
    // may stand at the epoch of the entry it is built on). The add is one above it.
    let again: Vec<u64> = host
        .sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == GET_ENTRIES)
        .filter_map(|(_, _, body)| match Frame::decode(GET_ENTRIES, body) {
            Ok(Frame::GetEntries { from_epoch, .. }) => Some(from_epoch),
            _ => None,
        })
        .collect();
    assert_eq!(again.last(), Some(&(epoch - 1)), "{again:?}");
    assert!(
        !host.files.keys().any(|f| matches!(f, FileId::Fetch(_))),
        "its file is deleted"
    );
    host.frame(hub, 5, ENTRY, &Frame::Entry(add).encode().1);
    assert_eq!(host.ready, Some(network_id), "{:?}", host.alarms);
    let log = host.node.machine().expect("running").log();
    assert_eq!(log.head_epoch(), epoch);
    assert!(log.holds(&w.id), "the large re-root is in its log");
}

// ---------------------------------------------------------------------------------
// Slice 6g: one join end to end on four real nodes (a hub, the issuer, the signer and
// the joiner), in the reference's world AFTER its large re-root, so the joiner's log
// has a re-root in its history: it must ask for what follows it from the re-root's
// epoch plus one (an epoch is not a count), and fetch the re-root in parts from a
// real hub. The test plays three parts no node has: the operator's tool (it makes the
// invite and has the add entry approved, with the harness's TEST keys), the daemon
// (sessions, and carrying frames), and the person who compares the two screens.
// ---------------------------------------------------------------------------------

/// The four machines and the frames carried between them.
struct Four {
    hosts: BTreeMap<&'static str, Host>,
    ids: BTreeMap<&'static str, PeerId>,
    /// The invite's principal: the joiner's name at the hub, and the hub's at the joiner.
    principal: PeerId,
    /// Every frame carried: from, to, its type and body.
    carried: Vec<(&'static str, &'static str, u8, Vec<u8>)>,
}

impl Four {
    /// The session number of a pair, the same at both ends.
    fn session(a: &str, b: &str) -> u32 {
        match (a.min(b), a.max(b)) {
            ("hub", "issuer") => 1,
            ("hub", "signer") => 2,
            ("hub", "joiner") => 9,
            other => panic!("no session {other:?}"),
        }
    }

    /// Carries every frame the machines have sent, and what those bring, until none
    /// is left.
    fn pump(&mut self) {
        loop {
            let mut any = false;
            for from in ["hub", "issuer", "signer", "joiner"] {
                let sent = std::mem::take(&mut self.hosts.get_mut(from).expect("a machine").sent);
                for (to_id, ctype, body) in sent {
                    let to = if to_id == self.principal {
                        if from == "hub" { "joiner" } else { "hub" }
                    } else {
                        match self.ids.iter().find(|(_, id)| **id == to_id) {
                            Some((name, _)) => *name,
                            // A peer of the large state that is no machine of the test.
                            None => continue,
                        }
                    };
                    if !matches!(
                        (from.min(to), from.max(to)),
                        ("hub", "issuer") | ("hub", "signer") | ("hub", "joiner")
                    ) {
                        continue;
                    }
                    any = true;
                    let from_id = if from == "joiner" || to == "joiner" {
                        self.principal
                    } else {
                        self.ids[from]
                    };
                    self.carried.push((from, to, ctype, body.clone()));
                    self.hosts.get_mut(to).expect("a machine").frame(
                        from_id,
                        Four::session(from, to),
                        ctype,
                        &body,
                    );
                }
            }
            if !any {
                return;
            }
        }
    }

    fn seconds(&mut self, n: u64) {
        for _ in 0..n {
            for name in ["hub", "issuer", "signer", "joiner"] {
                self.hosts.get_mut(name).expect("a machine").tick(1);
            }
            self.pump();
        }
    }

    fn status(&mut self, name: &str) -> String {
        let host = self.hosts.get_mut(name).expect("a machine");
        let before = host.answers.len();
        host.give(Input::Command {
            id: 7,
            cmd: Command::Status,
        });
        match &host.answers[before].1 {
            Answer::Done(text) => text.clone(),
            other => panic!("no status: {other:?}"),
        }
    }
}

/// The six digits after "CHECK CODE " in a status.
fn code_in(status: &str) -> String {
    let at = status
        .find("CHECK CODE ")
        .unwrap_or_else(|| panic!("no code in: {status}"));
    status[at + 11..at + 17].to_string()
}

/// `extra` ordinary entries on the machine's head: role 4's lease set to 601, 602, …
/// in turn, approved by two of the harness's test tokens and co-signed by its signer
/// key (the reference's chain is made with them). Their ids, in order.
fn lease_entries(machine: &mut Machine, extra: u64) -> Vec<[u8; 32]> {
    use judge::{CoSigner, Token, signed_entry};
    use k5control::apply::apply;
    use k5control::entry::{Body, Change};
    let network_id = machine.log().network_id();
    let mut ids = Vec::new();
    for n in 0..extra {
        let state = machine.log().state().clone();
        let mut leases = state.leases;
        leases[3] = 601 + n as u32;
        let change = Change::SetLeases(leases);
        let next = apply(&P, &state, &change).expect("a lease change applies");
        let (change_type, bytes) = change.encode();
        let body = Body {
            network_id,
            epoch: machine.log().head_epoch() + 1,
            prev: machine.log().head(),
            change_type,
            change: bytes,
            state_hash: next.hash(&P),
        };
        let entry = signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active);
        ids.push(entry.body.entry_id(&P));
        let did = machine.give(&P, &entry.encode());
        assert!(
            did.iter().any(|d| matches!(
                d,
                k5roster::reroot::Did::Log(k5roster::log::Outcome::Accept(_))
            )),
            "extra entry {n}: {did:?}"
        );
    }
    ids
}

/// What a join on four real nodes showed.
struct FourJoined {
    /// The epochs the joiner asked the log from, in order.
    asks: Vec<u64>,
    /// `ENTRY_PART` frames the hub sent the joiner.
    parts: usize,
    /// The large re-root's epoch.
    re_root_epoch: u64,
    /// Whole seconds from the add's publishing to the joiner running.
    seconds: u64,
    /// Entries of the log the joiner fetched, the add among them.
    entries: usize,
}

#[test]
fn a_join_end_to_end_on_four_real_nodes_across_a_large_re_root() {
    let joined = four_node_join(0);
    // The whole log from epoch 0, the large re-root announced and fetched in every
    // part, and then the log asked for again FROM THE RE-ROOT'S OWN EPOCH (§9.2 step
    // 7, control draft 83: the epoch of the last entry it has, not one above).
    assert_eq!(joined.asks.first(), Some(&0), "{:?}", joined.asks);
    assert!(
        joined.asks.contains(&joined.re_root_epoch)
            && !joined.asks.contains(&(joined.re_root_epoch + 1)),
        "from the right epoch: {:?}",
        joined.asks
    );
    assert_eq!(joined.parts, 7, "every part of the re-root, once");
    assert_eq!(joined.entries, 4);
}

/// A join on four real nodes (a hub, the issuer, the signer and the joiner) in the
/// reference's world after its large re-root, with `extra` ordinary entries (lease
/// changes, approved and co-signed with the harness's test keys) on top of it.
fn four_node_join(extra: u64) -> FourJoined {
    use judge::{CoSigner, Token, hybrid, hybrid_sign, signed_entry};
    use k5control::objects::{Invite, JoinKeys, JoinLine, normalize_code};
    use k5control::state::peer_id;
    use k5node::{JoinFrom, SessionKind};
    use k5p_crypto::Provider;
    use k5signer::Records;
    const SUBMIT: u8 = 0x17;
    let w = world();
    let cv8 = json::vector("tier1/cv8-invite");
    let after = files::read_state(&P, &w.after[&FileId::State]).expect("the state after");
    let mut machine = Machine::restore(&P, &after, None).expect("it restores");
    let (network_id, re_root_epoch) = (machine.log().network_id(), machine.log().head_epoch());
    assert!(
        re_root_epoch > 2,
        "the re-root's epoch is no count of entries: {re_root_epoch}"
    );
    let (reroot_time, _) = machine
        .log()
        .last_reroot_time(&P)
        .expect("the re-root's time");
    // The extra entries: role 4's lease set to 601, 602, … in turn.
    lease_entries(&mut machine, extra);
    let world_disk = BTreeMap::from([(FileId::State, files::state(&P, &machine.saved()))]);
    let log = machine.log();
    let (state, head_epoch) = (log.state().clone(), log.head_epoch());
    assert_eq!(
        hybrid(0x24).public(),
        &state.signer,
        "the harness's signer key is the state's"
    );
    let role = |n: u8| {
        state
            .members
            .iter()
            .find(|m| m.role == n && !state.hubs.iter().any(|h| h.peer_id == m.peer_id))
            .unwrap_or_else(|| panic!("no member of role {n} in the state after the re-root"))
            .peer_id
    };
    let (issuer, signer) = (role(1), role(5));
    // The joiner's keys, from seeds no member of the large state uses.
    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = 0xC0 ^ (i as u8).wrapping_mul(7);
    }
    let device = k5control::sig::HybridSecret::from_seed(&P, &seed).expect("a key pair");
    let mut dh = seed;
    dh[0] ^= 0x55;
    let mut kem = [0u8; 64];
    for (i, byte) in kem.iter_mut().enumerate() {
        *byte = 0x3D ^ (i as u8).wrapping_mul(11);
    }
    let (s, ek_s) = (P.dh_public(&dh), Box::new(P.kem_keygen(&kem).ek));
    let joiner = peer_id(&P, device.public());
    // The machines. The signer's saved time is above the re-root's, so its heartbeats
    // are above every machine's top.
    let mut signer_disk = world_disk.clone();
    signer_disk.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    signer_disk.insert(
        FileId::SignerTime,
        files::signer_time(&P, reroot_time + 100),
    );
    let mut hosts = BTreeMap::new();
    hosts.insert("hub", started(Role::Hub, w.hub, &world_disk));
    hosts.insert("issuer", started(Role::Member, issuer, &world_disk));
    hosts.insert("signer", started(Role::Signer, signer, &signer_disk));
    hosts.insert("joiner", started(Role::Member, joiner, &BTreeMap::new()));
    for name in ["hub", "issuer", "signer"] {
        assert!(
            hosts[name].ready.is_some(),
            "{name}: {:?}",
            hosts[name].alarms
        );
    }
    assert!(hosts["joiner"].ready.is_none());
    let ids = BTreeMap::from([("hub", w.hub), ("issuer", issuer), ("signer", signer)]);
    // The tool makes the code and what it gives, and the invite: approved by a token,
    // co-signed by the signer key.
    let code = normalize_code("0123456789ABCDEFGHJK").expect("a code");
    let keys = JoinKeys::derive(&P, &network_id, &code).expect("keys");
    let mut principal = [0u8; 16];
    principal[..8].copy_from_slice(&keys.invite_id);
    let theirs = Invite::decode(&object(&cv8, "inv1").get("invite").bytes()).expect("an invite");
    let mut invite = Invite {
        network_id,
        invite_id: keys.invite_id,
        psk_commit: keys.psk_commit(&P),
        name: theirs.name,
        role: theirs.role,
        v4: theirs.v4,
        v6: theirs.v6,
        life: 600,
        epoch: re_root_epoch,
        nonce: [0x77; 16],
        issuer,
        approval: (0, [0; 64]),
        signer_sig: Box::new([0; 3373]),
    };
    let index = state
        .admin
        .iter()
        .position(|record| record == &Token::A.record())
        .expect("token A is in the admin list after the re-root");
    invite.approval = (
        index as u8,
        Token::A.sign(b"k5r invite", &invite.approved_part()),
    );
    invite.signer_sig = hybrid_sign(&hybrid(0x24), b"k5r invite", &invite.signed_part());
    let mut net = Four {
        hosts,
        ids,
        principal,
        carried: Vec::new(),
    };
    // The members' sessions with the hub, and a few seconds: the signer catches up
    // and signs a heartbeat, which the hub takes.
    for name in ["issuer", "signer"] {
        let (hub_id, id, session) = (net.ids["hub"], net.ids[name], Four::session("hub", name));
        net.hosts
            .get_mut("hub")
            .expect("hub")
            .session_up(id, session);
        net.hosts
            .get_mut(name)
            .expect("a machine")
            .session_up(hub_id, session);
    }
    net.pump();
    net.seconds(3);
    assert!(
        net.hosts["signer"]
            .node
            .signer()
            .expect("a signer")
            .caught_up()
    );
    assert!(
        net.hosts["hub"].node.counts().heartbeats_accepted >= 1,
        "the hub holds a heartbeat of the signer's: {:?}",
        net.hosts["hub"].node.time()
    );
    // The issuer issues the invite; the hub holds it.
    {
        let host = net.hosts.get_mut("issuer").expect("issuer");
        host.node.seed(&[3; 32]);
        host.node.check_key(keys.invite_id, &keys.check_key);
        let psk = k5p_crypto::Zeroizing::new(*keys.join_psk);
        host.give(Input::Command {
            id: 1,
            cmd: Command::IssueInvite {
                invite: &invite.encode(),
                join_psk: &psk,
            },
        });
        assert!(
            matches!(host.answers.last(), Some((_, Answer::Done(_)))),
            "{:?}",
            host.answers
        );
    }
    net.pump();
    assert_eq!(
        net.hosts["hub"].node.counts().invites_held,
        1,
        "{}",
        net.status("issuer")
    );
    // The joiner is given the join line; its join session comes up at both ends.
    let hub_record = state
        .hubs
        .iter()
        .find(|h| h.peer_id == w.hub)
        .expect("the hub's record");
    let mut addr = [0u8; 16];
    addr[10..].copy_from_slice(&[0xff, 0xff, 198, 18, 0, 1]);
    let line = JoinLine {
        code,
        addr,
        port: 5000,
        hub_s: hub_record.s,
        network_id,
    }
    .write();
    {
        let host = net.hosts.get_mut("joiner").expect("joiner");
        host.device_seed = Some(seed);
        host.node.own_record(device.public().clone(), s, ek_s, 1);
        host.node.seed(&[4; 32]);
        host.give(Input::Command {
            id: 1,
            cmd: Command::Join { line: &line },
        });
        assert!(
            matches!(host.answers.last(), Some((_, Answer::Done(_)))),
            "{:?}",
            host.answers
        );
        host.give(Input::SessionUp {
            peer: principal,
            session: 9,
            kind: SessionKind::Join,
            roster: (0, [0; 8]),
            join: None,
        });
    }
    let mut from = [0u8; 16];
    from[10..].copy_from_slice(&[0xff, 0xff, 198, 18, 0, 200]);
    net.hosts
        .get_mut("hub")
        .expect("hub")
        .give(Input::SessionUp {
            peer: principal,
            session: 9,
            kind: SessionKind::Join,
            roster: (0, [0; 8]),
            join: Some(JoinFrom {
                static_key: s,
                addr: from,
                port: 40000,
            }),
        });
    net.pump();
    // Both screens show a code, and it is the same one.
    let (theirs, mine) = (net.status("issuer"), net.status("joiner"));
    assert_eq!(code_in(&theirs), code_in(&mine), "the two screens");
    // The person says yes; the tool has the add entry approved and publishes it.
    let built = {
        let host = net.hosts.get_mut("issuer").expect("issuer");
        host.give(Input::Command {
            id: 2,
            cmd: Command::JoinDecision {
                invite_id: keys.invite_id,
                yes: true,
            },
        });
        match host.answers.last() {
            Some((_, Answer::File { bytes, .. })) => {
                SignedEntry::decode(bytes).expect("the add entry")
            }
            other => panic!("no add entry: {other:?}"),
        }
    };
    let add_epoch = built.body.epoch;
    assert_eq!(add_epoch, head_epoch + 1);
    let mut approved = signed_entry(
        &state,
        built.body.clone(),
        &[Token::A, Token::B],
        None,
        CoSigner::Active,
    );
    approved.cosign = None;
    {
        let host = net.hosts.get_mut("issuer").expect("issuer");
        let submit = Frame::Submit(approved.encode()).encode().1;
        host.give(Input::Command {
            id: 3,
            cmd: Command::Publish {
                ctype: SUBMIT,
                body: &submit,
            },
        });
        assert!(
            matches!(host.answers.last(), Some((_, Answer::Done(_)))),
            "{:?}",
            host.answers
        );
    }
    // Everything from here is the nodes': the hub passes the submission to the
    // signer, which co-signs it and publishes it; the hub applies it and tells the
    // joiner; the joiner fetches the log, the large re-root in parts, and joins.
    net.pump();
    let mut seconds = 0;
    while net.hosts["joiner"].ready.is_none() {
        net.seconds(1);
        seconds += 1;
        assert!(
            seconds <= 120,
            "no join in 120 seconds: {}",
            net.status("joiner")
        );
    }
    // And a little longer: the hub handed it a heartbeat with J_DONE (control §9.2
    // step 6), which it takes once it runs.
    net.seconds(2);
    assert_eq!(
        net.hosts["signer"].node.counts().submissions_cosigned,
        1,
        "{}",
        net.status("signer")
    );
    assert_eq!(net.hosts["hub"].node.counts().joins_done, 1);
    let status = net.status("joiner");
    let host = &net.hosts["joiner"];
    assert_eq!(host.ready, Some(network_id), "{:?}; {status}", host.alarms);
    let log = host.node.machine().expect("running").log();
    assert_eq!(log.head_epoch(), add_epoch);
    assert!(log.holds(&w.id), "the large re-root is in its log");
    assert!(
        log.state()
            .members
            .iter()
            .any(|m| m.peer_id == joiner && m.name == invite.name),
        "its own record, as the invite completed it"
    );
    // The frames between the joiner and the hub show the fetch.
    let asks: Vec<u64> = net
        .carried
        .iter()
        .filter(|(from, to, ctype, _)| (*from, *to, *ctype) == ("joiner", "hub", GET_ENTRIES))
        .filter_map(|(_, _, _, body)| match Frame::decode(GET_ENTRIES, body) {
            Ok(Frame::GetEntries { from_epoch, .. }) => Some(from_epoch),
            _ => None,
        })
        .collect();
    let parts = net
        .carried
        .iter()
        .filter(|(from, to, ctype, body)| {
            (*from, *to, *ctype) == ("hub", "joiner", PARTS)
                && matches!(Frame::decode(PARTS, body), Ok(Frame::EntryPart { .. }))
        })
        .count();
    assert_eq!(
        parts,
        w.big.len().div_ceil(PART as usize),
        "every part of the re-root, once"
    );
    // And a heartbeat of the signer's: taken, and the join session ended.
    assert!(host.node.counts().heartbeats_accepted >= 1, "{status}");
    assert_eq!(host.forgot, [principal]);
    // The issuer's machine holds the same head: the entry reached every machine.
    assert_eq!(
        net.hosts["issuer"]
            .node
            .machine()
            .expect("running")
            .log()
            .head_epoch(),
        add_epoch
    );
    FourJoined {
        asks,
        parts,
        re_root_epoch,
        seconds,
        entries: 3 + extra as usize + 1,
    }
}

#[test]
fn cn160_a_join_over_a_long_log_with_every_node_real_takes_a_second_for_each_64_entries() {
    // The hub's log: e0, e1, the large re-root, 140 more entries, and the add: 144.
    // A hub answers at most 64 entries a second on a session, and HOLDS an ask the
    // second does not cover (control §8.2, draft 87). The joiner asks again at once at
    // the 64th frame (§9.2 step 7), in the second of the answer it has just taken, so
    // that ask is always over the allowance. Held, it is answered a second later;
    // dropped, the joiner would wait its 5 idle seconds each time.
    let joined = four_node_join(140);
    assert_eq!(joined.entries, 144);
    assert_eq!(joined.parts, 7, "every part of the re-root, once");
    println!(
        "CN160: {} entries in {} seconds; asks from {:?}",
        joined.entries, joined.seconds, joined.asks
    );
    assert!(
        joined.seconds <= 5,
        "{} seconds for {} entries; asks from {:?}",
        joined.seconds,
        joined.entries,
        joined.asks
    );
}

// ---------------------------------------------------------------------------------
// SL-CN160 (control draft 87, §8.2): the reference's six cases of an ask over the
// second's allowance, at a real hub. The hub holds the reference's large re-root (for
// GET_PART) and 70 lease changes on top of it (for GET_ENTRIES).
//
// Time: a case's events are in milliseconds; "a second is one of the hub's clock: from
// a multiple of 1000 ms to the next" (the file). The hub's clock is run to
// floor(ms / 1000) before each event, and for two seconds after the last.
// How an answer is known for its ask: each GET_ENTRIES ask of a case starts one entry
// further on than the one before it, so the first entry of a batch says whose it is;
// each of the last eight GET_PART asks but the 38th and 39th names another offset, and
// the 40th the last one, so a part sent at the next second says whose it is.
// What is compared: for every ask, how many items came at once and how many at which
// later second, against the file's lines, and the file's "sent" in whole. The words
// of its lines are the reference's.
// ---------------------------------------------------------------------------------

#[test]
fn sl_cn160_the_references_six_cases_at_a_real_hub() {
    const ENTRY: u8 = 0x12;
    let w = world();
    let after = files::read_state(&P, &w.after[&FileId::State]).expect("the state after");
    let mut machine = Machine::restore(&P, &after, None).expect("it restores");
    let first_epoch = machine.log().head_epoch() + 1;
    let leases = lease_entries(&mut machine, 70);
    let disk = BTreeMap::from([(FileId::State, files::state(&P, &machine.saved()))]);
    let parts_of_big = w.big.len().div_ceil(PART as usize) as u32;
    assert_eq!(parts_of_big, 7);
    let file = json::vector("spec-led/sl-cn160");
    let Json::Object(cases) = file.get("cases") else {
        panic!("cases");
    };
    assert_eq!(cases.len(), 6);
    for (name, case) in cases {
        let mut hub = started(Role::Hub, w.hub, &disk);
        let session = |s: &str| -> u32 {
            match s {
                "s1" => 1,
                "s2" => 2,
                other => panic!("{name}: no session {other}"),
            }
        };
        hub.session_up(w.a, 1);
        hub.session_up(w.a, 2);
        hub.sent.clear();
        // Each ask: its session, kind, where it starts (an entry's place among the
        // lease changes, or a part's offset), what came at once, and what came later
        // (the second, how many).
        struct Ask {
            name: String,
            session: String,
            parts: bool,
            start: u32,
            asked: u32,
            at_once: u32,
            later: Vec<(u64, u32)>,
        }
        let mut asks: Vec<Ask> = Vec::new();
        let mut second = 0u64;
        // What the hub sent since it was last looked at: entries by their place, parts
        // by their offset in parts.
        let taken = |hub: &mut Host| -> (Vec<u32>, Vec<u32>) {
            let (mut entries, mut parts) = (Vec::new(), Vec::new());
            for (to, ctype, body) in std::mem::take(&mut hub.sent) {
                if to != w.a {
                    continue;
                }
                match (ctype, Frame::decode(ctype, &body)) {
                    (ENTRY, Ok(Frame::Entry(bytes))) => {
                        let id = SignedEntry::decode(&bytes)
                            .expect("an entry")
                            .body
                            .entry_id(&P);
                        let at = leases
                            .iter()
                            .position(|l| l == &id)
                            .expect("one of the lease changes");
                        entries.push(at as u32);
                    }
                    (PARTS, Ok(Frame::EntryPart { offset, .. })) => parts.push(offset / PART),
                    _ => {}
                }
            }
            (entries, parts)
        };
        // What came when a second began is given to the asks it belongs to.
        let released = |asks: &mut Vec<Ask>, second: u64, entries: Vec<u32>, parts: Vec<u32>| {
            let mut at = 0;
            while at < entries.len() {
                let first = entries[at];
                let ask = asks
                    .iter_mut()
                    .find(|a| {
                        !a.parts
                            && a.start + a.at_once + a.later.iter().map(|(_, n)| n).sum::<u32>()
                                == first
                    })
                    .unwrap_or_else(|| {
                        panic!("{name}: entry {first} at second {second} is no ask's next")
                    });
                let left = ask.asked - ask.at_once - ask.later.iter().map(|(_, n)| n).sum::<u32>();
                let n = left.min((entries.len() - at) as u32);
                assert!(n > 0, "{name}: more than was asked for");
                for (k, e) in entries[at..at + n as usize].iter().enumerate() {
                    assert_eq!(*e, first + k as u32, "{name}: in order");
                }
                ask.later.push((second, n));
                at += n as usize;
            }
            for offset in parts {
                let ask = asks
                    .iter_mut()
                    .rev()
                    .find(|a| a.parts && a.start == offset && a.at_once == 0 && a.later.is_empty())
                    .unwrap_or_else(|| {
                        panic!("{name}: part {offset} at second {second} is no ask's")
                    });
                ask.later.push((second, 1));
            }
        };
        let run_to = |hub: &mut Host, asks: &mut Vec<Ask>, second: &mut u64, to: u64| {
            while *second < to {
                hub.tick(1);
                *second += 1;
                let (entries, parts) = taken(hub);
                released(asks, *second, entries, parts);
            }
        };
        let (mut entry_asks, mut part_asks) = (0u32, 0u32);
        for event in case.get("events").list() {
            let e = event.list();
            let ms = e[0].number();
            run_to(&mut hub, &mut asks, &mut second, ms / 1000);
            match e[1].text() {
                "ask" => {
                    let (s, kind, ask_name, n) =
                        (e[2].text(), e[3].text(), e[4].text(), e[5].number() as u32);
                    let parts = kind == "GET_PART";
                    let start = if parts {
                        // The 38th and 39th share an offset; the 40th has the last.
                        part_asks += 1;
                        match part_asks {
                            1..=32 => (part_asks - 1) % 7,
                            33..=38 => part_asks - 33,
                            39 => 5,
                            _ => 6,
                        }
                    } else {
                        entry_asks += 1;
                        entry_asks - 1
                    };
                    let body = if parts {
                        assert_eq!(n, 1, "{name}: a part an ask");
                        Frame::GetPart {
                            entry_id: w.id,
                            offset: start * PART,
                        }
                        .encode()
                        .1
                    } else {
                        Frame::GetEntries {
                            from_epoch: first_epoch + u64::from(start),
                            count: n as u16,
                            want: [0; 32],
                        }
                        .encode()
                        .1
                    };
                    hub.frame(
                        w.a,
                        session(s),
                        if parts { PARTS } else { GET_ENTRIES },
                        &body,
                    );
                    let (entries, got_parts) = taken(&mut hub);
                    let at_once = if parts {
                        assert!(got_parts.iter().all(|p| *p == start), "{name}: {ask_name}");
                        got_parts.len() as u32
                    } else {
                        for (k, e) in entries.iter().enumerate() {
                            assert_eq!(*e, start + k as u32, "{name}: {ask_name} in order");
                        }
                        entries.len() as u32
                    };
                    asks.push(Ask {
                        name: ask_name.to_string(),
                        session: s.to_string(),
                        parts,
                        start,
                        asked: n,
                        at_once,
                        later: Vec::new(),
                    });
                }
                "end" => hub.session_down(w.a, session(e[2].text())),
                other => panic!("{name}: an event this test does not know: {other}"),
            }
        }
        let end = second + 2;
        run_to(&mut hub, &mut asks, &mut second, end);
        // The file's lines: "<ms> <session> <kind> <ask> asks <n>: <k> at once…" and
        // "<ms> <session> <kind> <ask>: <n> sent (kept, the next second)".
        for line in case.get("lines").list() {
            let words: Vec<&str> = line.text().split_whitespace().collect();
            if words.get(2) == Some(&"ends") {
                continue;
            }
            let ms: u64 = words[0].parse().expect("milliseconds");
            if words[4] == "asks" {
                let ask = asks
                    .iter()
                    .find(|a| a.name == words[3] && a.session == words[1])
                    .unwrap_or_else(|| panic!("{name}: no ask {}", words[3]));
                let at_once: u32 = words[6].parse().expect("a number at once");
                assert_eq!(ask.at_once, at_once, "{name}: {}", line.text());
            } else {
                let ask_name = words[3].trim_end_matches(':');
                let ask = asks
                    .iter()
                    .find(|a| a.name == ask_name && a.session == words[1])
                    .unwrap_or_else(|| panic!("{name}: no ask {ask_name}"));
                let n: u32 = words[4].parse().expect("a number sent");
                assert_eq!(ask.later, [(ms / 1000, n)], "{name}: {}", line.text());
            }
        }
        // And the file's "sent", in whole: every ask that was answered, and how much.
        let mine: BTreeMap<String, u64> = asks
            .iter()
            .map(|a| {
                (
                    format!("{} {}", a.session, a.name),
                    u64::from(a.at_once + a.later.iter().map(|(_, n)| n).sum::<u32>()),
                )
            })
            .filter(|(_, n)| *n > 0)
            .collect();
        let Json::Object(sent) = case.get("sent") else {
            panic!("{name}: sent");
        };
        let theirs: BTreeMap<String, u64> =
            sent.iter().map(|(k, v)| (k.clone(), v.number())).collect();
        assert_eq!(mine, theirs, "{name}");
    }
}
