//! Fetching a large entry (§8.1): NEG-CN31's five variants on the reference's own
//! bytes of its large re-root (`ref/tier1/cv11.json`, the object `big4`: 221,017 bytes,
//! seven parts), and the limits beside them. The "disk" here is a vector the test
//! writes the parts into.

mod judge;

use judge::json;
use judge::{P, World};
use k5control::entry::SignedEntry;
use k5roster::fetch::{BAN_SECONDS, Do, Fetches, MAX_LENGTH, PART};
use k5roster::reroot::{Did, Machine, Refusal};

const A: [u8; 16] = [0xA1; 16];
const B: [u8; 16] = [0xB2; 16];

/// The reference's large re-root and its `entry_id`.
fn big4() -> (Vec<u8>, [u8; 32]) {
    let cv11 = json::vector("tier1/cv11");
    let big = cv11
        .get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == "big4")
        .expect("cv11 holds big4");
    (big.get("signed_entry").bytes(), big.get("entry_id").array())
}

/// Serves every part of `bytes` from `peer` as it is asked for, writing what is taken;
/// returns what the last part's delivery said.
fn serve(
    fetches: &mut Fetches,
    peer: [u8; 16],
    id: [u8; 32],
    bytes: &[u8],
    disk: &mut Vec<u8>,
) -> Vec<Do> {
    let mut asked = 0u32;
    let mut parts = 0;
    loop {
        let end = (asked + PART).min(bytes.len() as u32);
        let did = fetches.part(peer, id, asked, end - asked);
        assert_eq!(did[0], Do::Write(id, asked));
        disk.extend_from_slice(&bytes[asked as usize..end as usize]);
        parts += 1;
        match did[1] {
            Do::Ask(p, i, offset) => {
                assert_eq!((p, i, offset), (peer, id, end));
                asked = offset;
            }
            Do::Check(i) => {
                assert_eq!(i, id);
                assert_eq!(parts, 7, "seven parts");
                return did;
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn neg_cn31_v1_a_part_nobody_asked_for_is_dropped() {
    let (bytes, id) = big4();
    // A number written here, not read from the vector: CV11's re-root was 221,016
    // bytes at draft 45, and draft 46 adds one byte to a re-root's change (`n_vetoes`).
    assert_eq!(bytes.len(), 221_017);
    let mut fetches = Fetches::default();
    // Nothing is being fetched.
    assert_eq!(fetches.part(A, id, 0, PART), [Do::Dropped]);
    // It is being fetched, from A: a part from B, which was asked nothing, is dropped
    // too, and is no miss.
    assert_eq!(
        fetches.announced(A, id, bytes.len() as u32, false, true),
        [Do::Ask(A, id, 0)]
    );
    assert!(
        fetches
            .announced(B, id, bytes.len() as u32, false, true)
            .is_empty()
    );
    assert_eq!(fetches.part(B, id, 0, PART), [Do::Dropped]);
    assert_eq!(fetches.wants(&id), Some(0));
    assert!(!fetches.is_barred(&B));
}

#[test]
fn neg_cn31_v2_a_part_at_another_offset_is_a_miss_and_three_bar_the_peer() {
    let (bytes, id) = big4();
    let length = bytes.len() as u32;
    let mut fetches = Fetches::default();
    fetches.announced(A, id, length, false, true);
    fetches.announced(B, id, length, false, true);
    assert_eq!(
        fetches.part(A, id, 0, PART),
        [Do::Write(id, 0), Do::Ask(A, id, PART)]
    );
    // While it waits for 32,768: a part at 65,536.
    assert_eq!(fetches.part(A, id, 2 * PART, PART), [Do::Miss(A)]);
    assert_eq!(fetches.wants(&id), Some(PART), "it still wants 32,768");
    assert_eq!(fetches.part(A, id, 2 * PART, PART), [Do::Miss(A)]);
    // The third miss: not asked for anything large for 600 seconds, and the next
    // announcer is asked for the same offset. The parts it has are kept.
    assert_eq!(
        fetches.part(A, id, 2 * PART, PART),
        [Do::Miss(A), Do::Barred(A), Do::Ask(B, id, PART)]
    );
    assert!(fetches.is_barred(&A));
    fetches.tick(BAN_SECONDS - 1);
    // (B's ask has gone unanswered meanwhile: it missed, and nobody is left.)
    assert!(fetches.is_barred(&A));
    fetches.tick(1);
    assert!(!fetches.is_barred(&A));
}

#[test]
fn neg_cn31_v3_a_flipped_body_byte_the_whole_is_deleted_and_the_sender_barred() {
    let (mut bytes, id) = big4();
    bytes[100] ^= 1;
    let mut fetches = Fetches::default();
    assert_eq!(
        fetches.announced(A, id, bytes.len() as u32, false, true),
        [Do::Ask(A, id, 0)]
    );
    let mut disk = Vec::new();
    serve(&mut fetches, A, id, &bytes, &mut disk);
    assert_eq!(disk, bytes);
    let hashes = SignedEntry::hashes_to(&P, &disk, &id);
    assert!(!hashes, "the joined bytes do not hash to entry_id");
    assert_eq!(fetches.joined(id, hashes), [Do::Delete(id), Do::Barred(A)]);
    assert!(fetches.is_barred(&A));
    assert_eq!(fetches.wants(&id), None);
    // Barred, its announcements are not followed: the fetch finds nobody to ask.
    assert_eq!(
        fetches.announced(A, id, bytes.len() as u32, false, true),
        [Do::Delete(id)]
    );
}

#[test]
fn neg_cn31_v4_a_flipped_co_signature_byte_it_is_an_entry_and_refused_as_one() {
    let (mut bytes, id) = big4();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let mut fetches = Fetches::default();
    fetches.announced(A, id, bytes.len() as u32, false, true);
    let mut disk = Vec::new();
    serve(&mut fetches, A, id, &bytes, &mut disk);
    let hashes = SignedEntry::hashes_to(&P, &disk, &id);
    assert!(hashes, "entry_id does not cover the co-signature");
    assert_eq!(fetches.joined(id, hashes), [Do::Entry(id)]);
    assert!(!fetches.is_barred(&A), "no hash mismatch to count");
    // Treated as an ENTRY, it is refused there for its co-signature (§4.3 step 3).
    let world = World::new();
    let mut machine = Machine::start(&P, world.chain.clone(), None).expect("a machine");
    let did = machine.give(&P, &disk);
    assert!(
        matches!(did[..], [Did::Refuse(Some(got), Refusal::CoSigner), ..] if got == id),
        "{did:?}"
    );
    // The intact bytes: accepted at once (two tokens).
    let (intact, _) = big4();
    assert!(SignedEntry::hashes_to(&P, &intact, &id));
    let mut machine = Machine::start(&P, world.chain.clone(), None).expect("a machine");
    assert_eq!(machine.give(&P, &intact)[0], Did::Apply(id));
}

#[test]
fn neg_cn31_v5_an_announcement_over_the_limit_is_not_followed() {
    let mut fetches = Fetches::default();
    assert!(
        fetches
            .announced(A, [7; 32], 17 * (1 << 20), false, true)
            .is_empty()
    );
    assert!(
        fetches
            .announced(A, [7; 32], MAX_LENGTH + 1, false, true)
            .is_empty()
    );
    assert_eq!(fetches.counts(), (0, 0));
    // At the limit it is; and one the machine holds already is not.
    assert_eq!(
        fetches.announced(A, [7; 32], MAX_LENGTH, false, false),
        [Do::Ask(A, [7; 32], 0)]
    );
    assert!(
        fetches
            .announced(A, [8; 32], 300_000, true, false)
            .is_empty()
    );
}

#[test]
fn a_part_that_does_not_come_in_five_seconds_is_asked_of_the_next_announcer() {
    let id = [9; 32];
    let mut fetches = Fetches::default();
    fetches.announced(A, id, 100_000, false, false);
    fetches.announced(B, id, 100_000, false, false);
    assert_eq!(
        fetches.part(A, id, 0, PART),
        [Do::Write(id, 0), Do::Ask(A, id, PART)]
    );
    assert!(fetches.tick(4).is_empty());
    // The same offset from the next announcer; the part it has is kept.
    assert_eq!(fetches.tick(1), [Do::Miss(A), Do::Ask(B, id, PART)]);
    // A's part, late: it is no longer the one asked.
    assert_eq!(fetches.part(A, id, PART, PART), [Do::Dropped]);
    assert_eq!(
        fetches.part(B, id, PART, PART),
        [Do::Write(id, PART), Do::Ask(B, id, 2 * PART)]
    );
    // B stops too. A missed once and is not barred (that takes three), so it is asked
    // for this NEW offset; when it misses again nobody is left for the offset, and the
    // fetch is given up.
    assert_eq!(fetches.tick(5), [Do::Miss(B), Do::Ask(A, id, 2 * PART)]);
    assert_eq!(fetches.tick(5), [Do::Miss(A), Do::Delete(id)]);
    assert_eq!(fetches.wants(&id), None);
    assert!(!fetches.is_barred(&A) && !fetches.is_barred(&B));
}

#[test]
fn a_fetch_the_caller_gives_up_blames_nobody_and_frees_its_place() {
    let id = [9; 32];
    let mut fetches = Fetches::default();
    assert_eq!(fetches.due_in(), None);
    assert_eq!(
        fetches.announced(A, id, 100_000, false, false),
        [Do::Ask(A, id, 0)]
    );
    assert_eq!(fetches.due_in(), Some(5));
    assert!(fetches.tick(3).is_empty());
    assert_eq!(fetches.due_in(), Some(2));
    assert_eq!(
        fetches.part(A, id, 0, PART),
        [Do::Write(id, 0), Do::Ask(A, id, PART)]
    );
    assert_eq!(fetches.due_in(), Some(5));
    // The disk would not take the part: the fetch is over, and A is not barred.
    assert_eq!(fetches.give_up(&id), [Do::Delete(id)]);
    assert_eq!(fetches.wants(&id), None);
    assert_eq!(fetches.due_in(), None);
    assert!(!fetches.is_barred(&A));
    assert_eq!(fetches.part(A, id, PART, PART), [Do::Dropped]);
    assert!(fetches.give_up(&id).is_empty());
    // Announced again, it is fetched again from the start.
    assert_eq!(
        fetches.announced(A, id, 100_000, false, false),
        [Do::Ask(A, id, 0)]
    );
}

#[test]
fn four_at_once_one_a_peer_alone_and_a_re_root_above_the_head_first() {
    let mut fetches = Fetches::default();
    let peer = |n: u8| [n; 16];
    // One peer announces two entries alone: only one of them runs.
    assert_eq!(
        fetches.announced(peer(1), [1; 32], 200_000, false, false),
        [Do::Ask(peer(1), [1; 32], 0)]
    );
    assert!(
        fetches
            .announced(peer(1), [2; 32], 200_000, false, false)
            .is_empty()
    );
    assert_eq!(fetches.counts(), (1, 1));
    // A second announcer of the waiting one: it is no longer one peer's alone.
    assert_eq!(
        fetches.announced(peer(2), [2; 32], 200_000, false, false),
        [Do::Ask(peer(1), [2; 32], 0)]
    );
    // Two more from other peers fill the four; a fifth and a sixth wait.
    for n in 3..=4 {
        assert_eq!(
            fetches
                .announced(peer(n), [n; 32], 200_000, false, false)
                .len(),
            1
        );
    }
    assert!(
        fetches
            .announced(peer(5), [5; 32], 200_000, false, false)
            .is_empty()
    );
    assert!(
        fetches
            .announced(peer(6), [6; 32], 200_000, false, true)
            .is_empty()
    );
    assert_eq!(fetches.counts(), (4, 2));
    // A place frees (peer 3 goes): the re-root above the head, announced last, is
    // started before the one that waited longer.
    assert_eq!(
        fetches.peer_gone(&peer(3)),
        [Do::Delete([3; 32]), Do::Ask(peer(6), [6; 32], 0)]
    );
    assert_eq!(fetches.counts(), (4, 1));
    // An announcement of a known id with another length is not followed.
    assert!(
        fetches
            .announced(peer(7), [6; 32], 999_999, false, true)
            .is_empty()
    );
}

#[test]
fn a_mismatch_from_several_peers_bars_nobody_and_the_next_fetch_is_from_one() {
    // Draft 43: A sends a bad first part and stops; honest B sends the rest. The whole
    // does not hash. Barring both would let one bad announcer get honest ones barred.
    let id = [9; 32];
    let length = 3 * PART;
    let mut fetches = Fetches::default();
    fetches.announced(A, id, length, false, false);
    fetches.announced(B, id, length, false, false);
    fetches.part(A, id, 0, PART);
    assert_eq!(fetches.tick(5), [Do::Miss(A), Do::Ask(B, id, PART)]);
    fetches.part(B, id, PART, PART);
    assert_eq!(
        fetches.part(B, id, 2 * PART, PART),
        [Do::Write(id, 2 * PART), Do::Check(id)]
    );
    assert_eq!(fetches.joined(id, false), [Do::Delete(id)]);
    assert!(
        !fetches.is_barred(&A) && !fetches.is_barred(&B),
        "nobody is barred"
    );
    // Announced again: every part from one peer. A is asked first and sends one part,
    // then stops: with B the fetch begins again from offset 0, and A is not gone back
    // to.
    assert_eq!(
        fetches.announced(A, id, length, false, false),
        [Do::Ask(A, id, 0)]
    );
    fetches.announced(B, id, length, false, false);
    fetches.part(A, id, 0, PART);
    assert_eq!(
        fetches.tick(5),
        [Do::Miss(A), Do::Delete(id), Do::Ask(B, id, 0)]
    );
    fetches.part(B, id, 0, PART);
    fetches.part(B, id, PART, PART);
    assert_eq!(
        fetches.part(B, id, 2 * PART, PART),
        [Do::Write(id, 2 * PART), Do::Check(id)]
    );
    // From one source now, a mismatch names its sender; a match is an ENTRY.
    assert_eq!(fetches.joined(id, true), [Do::Entry(id)]);
    assert!(!fetches.is_barred(&B));
}

#[test]
fn a_correct_part_clears_a_peers_misses() {
    let id = [9; 32];
    let mut fetches = Fetches::default();
    fetches.announced(A, id, 10 * PART, false, false);
    // Two misses, a correct part, two more misses: not barred. A third in a row is.
    for offset in [0, PART] {
        assert_eq!(fetches.part(A, id, 9 * PART, PART), [Do::Miss(A)]);
        assert_eq!(fetches.part(A, id, 9 * PART, PART), [Do::Miss(A)]);
        assert_eq!(fetches.part(A, id, offset, PART)[0], Do::Write(id, offset));
        assert!(!fetches.is_barred(&A));
    }
    assert_eq!(fetches.part(A, id, 9 * PART, PART), [Do::Miss(A)]);
    assert_eq!(fetches.part(A, id, 9 * PART, PART), [Do::Miss(A)]);
    assert_eq!(
        fetches.part(A, id, 9 * PART, PART),
        [Do::Miss(A), Do::Barred(A), Do::Delete(id)]
    );
}

#[test]
fn a_bar_earned_in_one_fetch_holds_in_every_other() {
    // Found by the fuzz target roster_fetch: a peer barred for its misses in one
    // fetch went on being asked for parts of another.
    let (one, two) = ([1; 32], [2; 32]);
    let mut fetches = Fetches::default();
    assert_eq!(
        fetches.announced(B, two, 10 * PART, false, false),
        [Do::Ask(B, two, 0)]
    );
    fetches.announced(A, two, 10 * PART, false, false);
    assert_eq!(
        fetches.announced(B, one, 10 * PART, false, false),
        [Do::Ask(B, one, 0)]
    );
    // B is asked for a part of each. It misses `one` three times.
    assert_eq!(fetches.part(B, one, 9 * PART, PART), [Do::Miss(B)]);
    assert_eq!(fetches.part(B, one, 9 * PART, PART), [Do::Miss(B)]);
    // The third bars it: `one`, which only B announced, is given up, and `two` asks
    // its other announcer for the same offset.
    assert_eq!(
        fetches.part(B, one, 9 * PART, PART),
        [
            Do::Miss(B),
            Do::Barred(B),
            Do::Ask(A, two, 0),
            Do::Delete(one)
        ]
    );
    // B's part of `two`, which it was asked for before it was barred: not taken.
    assert_eq!(fetches.part(B, two, 0, PART), [Do::Dropped]);
}
