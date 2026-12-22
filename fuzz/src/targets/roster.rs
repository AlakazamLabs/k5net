//! The roster machine's targets (`k5-roster`): one machine given any bytes as each kind
//! of object, and the fetch bookkeeping driven by any sequence of events.
//!
//! The machine must not panic on anything, and what it saves must start it again as
//! the same machine. The fetch must never take a part it did not ask for, never ask a
//! barred peer, and never run more than four fetches.

use std::sync::OnceLock;

use k5control::entry::{Change, SignedEntry};
use k5p_crypto::RustCrypto;
use k5roster::fetch::{Do, Fetches, MAX_FETCHES, PART};
use k5roster::reroot::Machine;

use crate::mutate::Shape;
use crate::reach::{self, Reached};
use crate::{Target, corpus};

const P: RustCrypto = RustCrypto;

/// Entry 0 of the vectors' network and the first entry that stands on it.
fn chain() -> &'static [SignedEntry] {
    static CHAIN: OnceLock<Vec<SignedEntry>> = OnceLock::new();
    CHAIN.get_or_init(|| {
        let entries: Vec<SignedEntry> = corpus::control(200, |b| b.len() < 60_000)
            .iter()
            .filter_map(|b| SignedEntry::decode(b).ok())
            .collect();
        let birth = entries
            .iter()
            .find(|e| matches!(e.body.change(&P), Ok(Change::Birth(_))))
            .expect("the vectors hold an entry 0")
            .clone();
        let id = birth.body.entry_id(&P);
        let first = entries
            .iter()
            .find(|e| e.body.prev == id && e.body.epoch == 1)
            .expect("the vectors hold an entry on entry 0")
            .clone();
        vec![birth, first]
    })
}

fn machine(d: &[u8]) {
    let mut m = Machine::start(&P, chain().to_vec(), None).expect("the vectors' chain replays");
    let before = m.saved();
    let me = [0x5A; 16];
    // By the type byte that begins each kind of object; anything else as an entry.
    let did = match d.first() {
        Some(0x10) => m.give_heartbeat(d),
        Some(0x11) => m.give_notice(&P, d, Some(1)),
        Some(0x12) => m.give_pass(&P, &me, d, &me),
        Some(0x14) => m.give_objection(&P, d),
        Some(0x17) => m.give_veto(&P, d),
        _ => m.give_from(&P, d, Some(me)),
    };
    let _ = m.tick(1);
    let _ = (m.out(), m.admitted(), m.time(), m.lease_holds(600));
    let saved = m.saved();
    let again = Machine::restore(&P, &saved, None).expect("what a machine saved starts it again");
    assert!(
        again.saved() == saved,
        "restored, it would save the same again"
    );
    if !did.is_empty() {
        reach::hit(Reached::RosterAnswered);
    }
    if saved != before {
        reach::hit(Reached::RosterMoved);
    }
}

/// Events on the fetch bookkeeping, four bytes each: what, which peer, which entry,
/// and a number.
fn fetch(d: &[u8]) {
    let mut fetches = Fetches::default();
    // What the bookkeeping last asked for each entry: the model the answers are held to.
    let mut asked: Vec<([u8; 32], [u8; 16], u32)> = Vec::new();
    for event in d.as_chunks::<4>().0.iter().take(4_096) {
        let peer = [event[1] % 5; 16];
        let id = [event[2] % 7; 32];
        let n = u32::from(event[3]);
        let length = (n % 6 + 1) * PART - (n % 3) * 100;
        let did = match event[0] % 6 {
            0 => fetches.announced(peer, id, length, false, n % 4 == 0),
            1 => {
                // The part the model says is wanted from this peer, if any.
                let offset = asked
                    .iter()
                    .find(|(i, p, _)| *i == id && *p == peer)
                    .map_or(n * PART, |(_, _, offset)| *offset);
                fetches.part(peer, id, offset, PART)
            }
            2 => fetches.part(peer, id, n * 1_000, n * 300),
            3 => fetches.tick(u64::from(n % 7)),
            4 => fetches.peer_gone(&peer),
            _ => fetches.tick(600),
        };
        let mut queue = did;
        while !queue.is_empty() {
            let mut next = Vec::new();
            for one in queue {
                match one {
                    // A later ask for the same entry in one answer replaces an earlier
                    // one (a peer asked and then barred within the same event).
                    Do::Ask(to, of, offset) => {
                        asked.retain(|(i, _, _)| *i != of);
                        asked.push((of, to, offset));
                    }
                    Do::Write(of, offset) => {
                        assert!(
                            asked.contains(&(of, peer, offset)),
                            "a part is taken that was not asked of that peer at that offset"
                        );
                        reach::hit(Reached::RosterFetchTaken);
                    }
                    Do::Check(of) => {
                        asked.retain(|(i, _, _)| *i != of);
                        next.extend(fetches.joined(of, n % 2 == 0));
                    }
                    Do::Delete(of) | Do::Entry(of) => asked.retain(|(i, _, _)| *i != of),
                    Do::Dropped | Do::Miss(_) | Do::Barred(_) => {}
                }
            }
            queue = next;
        }
        assert!(fetches.counts().0 <= MAX_FETCHES, "more than four at once");
        // When the event is over, nothing is asked of a barred peer, and every ask
        // that stands is for the offset its fetch wants.
        for (of, to, offset) in &asked {
            assert!(!fetches.is_barred(to), "a barred peer is asked");
            assert_eq!(fetches.wants(of), Some(*offset), "the offset it wants");
        }
    }
}

/// The fetch target's seeds: one entry fetched whole from one peer, and a crowd.
fn fetch_seeds() -> Vec<Vec<u8>> {
    let mut whole = vec![0, 1, 1, 2];
    for _ in 0..3 {
        whole.extend_from_slice(&[1, 1, 1, 0]);
    }
    let mut crowd = Vec::new();
    for n in 0..40u8 {
        crowd.extend_from_slice(&[n % 6, n % 5, n % 7, n.wrapping_mul(37)]);
    }
    vec![whole, crowd]
}

/// This file's targets.
pub fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "roster_machine",
            what: "one machine given any bytes as an entry, a notice, a pass, a heartbeat, a veto or an objection; what it saves restores",
            run: machine,
            seeds: || corpus::control(100, |b| b.len() < 60_000),
            shape: Shape {
                fields: &[(0, 2), (2, 32), (34, 8), (42, 32), (74, 1), (75, 4)],
                lengths: &[165, 198, 263, 3459, 3471, 6895],
                max_len: 64_000,
            },
            max_alloc: 16 * 1024 * 1024,
        },
        Target {
            name: "roster_fetch",
            what: "the fetch bookkeeping under any events: no part taken unasked, no barred peer asked, four at once",
            run: fetch,
            seeds: fetch_seeds,
            shape: Shape {
                fields: &[(0, 1), (1, 1), (2, 1), (3, 1)],
                lengths: &[4, 16, 160],
                max_len: 4_096,
            },
            max_alloc: 4 * 1024 * 1024,
        },
    ]
}
