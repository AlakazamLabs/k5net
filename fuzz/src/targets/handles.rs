//! Target 28: lane handles and counter blocks (`k5p::handle`; the design for jobs 14 and
//! 15, section 7, "Fuzzing"). A sending session drives two lane handles and up to four
//! blocks under a script of seals, reservations, splits, drops and time; its packets go
//! to the receiving session through its handles, its own call, or changed, in the order
//! the script says. A reference receiver (a set of what was sealed and taken per lane)
//! checks every answer.
//!
//! What must hold:
//! - no counter of a lane is ever sealed twice, by a handle or a block, and every packet
//!   of one block has the block's one phase;
//! - no packet of a phase is sealed 60 seconds or more after that phase's first, and a
//!   block seals nothing [`BLOCK_MS`] or more after its reservation;
//! - the receiver takes only a packet that was sealed, once, with the plaintext that was
//!   sealed, through whichever path (the two paths share one replay window);
//! - it takes every packet that was sealed and not taken yet whose counter is inside the
//!   window and whose phase is the lane's current or next;
//! - a receiving handle never opens a packet of another lane, a probe or an empty one;
//! - at most one AEAD attempt per packet (the lane's own count).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use k5p::handle::{BLOCK_MAX, BLOCK_MS, BlockError, Opened, RxLane, SealBlock, TxLane};
use k5p::keys::SessionSecrets;
use k5p::lane::{PHASE_MAX_MS, REPLAY_WINDOW};
use k5p::session::{Kind, PeerSessions, Role, Session, SessionParams, Slot};
use k5p::wire::{Class, Suite};
use k5p_crypto::Zeroizing;

use crate::Target;
use crate::mutate::Shape;
use crate::reach::{Reached, hit};
use crate::world::P;

const LANES: u8 = 2;
const SENDER: u32 = 0xA0A0_A0A0;
const RECEIVER: u32 = 0xB0B0_B0B0;
/// The most packets one input seals, and the most blocks out at once (contract 6).
const MAX_SENT: usize = 600;
const MAX_BLOCKS: usize = 4;

fn secrets() -> SessionSecrets {
    SessionSecrets {
        c_i2r: Zeroizing::new([0x61; 32]),
        c_r2i: Zeroizing::new([0x62; 32]),
        exporter: Zeroizing::new([0x63; 32]),
    }
}

/// A session of `role` with two lanes, installed as a peer's current normal session.
fn sessions(role: Role, local: u32, remote: u32) -> PeerSessions {
    let params = SessionParams::new(
        Suite::ChaChaPoly,
        role,
        Kind::Normal,
        local,
        remote,
        secrets(),
        0,
    )
    .with_lanes(LANES);
    let mut s = PeerSessions::new();
    s.install(Session::new(&P, params).expect("a session"), 0);
    s
}

/// One packet the sender sealed.
struct Sent {
    bytes: Vec<u8>,
    lane: u8,
    counter: u64,
    phase: u8,
    plain: Vec<u8>,
}

/// The reference receiver: per lane, what was taken and the highest counter taken.
#[derive(Default)]
struct Reference {
    taken: HashSet<(u8, u64)>,
    hi: HashMap<u8, u64>,
}

impl Reference {
    fn in_window(&self, lane: u8, counter: u64) -> bool {
        self.hi
            .get(&lane)
            .is_none_or(|hi| counter > *hi || hi - counter < REPLAY_WINDOW)
    }

    fn take(&mut self, s: &Sent, plain: &[u8]) {
        assert!(
            self.taken.insert((s.lane, s.counter)),
            "lane {} counter {} taken twice",
            s.lane,
            s.counter
        );
        assert_eq!(plain, &s.plain[..], "the wrong plaintext came out");
        let hi = self.hi.entry(s.lane).or_insert(s.counter);
        *hi = (*hi).max(s.counter);
    }
}

fn plaintext(n: usize, blocks: usize) -> Vec<u8> {
    let mut p = vec![(n as u8) ^ 0x5c; 16 * blocks];
    p[0] = 0x45;
    p[1] = n as u8;
    p[2] = (n >> 8) as u8;
    p
}

fn buffer(plain: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 16 + plain.len() + 16];
    b[16..16 + plain.len()].copy_from_slice(plain);
    b
}

/// The script: one byte an operation, some followed by one argument byte.
fn handles(d: &[u8]) {
    let mut tx_side = sessions(Role::Initiator, SENDER, RECEIVER);
    let mut rx_side = sessions(Role::Responder, RECEIVER, SENDER);
    let tx: Vec<TxLane> = (0..LANES)
        .map(|l| {
            tx_side
                .get(Slot::Current)
                .and_then(|s| s.tx_lane(l))
                .expect("a sending handle")
        })
        .collect();
    let drops = Arc::new(AtomicU64::new(0));
    let rx: Vec<RxLane> = (0..LANES)
        .map(|l| {
            rx_side
                .get(Slot::Current)
                .and_then(|s| s.rx_lane(l, [0x77; 16], Arc::clone(&drops)))
                .expect("a receiving handle")
        })
        .collect();
    let mut sent: Vec<Sent> = Vec::new();
    let mut issued: HashSet<(u8, u64)> = HashSet::new();
    // (lane, phase) -> when its first packet was sealed (or its first block reserved).
    let mut phase_first: HashMap<(u8, u8), u64> = HashMap::new();
    let mut blocks: Vec<(SealBlock, u8, u64)> = Vec::new();
    let mut reference = Reference::default();
    let mut now = 0u64;
    let mut it = d.iter().copied();

    let mut record = |b: Vec<u8>, lane: u8, plain: Vec<u8>, when: u64, sent: &mut Vec<Sent>| {
        let counter = u64::from_le_bytes(b[8..16].try_into().expect("8 bytes"));
        let phase = b[3];
        assert!(
            issued.insert((lane, counter)),
            "lane {lane} counter {counter} sealed twice"
        );
        let first = *phase_first.entry((lane, phase)).or_insert(when);
        assert!(
            when - first < PHASE_MAX_MS,
            "lane {lane} phase {phase} sealed at {when}, its first at {first}"
        );
        sent.push(Sent {
            bytes: b,
            lane,
            counter,
            phase,
            plain,
        });
    };

    while let Some(op) = it.next() {
        let arg = usize::from(it.next().unwrap_or(0));
        match op % 9 {
            // A packet through a lane's handle.
            0 if sent.len() < MAX_SENT => {
                let lane = (arg % 2) as u8;
                let plain = plaintext(sent.len(), 1 + arg % 3);
                let mut b = buffer(&plain);
                let r = tx[usize::from(lane)]
                    .lock()
                    .ok()
                    .map(|mut g| g.seal_in_place(&P, Class::Ip, &mut b, now));
                if let Some(Ok(_)) = r {
                    record(b, lane, plain, now, &mut sent);
                }
            }
            // A block of a lane.
            1 if blocks.len() < MAX_BLOCKS => {
                let lane = (arg % 2) as u8;
                let n = 1 + (arg as u32 * 37) % BLOCK_MAX;
                if let Ok(mut g) = tx[usize::from(lane)].lock()
                    && let Ok(b) = g.reserve(&P, Class::Ip, n, now)
                {
                    hit(Reached::HandleBlock);
                    blocks.push((b, lane, now));
                }
            }
            // A packet from a block.
            2 if !blocks.is_empty() && sent.len() < MAX_SENT => {
                let i = arg % blocks.len();
                let (block, lane, reserved) = &mut blocks[i];
                let plain = plaintext(sent.len(), 1);
                let mut b = buffer(&plain);
                let expect_counter = block.counters().start;
                match block.seal_in_place(&P, &mut b, now) {
                    Ok(c) => {
                        assert_eq!(c, expect_counter, "a block seals its next counter");
                        assert!(now < *reserved + BLOCK_MS, "sealed after the deadline");
                        let lane = *lane;
                        record(b, lane, plain, now, &mut sent);
                    }
                    Err(BlockError::Expired) => {
                        assert!(now >= *reserved + BLOCK_MS);
                        hit(Reached::HandleBlockRefused);
                        blocks.swap_remove(i);
                    }
                    Err(BlockError::UsedUp) => {
                        blocks.swap_remove(i);
                    }
                    Err(e) => panic!("a block refused: {e:?}"),
                }
            }
            // Split a block.
            3 if !blocks.is_empty() && blocks.len() < MAX_BLOCKS => {
                let i = arg % blocks.len();
                let before = blocks[i].0.counters();
                let front = blocks[i].0.split_off_front((arg as u32) % 64);
                let after = blocks[i].0.counters();
                assert_eq!(front.counters().start, before.start);
                assert_eq!(front.counters().end, after.start);
                assert_eq!(after.end, before.end);
                let (lane, reserved) = (blocks[i].1, blocks[i].2);
                blocks.push((front, lane, reserved));
            }
            // Drop a block.
            4 if !blocks.is_empty() => {
                let i = arg % blocks.len();
                blocks.swap_remove(i);
            }
            // Time passes: up to 25.5 s, never past the session's REKEY time (this target
            // has no endpoint to renew it).
            5 => {
                now = (now + arg as u64 * 100).min(110_000);
                rx_side.tick(now);
                tx_side.tick(now);
            }
            // A packet to the receiver, through the handle of its lane, the other lane's
            // handle, or the session's own call.
            6..=8 if !sent.is_empty() => {
                let j = arg % sent.len();
                let s = &sent[j];
                let mut b = s.bytes.clone();
                let forged = op % 9 == 8
                    && it.next().is_some_and(|x| {
                        let at = usize::from(x) % b.len();
                        b[at] ^= 1 + (x >> 1);
                        true
                    });
                let lane = usize::from(s.lane);
                let path = if forged { 0 } else { arg / 7 % 3 };
                // Must be taken: sealed, not taken yet, inside the window, and of the
                // lane's current or next phase (whose keys are always held).
                let must = {
                    let g = rx[lane].lock().expect("live");
                    let p = g.phase().expect("live");
                    (s.phase == p || s.phase == p.wrapping_add(1))
                        && !reference.taken.contains(&(s.lane, s.counter))
                        && reference.in_window(s.lane, s.counter)
                };
                let given = b.clone();
                let taken = match path {
                    0 | 1 => {
                        let other = path == 1;
                        let h = &rx[if other { 1 - lane } else { lane }];
                        let mut g = h.lock().expect("live");
                        match g.open_in_place(&P, &mut b, now) {
                            Opened::Ip { range, heard } => {
                                assert!(!other, "a handle opened another lane's packet");
                                assert!(!forged, "a changed packet was opened");
                                assert_eq!(heard.lane, s.lane);
                                hit(Reached::HandleIp);
                                Some(b[range].to_vec())
                            }
                            Opened::ToEndpoint => {
                                // Another lane's packet, or a header changed into one
                                // that is not this handle's.
                                assert!(other || forged, "a handle sent its own lane's IP away");
                                assert_eq!(b, given, "the datagram is untouched");
                                hit(Reached::HandleToEndpoint);
                                None
                            }
                            Opened::Dropped(_) => None,
                            Opened::Gone => panic!("the session is live"),
                        }
                    }
                    _ => match rx_side.open_in_place(&P, &mut b, now) {
                        Ok((_, o)) => Some(b[o.plaintext].to_vec()),
                        Err(_) => None,
                    },
                };
                match taken {
                    Some(plain) => reference.take(s, &plain),
                    None => {
                        let other = path == 1;
                        assert!(
                            !(must && !forged && !other),
                            "lane {} counter {} phase {} was not taken",
                            s.lane,
                            s.counter,
                            s.phase
                        );
                    }
                }
            }
            _ => {}
        }
    }
    // Every handle of the sessions is gone once they are.
    tx_side.erase_all();
    rx_side.erase_all();
    assert!(tx.iter().all(|h| h.lock().is_err()));
    assert!(rx.iter().all(|h| h.lock().is_err()));
    for (b, _, reserved) in &mut blocks {
        let live = b.remaining() > 0 && now < *reserved + BLOCK_MS;
        let r = b.seal_in_place(&P, &mut buffer(&[0u8; 16]), now);
        if live {
            assert_eq!(
                r,
                Err(BlockError::Gone),
                "a live block of an erased session"
            );
        } else {
            assert!(r.is_err());
        }
    }
}

/// Target 28.
pub fn targets() -> Vec<Target> {
    vec![Target {
        name: "lane_handles",
        what: "two lane handles and four blocks against a reference receiver: no counter twice, one phase a block, the 60 s rule, one replay window, nothing taken that wasn't sealed",
        run: handles,
        seeds: || {
            vec![
                // Seal on both lanes, take each through its handle.
                vec![0, 0, 0, 1, 6, 0, 6, 1],
                // A block, three packets from it, delivered in reverse, one through the
                // endpoint's path, one to the other lane's handle.
                vec![1, 3, 2, 0, 2, 0, 2, 0, 0, 0, 6, 2, 6, 1, 7, 14, 6, 7, 7, 1],
                // Two blocks, a split, a drop, time past a block's deadline.
                vec![1, 2, 1, 5, 3, 0, 2, 1, 4, 0, 2, 0, 5, 20, 2, 0, 6, 0, 6, 1],
                // A forgery, then a replay.
                vec![0, 0, 8, 0, 3, 6, 0, 6, 0, 7, 0],
                // Phase moves by time on both lanes, with a block near the end.
                vec![
                    0, 0, 0, 1, 5, 250, 5, 250, 1, 4, 5, 90, 2, 0, 5, 9, 2, 0, 0, 0, 0, 1, 6, 0, 6,
                    1, 6, 2, 6, 3, 6, 4,
                ],
            ]
        },
        shape: Shape {
            fields: &[(0, 1), (1, 1), (2, 1), (3, 1)],
            lengths: &[4, 16, 64, 256],
            max_len: 1024,
        },
        max_alloc: 16 * 1024 * 1024,
    }]
}
