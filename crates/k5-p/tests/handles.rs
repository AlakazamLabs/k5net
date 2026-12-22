//! Lane handles and counter blocks (`k5p::handle`): erasure reaches a lane held through a
//! handle and a live block (tests 1 to 7), the rules of blocks (8 to 12), handles against
//! the endpoint's own calls (13 to 17), and the lanes per peer (21). Test 15 is a unit
//! test in `src/session.rs` (it sets the failed-tag count near the limit, which can't be
//! reached from outside).

mod common;

use std::collections::VecDeque;

use common::vector;
use k5p::endpoint::*;
use k5p::exchange::{ExchangeRandom, KeyStore};
use k5p::handle::{
    BLOCK_MAX, BLOCK_MS, BlockError, Gone, Opened, RxLane, SealBlock, SealRefused, TxLane,
};
use k5p::handshake::{InitRandom, RespRandom};
use k5p::keys::{Secret, lane_key_for};
use k5p::lane::{PHASE_MAX_MS, PHASE_MAX_PACKETS, RecvDrop, SendLane};
use k5p::responder::{OpenGate, ResponderRandom, Source};
use k5p::session::{Kind, Slot};
use k5p::wire::Class;
use k5p_crypto::{AeadAlg, Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];

fn source() -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[192, 0, 2, 1]);
    Source { addr, port: 51820 }
}

/// Entropy that never runs out: every value is different and none is random.
#[derive(Default)]
struct Counting {
    n: u32,
}

impl Counting {
    fn bytes<const N: usize>(&mut self, salt: u8) -> [u8; N] {
        self.n += 1;
        let mut out = [salt; N];
        out[4..8].copy_from_slice(&self.n.to_le_bytes());
        out
    }
}

impl Entropy for Counting {
    fn init(&mut self) -> InitRandom {
        let e_i = Zeroizing::new(self.bytes(0xE1));
        let kem_seed = Zeroizing::new(self.bytes(0xE2));
        InitRandom {
            sender_index: 0x1000_0000 + self.n,
            e_i,
            kem_seed,
        }
    }

    fn responder(&mut self) -> ResponderRandom {
        let e_r = Zeroizing::new(self.bytes(0xE3));
        let kem_randomness = Zeroizing::new(self.bytes(0xE4));
        ResponderRandom {
            resp: RespRandom {
                sender_index: 0x2000_0000 + self.n,
                e_r,
                kem_randomness,
            },
            cookie_nonce: self.bytes(0xE5),
        }
    }

    fn exchange(&mut self) -> ExchangeRandom {
        let xid = self.bytes(0xE6);
        ExchangeRandom {
            xid,
            kem_randomness: Zeroizing::new(self.bytes(0xE7)),
        }
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        (
            Zeroizing::new(self.bytes(0xE8)),
            Zeroizing::new(self.bytes(0xE9)),
        )
    }

    fn jitter(&mut self) -> u8 {
        0
    }
}

struct Who {
    peer_id: [u8; 16],
    secret: [u8; 32],
    kem_seed: [u8; 64],
}

fn who(a: bool) -> Who {
    let ids = vector("v01-restricted");
    let name = if a { "initiator" } else { "responder" };
    Who {
        peer_id: ids.get("identities").get(name).get("peer_id").array(),
        secret: if a { [0x01; 32] } else { [0x02; 32] },
        kem_seed: if a { [0x06; 64] } else { [0x07; 64] },
    }
}

fn member(w: &Who) -> Member {
    Member::new(
        w.peer_id,
        P.dh_public(&w.secret),
        Box::new(P.kem_keygen(&w.kem_seed).ek),
    )
}

fn endpoint(w: &Who, entropy: &mut dyn Entropy) -> Endpoint<OpenGate> {
    let me = Identity {
        peer_id: w.peer_id,
        network_id: NETWORK,
        static_secret: Zeroizing::new(w.secret),
        kem: P.kem_keygen(&w.kem_seed),
        hub: false,
    };
    let mut e = Endpoint::new(&P, me, Config::default(), OpenGate, entropy, 0);
    e.set_roster(7, [0x1A; 8]);
    e
}

/// Two endpoints that know each other, and the datagrams each has yet to send.
struct Pair {
    a: Endpoint<OpenGate>,
    b: Endpoint<OpenGate>,
    a_id: [u8; 16],
    b_id: [u8; 16],
    a_entropy: Counting,
    b_entropy: Counting,
    a_out: VecDeque<Vec<u8>>,
    b_out: VecDeque<Vec<u8>>,
    a_events: Vec<Event>,
    b_events: Vec<Event>,
}

impl Pair {
    fn new() -> Self {
        let (wa, wb) = (who(true), who(false));
        let (mut a_entropy, mut b_entropy) = (Counting::default(), Counting::default());
        let mut a = endpoint(&wa, &mut a_entropy);
        let mut b = endpoint(&wb, &mut b_entropy);
        a.set_member(member(&wb), KeyStore::default());
        b.set_member(member(&wa), KeyStore::default());
        Pair {
            a,
            b,
            a_id: wa.peer_id,
            b_id: wb.peer_id,
            a_entropy,
            b_entropy,
            a_out: VecDeque::new(),
            b_out: VecDeque::new(),
            a_events: Vec::new(),
            b_events: Vec::new(),
        }
    }

    fn a_to_b(&mut self, now: u64) {
        let bytes = self.a_out.pop_front().expect("A has a datagram");
        let out = self
            .b
            .datagram_in(&P, &bytes, source(), now, &mut self.b_entropy);
        self.b_out.extend(out.send.into_iter().map(|d| d.bytes));
        self.b_events.extend(out.events);
    }

    fn b_to_a(&mut self, now: u64) {
        let bytes = self.b_out.pop_front().expect("B has a datagram");
        let out = self
            .a
            .datagram_in(&P, &bytes, source(), now, &mut self.a_entropy);
        self.a_out.extend(out.send.into_iter().map(|d| d.bytes));
        self.a_events.extend(out.events);
    }

    fn settle(&mut self, now: u64) {
        let mut rounds = 0;
        while !self.a_out.is_empty() || !self.b_out.is_empty() {
            if !self.a_out.is_empty() {
                self.a_to_b(now);
            }
            if !self.b_out.is_empty() {
                self.b_to_a(now);
            }
            rounds += 1;
            assert!(rounds < 1_000, "the two endpoints never stop talking");
        }
    }

    fn a_connects(&mut self, now: u64) {
        let mut out = Output::default();
        self.a
            .connect(&P, &self.b_id, now, &mut self.a_entropy, &mut out)
            .expect("A starts a handshake");
        self.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    }

    fn b_connects(&mut self, now: u64) {
        let mut out = Output::default();
        self.b
            .connect(&P, &self.a_id, now, &mut self.b_entropy, &mut out)
            .expect("B starts a handshake");
        self.b_out.extend(out.send.into_iter().map(|d| d.bytes));
    }

    /// A's current session's index, and B's.
    fn indexes(&self) -> (u32, u32) {
        let (a, ka) = self
            .a
            .session(&self.b_id, Slot::Current)
            .expect("A: normal");
        let (b, kb) = self
            .b
            .session(&self.a_id, Slot::Current)
            .expect("B: normal");
        assert_eq!((ka, kb), (Kind::Normal, Kind::Normal));
        (a, b)
    }

    fn a_tx(&self, lane: u8) -> TxLane {
        self.a.tx_lane(&self.b_id, lane).expect("A's sending lane")
    }

    fn b_rx(&self, lane: u8) -> RxLane {
        let (_, b) = self.indexes();
        self.b.rx_lane(b, lane).expect("B's receiving lane")
    }

    /// A seals through its endpoint call; what that call sent besides is returned too.
    fn a_seals(
        &mut self,
        lane: u8,
        packet: &mut [u8],
        now: u64,
    ) -> (Result<Sealed, Refused>, Output) {
        let mut out = Output::default();
        let r = self.a.seal_ip_in_place(
            &P,
            &self.b_id,
            Class::Ip,
            lane,
            packet,
            now,
            &mut self.a_entropy,
            &mut out,
        );
        (r, out)
    }

    /// B takes a datagram through its endpoint call.
    fn b_takes(&mut self, datagram: &mut [u8], now: u64) -> (Option<OpenedIp>, Output) {
        let mut out = Output::default();
        let r =
            self.b
                .datagram_in_place(&P, datagram, source(), now, &mut self.b_entropy, &mut out);
        (r, out)
    }
}

/// First contact, run to the end: a normal session at each end, 2 lanes (the default).
fn connected() -> Pair {
    let mut pair = Pair::new();
    pair.a_connects(0);
    pair.settle(0);
    pair.a_events.clear();
    pair.b_events.clear();
    pair
}

/// A transport packet's buffer holding an IPv4-looking plaintext of `blocks` 16-byte
/// blocks, every byte after the first `fill`.
fn packet(blocks: usize, fill: u8) -> Vec<u8> {
    let mut p = vec![fill; 16 + 16 * blocks + 16];
    p[16] = 0x45;
    p
}

fn seal_h(h: &TxLane, fill: u8, now: u64) -> Vec<u8> {
    let mut p = packet(2, fill);
    h.lock()
        .expect("live")
        .seal_in_place(&P, Class::Ip, &mut p, now)
        .expect("sealed");
    p
}

fn seal_b(block: &mut SealBlock, fill: u8, now: u64) -> Vec<u8> {
    let mut p = packet(2, fill);
    block.seal_in_place(&P, &mut p, now).expect("sealed");
    p
}

fn open_h(h: &RxLane, mut p: Vec<u8>, now: u64) -> Opened {
    h.lock().expect("live").open_in_place(&P, &mut p, now)
}

fn counter_of(p: &[u8]) -> u64 {
    u64::from_le_bytes(p[8..16].try_into().expect("8 bytes"))
}

fn is_ip(o: &Opened) -> bool {
    matches!(o, Opened::Ip { .. })
}

/// Whether an output holds a handshake's first message (no session sealed it).
fn starts_handshake(out: &Output) -> bool {
    out.send.iter().any(|d| d.session.is_none())
}

/// Whether an output holds an empty transport packet (a keepalive).
fn has_keepalive(out: &Output) -> bool {
    out.send
        .iter()
        .any(|d| d.session.is_some() && d.bytes.len() == 32)
}

// ---------------------------------------------------------------------------------
// Erasure (tests 1 to 7)
// ---------------------------------------------------------------------------------

/// Tests 1 and 6: B's previous receiving key on a lane it opens through a handle is gone
/// 3 seconds after the first packet under the current one, while A holds a live block of
/// the old phase; the handle stays usable (only that key went), and a late packet of the
/// old phase is then dropped before any cryptography.
#[test]
fn t1_the_previous_receiving_key_is_gone_three_seconds_on_through_a_handle() {
    let mut pair = connected();
    let (tx, rx) = (pair.a_tx(1), pair.b_rx(1));
    let p0 = seal_h(&tx, 1, 1_000);
    assert_eq!(p0[3], 0, "phase 0");
    assert!(is_ip(&open_h(&rx, p0, 1_000)));
    // A block of phase 0, live from here on.
    let mut block = tx
        .lock()
        .expect("live")
        .reserve(&P, Class::Ip, 4, 1_000)
        .expect("a block");
    let late1 = seal_b(&mut block, 2, 1_500);
    let late2 = seal_b(&mut block, 3, 1_600);
    assert_eq!((late1[3], late2[3]), (0, 0));
    // 60 s after the phase's first packet, A's lane moves to phase 1.
    let p1 = seal_h(&tx, 4, 61_000);
    assert_eq!(p1[3], 1, "phase 1");
    assert!(is_ip(&open_h(&rx, p1, 61_000)));
    assert!(rx.lock().expect("live").has_previous_key());
    assert_eq!(
        pair.b.previous_lane_keys(&pair.a_id, Slot::Current),
        Some(1)
    );
    // Within the 3 s the previous key opens a late packet.
    assert!(is_ip(&open_h(&rx, late1, 62_000)));
    // At 3 s the endpoint's tick erases it, under the lane's lock.
    assert!(pair.b.next_deadline().is_some_and(|at| at <= 64_000));
    let _ = pair.b.tick(&P, 64_000, &mut pair.b_entropy);
    assert_eq!(
        pair.b.previous_lane_keys(&pair.a_id, Slot::Current),
        Some(0)
    );
    let mut guard = rx.lock().expect("the lane itself lives on");
    assert!(!guard.has_previous_key());
    let mut late2 = late2;
    assert_eq!(
        guard.open_in_place(&P, &mut late2, 64_000),
        Opened::Dropped(RecvDrop::Phase)
    );
    drop(guard);
    assert!(is_ip(&open_h(&rx, seal_h(&tx, 5, 64_000), 64_000)));
    drop(block);
}

/// Test 2: and after 8192 packets accepted under the current key, some of them sealed
/// from a live block, well before the 3 seconds.
#[test]
fn t2_the_previous_receiving_key_is_gone_after_8192_packets_under_the_current_one() {
    let pair = connected();
    let (tx, rx) = (pair.a_tx(1), pair.b_rx(1));
    assert!(is_ip(&open_h(&rx, seal_h(&tx, 1, 1_000), 1_000)));
    let mut old = tx
        .lock()
        .expect("live")
        .reserve(&P, Class::Ip, 2, 1_000)
        .expect("a block of phase 0");
    let late = seal_b(&mut old, 2, 1_100);
    let now = 61_000;
    let first = seal_h(&tx, 3, now);
    assert_eq!(first[3], 1);
    assert!(is_ip(&open_h(&rx, first, now)));
    let mut block = tx
        .lock()
        .expect("live")
        .reserve(&P, Class::Ip, BLOCK_MAX, now)
        .expect("a block of phase 1");
    let mut accepted = 1;
    while block.remaining() > 0 {
        assert!(is_ip(&open_h(&rx, seal_b(&mut block, 4, now), now)));
        accepted += 1;
    }
    let mut guard = rx.lock().expect("live");
    while accepted < 8191 {
        let mut p = packet(1, 5);
        tx.lock()
            .expect("live")
            .seal_in_place(&P, Class::Ip, &mut p, now)
            .expect("sealed");
        assert!(is_ip(&guard.open_in_place(&P, &mut p, now)));
        accepted += 1;
    }
    assert!(guard.has_previous_key(), "8191 under the current key");
    let mut p = packet(1, 6);
    tx.lock()
        .expect("live")
        .seal_in_place(&P, Class::Ip, &mut p, now)
        .expect("sealed");
    assert!(is_ip(&guard.open_in_place(&P, &mut p, now)));
    assert!(!guard.has_previous_key(), "gone at 8192");
    let mut late = late;
    assert_eq!(
        guard.open_in_place(&P, &mut late, now),
        Opened::Dropped(RecvDrop::Phase)
    );
}

/// Tests 3 and 6: at `REJECT_AFTER` a session's keys are gone at both ends: every handle
/// of it answers `Gone`, a live block of it refuses and lets go of its key, and once it
/// has, the phase key is held by nothing.
#[test]
fn t3_a_sessions_keys_are_gone_at_reject_after_with_handles_and_a_live_block() {
    let mut pair = connected();
    let (tx, rx) = (pair.a_tx(1), pair.b_rx(1));
    let (a_index, _) = pair.indexes();
    let a_rx = pair.a.rx_lane(a_index, 1).expect("A's receiving lane");
    assert!(is_ip(&open_h(&rx, seal_h(&tx, 1, 179_000), 179_000)));
    let mut block = tx
        .lock()
        .expect("live")
        .reserve(&P, Class::Ip, 8, 179_500)
        .expect("a block");
    let watch = tx.lock().expect("live").key_watch().expect("a key");
    assert!(is_ip(&open_h(&rx, seal_b(&mut block, 2, 179_600), 179_600)));
    assert!(watch.is_held());

    let _ = pair.a.tick(&P, 180_000, &mut pair.a_entropy);
    let _ = pair.b.tick(&P, 180_000, &mut pair.b_entropy);
    assert!(pair.a.session(&pair.b_id, Slot::Current).is_none());
    assert!(pair.b.session(&pair.a_id, Slot::Current).is_none());
    assert!(tx.lock().is_err(), "A's sending handle");
    assert!(a_rx.lock().is_err(), "A's receiving handle");
    assert!(rx.lock().is_err(), "B's receiving handle");
    assert!(pair.a.tx_lane(&pair.b_id, 1).is_none());
    // The stated bound: the lane's own copy is wiped; the block still references the
    // phase key until its next call (or its drop), within BLOCK_MS of its reservation.
    assert!(watch.is_held(), "the live block's reference");
    let mut p = packet(2, 3);
    let before = p.clone();
    assert_eq!(
        block.seal_in_place(&P, &mut p, 180_001),
        Err(BlockError::Gone)
    );
    assert_eq!(p, before, "left as it was");
    assert!(!watch.is_held(), "the refusal let the key go");
    assert_eq!(block.remaining(), 0);
}

/// Tests 4 and 6: both restricted sessions of a first contact made at once (one in each
/// slot) are gone, at each end, when a normal session is Established there;
/// a receiving handle of each answers `Gone`. (A restricted session has no sending
/// handle: `tx_lane` gives the current normal session only, so no block of one exists.)
#[test]
fn t4_both_restricted_sessions_are_gone_when_a_normal_one_is_established() {
    let mut pair = Pair::new();
    pair.b_entropy = Counting { n: 1_000 };
    pair.a_connects(0);
    pair.b_connects(0);
    let mut handles: Option<Vec<RxLane>> = None;
    let mut rounds = 0;
    while !pair.a_out.is_empty() || !pair.b_out.is_empty() {
        if !pair.a_out.is_empty() {
            pair.a_to_b(0);
        }
        if !pair.b_out.is_empty() {
            pair.b_to_a(0);
        }
        let both = |e: &Endpoint<OpenGate>, peer: &[u8; 16]| match (
            e.session(peer, Slot::RestrictedMine),
            e.session(peer, Slot::RestrictedTheirs),
        ) {
            (Some((m, _)), Some((t, _))) => Some((m, t)),
            _ => None,
        };
        if handles.is_none()
            && let (Some((am, at)), Some((bm, bt))) =
                (both(&pair.a, &pair.b_id), both(&pair.b, &pair.a_id))
        {
            assert!(pair.a.tx_lane(&pair.b_id, 0).is_none(), "no sending handle");
            let hs = vec![
                pair.a.rx_lane(am, 0).expect("A, mine"),
                pair.a.rx_lane(at, 0).expect("A, theirs"),
                pair.b.rx_lane(bm, 0).expect("B, mine"),
                pair.b.rx_lane(bt, 0).expect("B, theirs"),
            ];
            assert!(hs.iter().all(|h| h.lock().is_ok()), "live while restricted");
            handles = Some(hs);
        }
        rounds += 1;
        assert!(rounds < 1_000);
    }
    let handles = handles.expect("both slots were filled at each end");
    pair.indexes();
    assert!(
        Slot::RESTRICTED
            .iter()
            .all(|s| pair.a.session(&pair.b_id, *s).is_none()
                && pair.b.session(&pair.a_id, *s).is_none())
    );
    for h in &handles {
        assert_eq!(h.lock().err(), Some(Gone));
    }
}

/// Tests 5 and 6: a peer removed from the roster: its sessions' keys are gone at once,
/// with handles and a live block.
#[test]
fn t5_a_peer_removed_from_the_roster_has_its_keys_gone_at_once() {
    let mut pair = connected();
    let (a_index, _) = pair.indexes();
    let tx0 = pair.a_tx(0);
    let tx1 = pair.a_tx(1);
    let a_rx = pair.a.rx_lane(a_index, 1).expect("A's receiving lane");
    let mut block = tx1
        .lock()
        .expect("live")
        .reserve(&P, Class::Ip, 16, 5_000)
        .expect("a block");
    let watch = block.key_watch();
    seal_b(&mut block, 1, 5_000);
    pair.a.remove_member(&pair.b_id);
    for h in [&tx0, &tx1] {
        assert!(h.lock().is_err());
    }
    assert!(a_rx.lock().is_err());
    assert!(pair.a.rx_lane(a_index, 1).is_none());
    assert!(
        watch.is_held(),
        "the block's reference, until its next call"
    );
    let mut p = packet(2, 2);
    assert_eq!(
        block.seal_in_place(&P, &mut p, 5_001),
        Err(BlockError::Gone)
    );
    assert!(!watch.is_held());
}

/// Test 7: a sending phase key is gone once the lane has moved on and its last block is
/// dropped; before that a live block still seals under it, and the receiver opens that.
#[test]
fn t7_a_sending_phase_key_lives_exactly_as_long_as_its_last_block() {
    let pair = connected();
    let (tx, rx) = (pair.a_tx(1), pair.b_rx(1));
    let now = 2_000;
    assert!(is_ip(&open_h(&rx, seal_h(&tx, 1, now), now)));
    let mut guard = tx.lock().expect("live");
    let phase0 = guard.key_watch().expect("a key");
    // Fill phase 0 to exactly 2^22 packets with blocks, keeping the last one.
    let mut last = None;
    while guard.sent_in_phase().expect("live") + u64::from(BLOCK_MAX) <= PHASE_MAX_PACKETS {
        last = Some(
            guard
                .reserve(&P, Class::Ip, BLOCK_MAX, now)
                .expect("a block"),
        );
    }
    let mut last = last.expect("at least one");
    let rest = PHASE_MAX_PACKETS - guard.sent_in_phase().expect("live");
    if rest > 0 {
        last = guard
            .reserve(&P, Class::Ip, rest as u32, now)
            .expect("the rest");
    }
    assert_eq!(guard.sent_in_phase(), Some(PHASE_MAX_PACKETS));
    assert_eq!(guard.phase(), Some(0));
    // The next packet moves the lane to phase 1.
    let mut p = packet(2, 2);
    guard
        .seal_in_place(&P, Class::Ip, &mut p, now)
        .expect("sealed");
    assert_eq!((p[3], guard.phase()), (1, Some(1)));
    drop(guard);
    assert!(phase0.is_held(), "the live block holds phase 0's key");
    let old = seal_b(&mut last, 3, now + 10);
    assert_eq!(old[3], 0, "still sealed in phase 0");
    assert!(is_ip(&open_h(&rx, old, now + 10)));
    assert!(is_ip(&open_h(&rx, p, now + 10)));
    drop(last);
    assert!(!phase0.is_held(), "gone with the last block");
}

// ---------------------------------------------------------------------------------
// Blocks (tests 8 to 12)
// ---------------------------------------------------------------------------------

/// Test 8: `reserve` refuses more than 1024 counters, and none.
#[test]
fn t8_reserve_refuses_more_than_1024() {
    let pair = connected();
    let tx = pair.a_tx(0);
    let mut g = tx.lock().expect("live");
    let before = g.next_counter();
    assert_eq!(
        g.reserve(&P, Class::Ip, BLOCK_MAX + 1, 1_000).err(),
        Some(SealRefused::BlockSize)
    );
    assert_eq!(
        g.reserve(&P, Class::Ip, 0, 1_000).err(),
        Some(SealRefused::BlockSize)
    );
    assert_eq!(g.next_counter(), before, "nothing reserved");
    let b = g.reserve(&P, Class::Ip, BLOCK_MAX, 1_000).expect("1024");
    assert_eq!(b.remaining(), BLOCK_MAX);
    assert_eq!(
        g.reserve(&P, Class::Stream, 1, 1_000).err(),
        Some(SealRefused::NotAllowed)
    );
}

/// Test 9: a block refuses 1 second after it was reserved, and lets go of its key.
#[test]
fn t9_a_block_refuses_after_one_second() {
    let pair = connected();
    let (tx, rx) = (pair.a_tx(1), pair.b_rx(1));
    let mut b = tx
        .lock()
        .expect("live")
        .reserve(&P, Class::Ip, 10, 5_000)
        .expect("a block");
    let watch = b.key_watch();
    assert!(is_ip(&open_h(
        &rx,
        seal_b(&mut b, 1, 5_000 + BLOCK_MS - 1),
        6_000
    )));
    let mut p = packet(1, 2);
    let before = p.clone();
    assert_eq!(
        b.seal_in_place(&P, &mut p, 5_000 + BLOCK_MS),
        Err(BlockError::Expired)
    );
    assert_eq!(p, before);
    assert_eq!(b.remaining(), 0);
    assert_eq!(b.seal_in_place(&P, &mut p, 5_000), Err(BlockError::Expired));
    drop(tx);
    // The lane still holds the phase key; the block no longer does.
    assert!(watch.is_held());
    let mut unpadded = vec![0u8; 16 + 15 + 16];
    let mut fresh = pair
        .a_tx(1)
        .lock()
        .expect("live")
        .reserve(&P, Class::Ip, 1, 7_000)
        .expect("a block");
    assert_eq!(
        fresh.seal_in_place(&P, &mut unpadded, 7_000),
        Err(BlockError::Unpadded)
    );
    assert_eq!(fresh.remaining(), 1, "an unpadded packet uses nothing");
}

/// Test 10: a block reserved near the end of a phase is all one phase, and no packet of
/// a phase is sealed 60 seconds or more after the phase's first, with the clock driven
/// across the boundary for each offset of the reservation.
#[test]
fn t10_a_block_near_the_end_of_a_phase_is_all_one_phase() {
    for offset in [
        57_000,
        PHASE_MAX_MS - BLOCK_MS - 1,
        PHASE_MAX_MS - BLOCK_MS,
        PHASE_MAX_MS - BLOCK_MS + 1,
        PHASE_MAX_MS - 1,
    ] {
        let pair = connected();
        let (tx, rx) = (pair.a_tx(1), pair.b_rx(1));
        let start = 3_000;
        // When each phase's first packet was sealed: phase 0's now.
        let mut first_of: Vec<(u8, u64)> = vec![(0, start)];
        assert!(is_ip(&open_h(&rx, seal_h(&tx, 1, start), start)));
        let at = start + offset;
        let mut block = tx
            .lock()
            .expect("live")
            .reserve(&P, Class::Ip, 50, at)
            .expect("a block");
        // Every packet of the block, 20 ms apart, as long as it seals: (phase, when).
        let mut phases = Vec::new();
        let mut t = at;
        loop {
            let mut p = packet(1, 3);
            match block.seal_in_place(&P, &mut p, t) {
                Ok(_) => phases.push((p[3], t)),
                Err(BlockError::UsedUp | BlockError::Expired) => break,
                Err(e) => panic!("{e:?}"),
            }
            t += 20;
        }
        assert_eq!(phases.len(), 50, "offset {offset}: 50 packets in 1 s");
        // Then the home's own packets on after the boundary.
        let mut later = [at + 500, start + PHASE_MAX_MS, start + PHASE_MAX_MS + 10];
        later.sort_unstable();
        for t3 in later {
            let p = seal_h(&tx, 4, t3);
            phases.push((p[3], t3));
        }
        for &(phase, when) in &phases {
            let start_of = match first_of.iter().find(|(p, _)| *p == phase) {
                Some((_, s)) => *s,
                None => {
                    first_of.push((phase, when));
                    when
                }
            };
            assert!(
                when - start_of < PHASE_MAX_MS,
                "offset {offset}: phase {phase} sealed at {when}, its first at {start_of}"
            );
        }
        let block_phases: Vec<u8> = phases.iter().take(50).map(|(p, _)| *p).collect();
        assert!(
            block_phases.windows(2).all(|w| w[0] == w[1]),
            "offset {offset}: one phase in the block"
        );
        let moved = at + BLOCK_MS > start + PHASE_MAX_MS;
        assert_eq!(
            block_phases[0],
            u8::from(moved),
            "offset {offset}: the phase moved first exactly when the block would cross"
        );
    }
}

/// Test 11: counters of a dropped block are never issued again, and they count toward
/// the 2^22 of their phase.
#[test]
fn t11_counters_of_a_dropped_block_are_never_issued_again() {
    let pair = connected();
    let tx = pair.a_tx(1);
    let mut g = tx.lock().expect("live");
    let first = g.next_counter().expect("live");
    let sent = g.sent_in_phase().expect("live");
    let b = g.reserve(&P, Class::Ip, 100, 1_000).expect("a block");
    assert_eq!(b.counters(), first..first + 100);
    drop(b);
    assert_eq!(g.sent_in_phase(), Some(sent + 100));
    let mut p = packet(1, 1);
    g.seal_in_place(&P, Class::Ip, &mut p, 1_000)
        .expect("sealed");
    assert_eq!(counter_of(&p), first + 100, "after the block's counters");
    assert_eq!(g.sent_in_phase(), Some(sent + 101));
    // A split block's halves hold disjoint counters, and both are counted already.
    let mut b = g.reserve(&P, Class::Ip, 10, 1_000).expect("a block");
    let front = b.split_off_front(4);
    assert_eq!(front.counters(), first + 101..first + 105);
    assert_eq!(b.counters(), first + 105..first + 111);
    assert_eq!(g.sent_in_phase(), Some(sent + 111));
}

/// Test 12: two helpers sealing from 4 blocks of one lane, their packets reaching the
/// receiver in the worst order (the highest counter first, then each block from its
/// lowest down): nothing is dropped as stale; then the replay window refuses every one
/// of them again.
#[test]
fn t12_two_helpers_four_blocks_worst_order_nothing_is_stale() {
    let mut pair = connected();
    let tx = pair.a_tx(1);
    let rx = pair.b_rx(1);
    let now = 4_000;
    let blocks: Vec<SealBlock> = {
        let mut g = tx.lock().expect("live");
        (0..4)
            .map(|_| g.reserve(&P, Class::Ip, BLOCK_MAX, now).expect("a block"))
            .collect()
    };
    let mut blocks = blocks.into_iter();
    let (one, two): (Vec<SealBlock>, Vec<SealBlock>) =
        (blocks.by_ref().take(2).collect(), blocks.collect());
    let seal_all = |mut bs: Vec<SealBlock>| -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for b in &mut bs {
            while b.remaining() > 0 {
                let mut p = packet(1, 7);
                b.seal_in_place(&P, &mut p, now).expect("sealed");
                out.push(p);
            }
        }
        out
    };
    let (mut packets, more) = std::thread::scope(|s| {
        let h1 = s.spawn(|| seal_all(one));
        let h2 = s.spawn(|| seal_all(two));
        (h1.join().expect("helper 1"), h2.join().expect("helper 2"))
    });
    packets.extend(more);
    assert_eq!(packets.len(), 4 * BLOCK_MAX as usize);
    // The worst order: the highest counter first, then each block from its lowest up
    // to its highest, the lowest block last.
    packets.sort_by_key(|p| counter_of(p));
    let highest = packets.pop().expect("one");
    let mut order = vec![highest];
    for chunk in packets.chunks(BLOCK_MAX as usize).rev() {
        order.extend(chunk.iter().cloned());
    }
    let mut g = rx.lock().expect("live");
    let mut opened = 0;
    for p in &order {
        let mut q = p.clone();
        match g.open_in_place(&P, &mut q, now) {
            Opened::Ip { .. } => opened += 1,
            other => panic!("counter {}: {other:?}", counter_of(p)),
        }
    }
    assert_eq!(opened, 4 * BLOCK_MAX as usize, "nothing stale");
    drop(g);
    // The endpoint's own call shares the window: every one is a replay there.
    let before = pair.b.counters().dropped;
    for p in order.iter().take(16) {
        let mut q = p.clone();
        assert!(pair.b_takes(&mut q, now).0.is_none());
    }
    assert_eq!(pair.b.counters().dropped, before + 16);
}

/// Contract 7: four blocks reserved, then the phase moves on, and 4,000 packets of the
/// new phase reach the receiver before any of the blocks' packets. All of the blocks'
/// packets are still accepted: they are inside the replay window, and the key of their
/// phase is kept for 8192 packets accepted under the new one. One block packet held back
/// until after that is dropped: the bound is real.
#[test]
fn t22_blocks_sealed_before_a_phase_change_and_delivered_after_it_are_accepted() {
    let pair = connected();
    let (tx, rx) = (pair.a_tx(1), pair.b_rx(1));
    let start = 3_000;
    assert!(is_ip(&open_h(&rx, seal_h(&tx, 1, start), start)));
    // Four blocks of the first phase, sealed at once and not yet sent.
    let reserved = start + 100;
    let mut held: Vec<Vec<u8>> = Vec::new();
    {
        let mut blocks: Vec<SealBlock> = {
            let mut g = tx.lock().expect("live");
            (0..4)
                .map(|_| {
                    g.reserve(&P, Class::Ip, BLOCK_MAX, reserved)
                        .expect("a block")
                })
                .collect()
        };
        for b in &mut blocks {
            while b.remaining() > 0 {
                held.push(seal_b(b, 7, reserved));
            }
        }
    }
    assert_eq!(held.len(), 4 * BLOCK_MAX as usize);
    let old_phase = held[0][3];
    // The phase's 60 seconds end: the lane's next packets are of the next phase.
    let later = start + PHASE_MAX_MS;
    let new_phase = |n: usize, at: u64| -> Vec<Vec<u8>> {
        let mut g = tx.lock().expect("live");
        (0..n)
            .map(|_| {
                let mut p = packet(2, 9);
                g.seal_in_place(&P, Class::Ip, &mut p, at).expect("sealed");
                p
            })
            .collect()
    };
    let first = new_phase(4_000, later);
    assert_ne!(first[0][3], old_phase, "the phase moved on");
    let mut g = rx.lock().expect("live");
    for p in &first {
        let mut q = p.clone();
        assert!(is_ip(&g.open_in_place(&P, &mut q, later)));
    }
    assert!(g.has_previous_key());
    // The blocks' packets now, all but the last one.
    let last = held.pop().expect("one");
    for p in &held {
        let mut q = p.clone();
        match g.open_in_place(&P, &mut q, later + 10) {
            Opened::Ip { .. } => {}
            other => panic!("counter {}: {other:?}", counter_of(p)),
        }
    }
    drop(g);
    // 8192 packets accepted under the new phase: the old key goes, and the packet that
    // was held back is lost.
    let more = new_phase(4_200, later + 20);
    let mut g = rx.lock().expect("live");
    for p in &more {
        let mut q = p.clone();
        assert!(is_ip(&g.open_in_place(&P, &mut q, later + 20)));
    }
    let mut q = last.clone();
    assert!(
        matches!(g.open_in_place(&P, &mut q, later + 30), Opened::Dropped(_)),
        "a block packet that comes after 8192 later ones is dropped"
    );
    assert!(!g.has_previous_key());
}

/// A block refuses once the peer's lease is out, as a sending handle does, and stays
/// ended when the lease is back; the handle seals again then.
#[test]
fn t23_a_block_refuses_once_the_lease_is_out() {
    let mut pair = connected();
    let tx = pair.a_tx(1);
    let rx = pair.b_rx(1);
    let mut block = tx
        .lock()
        .expect("live")
        .reserve(&P, Class::Ip, 16, 5_000)
        .expect("a block");
    seal_b(&mut block, 1, 5_000);
    let mut out_of_lease = member(&who(false));
    out_of_lease.lease_out = true;
    pair.a.set_member(out_of_lease, KeyStore::default());
    assert!(tx.lock().is_err(), "the handle refuses");
    let mut p = packet(2, 2);
    assert_eq!(
        block.seal_in_place(&P, &mut p, 5_001),
        Err(BlockError::Gone)
    );
    assert_eq!(p, packet(2, 2), "the packet is left as it was");
    assert_eq!(block.remaining(), 0);
    pair.a.set_member(member(&who(false)), KeyStore::default());
    let mut p = packet(2, 2);
    assert_eq!(
        block.seal_in_place(&P, &mut p, 5_002),
        Err(BlockError::Gone),
        "an ended block stays ended"
    );
    assert!(is_ip(&open_h(&rx, seal_h(&tx, 3, 5_003), 5_003)));
}

// ---------------------------------------------------------------------------------
// Handles (tests 13 to 17)
// ---------------------------------------------------------------------------------

const N13: usize = 300;

fn payload(lane: u8, i: usize) -> Vec<u8> {
    let mut p = packet(1 + (i % 5), (i as u8).wrapping_mul(7) ^ lane);
    p[17] = lane;
    p
}

/// Test 13: two lanes sealed and opened from two threads at once give exactly the bytes
/// the single-threaded endpoint calls give for the same inputs, lane by lane.
#[test]
fn t13_two_lanes_on_two_threads_match_the_single_threaded_calls_byte_for_byte() {
    let now = 5_000;
    // The endpoint's own calls, one thread, the lanes interleaved.
    let mut x = connected();
    let mut x_sealed: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
    for i in 0..N13 {
        for lane in 0..2u8 {
            let mut p = payload(lane, i);
            let (r, out) = x.a_seals(lane, &mut p, now);
            r.expect("sealed");
            assert!(out.send.is_empty());
            x_sealed[usize::from(lane)].push(p);
        }
    }
    let mut x_opened: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
    for i in 0..N13 {
        for (lane, sealed) in x_sealed.iter().enumerate() {
            let mut p = sealed[i].clone();
            let (r, _) = x.b_takes(&mut p, now);
            let r = r.expect("an IP packet");
            x_opened[lane].push(p[r.plaintext].to_vec());
        }
    }

    // The same through handles, one thread a lane, sealing and then opening at once.
    let y = connected();
    let txs = [y.a_tx(0), y.a_tx(1)];
    let rxs = [y.b_rx(0), y.b_rx(1)];
    let run = |lane: u8| -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let tx = &txs[usize::from(lane)];
        let rx = &rxs[usize::from(lane)];
        let mut sealed = Vec::new();
        for batch in (0..N13).collect::<Vec<_>>().chunks(32) {
            let mut g = tx.lock().expect("live");
            for &i in batch {
                let mut p = payload(lane, i);
                g.seal_in_place(&P, Class::Ip, &mut p, now).expect("sealed");
                sealed.push(p);
            }
        }
        let mut opened = Vec::new();
        for batch in sealed.chunks(32) {
            let mut g = rx.lock().expect("live");
            for p in batch {
                let mut q = p.clone();
                match g.open_in_place(&P, &mut q, now) {
                    Opened::Ip { range, heard } => {
                        assert_eq!(heard.lane, lane);
                        opened.push(q[range].to_vec());
                    }
                    other => panic!("lane {lane}: {other:?}"),
                }
            }
        }
        (sealed, opened)
    };
    let (l0, l1) = std::thread::scope(|s| {
        let a = s.spawn(|| run(0));
        let b = s.spawn(|| run(1));
        (a.join().expect("lane 0"), b.join().expect("lane 1"))
    });
    assert_eq!(l0.0, x_sealed[0], "lane 0 sealed");
    assert_eq!(l1.0, x_sealed[1], "lane 1 sealed");
    assert_eq!(l0.1, x_opened[0], "lane 0 opened");
    assert_eq!(l1.1, x_opened[1], "lane 1 opened");
    for (i, opened) in x_opened[1].iter().enumerate() {
        let sent = payload(1, i);
        assert_eq!(&opened[..], &sent[16..sent.len() - 16]);
    }
}

/// The first tick at or after `from`, every 100 ms up to `to`, at which `f` is true.
fn first_tick(
    e: &mut Endpoint<OpenGate>,
    entropy: &mut Counting,
    from: u64,
    to: u64,
    f: impl Fn(&Output) -> bool,
) -> Option<u64> {
    let mut t = from;
    while t <= to {
        let out = e.tick(&P, t, entropy);
        if f(&out) {
            return Some(t);
        }
        t += 100;
    }
    None
}

/// Ticks both ends at `t`, keeping nothing: what was owed before a scenario goes out.
fn drain(pair: &mut Pair, t: u64) {
    let _ = pair.a.tick(&P, t, &mut pair.a_entropy);
    let _ = pair.b.tick(&P, t, &mut pair.b_entropy);
}

/// Test 14: `DEAD_AFTER`, `KEEPALIVE_AFTER` and `REKEY_AFTER` fire at the same times, to
/// within one tick, when the traffic goes through handles as when it goes through the
/// endpoint's calls; a probe arms neither.
#[test]
fn t14_the_timers_fire_at_the_same_times_through_handles() {
    // DEAD_AFTER: one packet sent at 12 s, nothing heard.
    let dead = |through_handle: bool| {
        let mut pair = connected();
        drain(&mut pair, 11_000);
        if through_handle {
            seal_h(&pair.a_tx(0), 1, 12_000);
        } else {
            let mut p = packet(1, 1);
            let (r, out) = pair.a_seals(0, &mut p, 12_000);
            r.expect("sealed");
            assert!(out.send.is_empty());
        }
        first_tick(
            &mut pair.a,
            &mut pair.a_entropy,
            12_100,
            40_000,
            starts_handshake,
        )
    };
    let (d_ep, d_h) = (dead(false), dead(true));
    assert_eq!(d_ep, Some(27_000), "15 s after");
    assert!(d_h.is_some_and(|h| h.abs_diff(27_000) <= 100), "{d_h:?}");

    // KEEPALIVE_AFTER: one packet received at 12 s, nothing sent.
    let keepalive = |through_handle: bool| {
        let mut pair = connected();
        drain(&mut pair, 11_000);
        let mut p = packet(1, 2);
        let (r, _) = pair.a_seals(0, &mut p, 12_000);
        r.expect("sealed");
        if through_handle {
            assert!(is_ip(&open_h(&pair.b_rx(0), p, 12_000)));
        } else {
            assert!(pair.b_takes(&mut p, 12_000).0.is_some());
        }
        first_tick(
            &mut pair.b,
            &mut pair.b_entropy,
            12_100,
            40_000,
            has_keepalive,
        )
    };
    let (k_ep, k_h) = (keepalive(false), keepalive(true));
    assert_eq!(k_ep, Some(22_000), "10 s after");
    assert!(k_h.is_some_and(|h| h.abs_diff(22_000) <= 100), "{k_h:?}");

    // REKEY_AFTER: the initiator sends at 121 s; the endpoint's call starts the handshake
    // in that call, a handle's at the next tick.
    let rekey = |through_handle: bool| {
        let mut pair = connected();
        // Keep the session heard, so that nothing but age starts a handshake. (Up to
        // 110 s: A's keepalives, owed 10 s after B's packets, count as something to send
        // and would start the handshake themselves from 120 s.)
        for t in (10_000..=110_000).step_by(10_000) {
            let mut p = packet(1, 3);
            pair.b
                .seal_ip_in_place(
                    &P,
                    &pair.a_id,
                    Class::Ip,
                    0,
                    &mut p,
                    t,
                    &mut pair.b_entropy,
                    &mut Output::default(),
                )
                .expect("B sends");
            let _ = pair.a.datagram_in_place(
                &P,
                &mut p,
                source(),
                t,
                &mut pair.a_entropy,
                &mut Output::default(),
            );
            let out = pair.a.tick(&P, t, &mut pair.a_entropy);
            assert!(
                !starts_handshake(&out),
                "at {t}: {:?}",
                out.send
                    .iter()
                    .map(|d| (d.session, d.bytes.len(), d.bytes[0]))
                    .collect::<Vec<_>>()
            );
        }
        if through_handle {
            seal_h(&pair.a_tx(0), 4, 121_000);
            first_tick(
                &mut pair.a,
                &mut pair.a_entropy,
                121_000,
                125_000,
                starts_handshake,
            )
        } else {
            let mut p = packet(1, 4);
            let (r, out) = pair.a_seals(0, &mut p, 121_000);
            r.expect("sealed");
            starts_handshake(&out).then_some(121_000)
        }
    };
    let (r_ep, r_h) = (rekey(false), rekey(true));
    assert_eq!(r_ep, Some(121_000));
    assert!(r_h.is_some_and(|h| h.abs_diff(121_000) <= 100), "{r_h:?}");

    // A probe arms neither: sent by A at 12 s, taken by B through its handle (which
    // hands it to the endpoint), and nothing follows from either side.
    let mut pair = connected();
    drain(&mut pair, 11_000);
    let (a_index, _) = pair.indexes();
    let mut out = Output::default();
    pair.a
        .seal_probe(&P, &pair.b_id, a_index, 0, &[0x5a; 64], 12_000, &mut out)
        .expect("a probe");
    let mut probe = out.send.pop().expect("the probe").bytes;
    assert_eq!(
        open_h(&pair.b_rx(0), probe.clone(), 12_000),
        Opened::ToEndpoint
    );
    let (r, got) = pair.b_takes(&mut probe, 12_000);
    assert!(r.is_none() && got.probes.len() == 1);
    assert_eq!(
        first_tick(
            &mut pair.a,
            &mut pair.a_entropy,
            12_100,
            40_000,
            starts_handshake
        ),
        None,
        "no DEAD_AFTER from a probe sent"
    );
    assert_eq!(
        first_tick(
            &mut pair.b,
            &mut pair.b_entropy,
            12_100,
            40_000,
            has_keepalive
        ),
        None,
        "no keepalive owed for a probe received"
    );
}

/// Test 16: a receiving handle answers `ToEndpoint` for a probe, a control frame and an
/// empty packet (and a packet of another lane), with the datagram unchanged, and
/// `datagram_in_place` then takes each.
#[test]
fn t16_what_a_handle_does_not_open_goes_to_the_endpoint_unchanged() {
    let mut pair = connected();
    let (a_index, b_index) = pair.indexes();
    let rx0 = pair.b_rx(0);
    let now = 7_000;

    let mut out = Output::default();
    pair.a
        .seal_probe(&P, &pair.b_id, a_index, 0, &[0x5a; 64], now, &mut out)
        .expect("a probe");
    let probe = out.send.pop().expect("one").bytes;

    let mut out = Output::default();
    pair.a
        .send_control(
            &P,
            &pair.b_id,
            &ControlOut {
                ctype: 0x10,
                body: b"head",
            },
            now,
            &mut pair.a_entropy,
            &mut out,
        )
        .expect("a control frame");
    assert_eq!(out.send.len(), 1);
    let control = out.send.pop().expect("one").bytes;
    assert_eq!((control[1], control[2]), (0, 0), "class 0, lane 0");

    let mut empty = vec![0u8; 32];
    pair.a_seals(0, &mut empty, now).0.expect("an empty packet");
    let mut other_lane = packet(1, 1);
    pair.a_seals(1, &mut other_lane, now).0.expect("lane 1");

    for (what, bytes) in [
        ("probe", probe),
        ("control frame", control),
        ("empty packet", empty),
        ("another lane", other_lane),
    ] {
        let mut held = bytes.clone();
        assert_eq!(
            rx0.lock().expect("live").open_in_place(&P, &mut held, now),
            Opened::ToEndpoint,
            "{what}"
        );
        assert_eq!(held, bytes, "{what}: unchanged");
        let dropped = pair.b.counters().dropped;
        let (ip, got) = pair.b_takes(&mut held, now);
        assert_eq!(pair.b.counters().dropped, dropped, "{what}: accepted");
        match what {
            "probe" => assert_eq!(got.probes.len(), 1),
            "control frame" => {
                assert_eq!(got.heard.len(), 1);
                assert_eq!(got.control.len(), 1);
                assert_eq!(got.control[0].ctype, 0x10);
                assert_eq!(got.control[0].session, b_index);
            }
            "empty packet" => {
                assert_eq!(got.heard.len(), 1);
                assert!(got.heard[0].empty);
            }
            _ => assert!(ip.is_some_and(|o| o.lane == 1)),
        }
    }
}

/// Test 17: the replay window is one: a packet opened through a handle is a replay to
/// `datagram_in_place`, and the other way round.
#[test]
fn t17_the_replay_window_is_one() {
    let mut pair = connected();
    let rx = pair.b_rx(1);
    let tx = pair.a_tx(1);
    let p1 = seal_h(&tx, 1, 8_000);
    let p2 = seal_h(&tx, 2, 8_000);
    assert!(is_ip(&open_h(&rx, p1.clone(), 8_000)));
    let before = pair.b.counters().dropped;
    let mut again = p1.clone();
    assert!(pair.b_takes(&mut again, 8_000).0.is_none());
    assert_eq!(pair.b.counters().dropped, before + 1, "a replay, counted");
    let mut first = p2.clone();
    assert!(pair.b_takes(&mut first, 8_000).0.is_some());
    assert_eq!(open_h(&rx, p2, 8_000), Opened::Dropped(RecvDrop::Replay));
    assert_eq!(
        pair.b.counters().dropped,
        before + 2,
        "counted the same way"
    );
}

// ---------------------------------------------------------------------------------
// Lanes per peer (test 21)
// ---------------------------------------------------------------------------------

fn lanes_established(events: &[Event]) -> Vec<(Kind, u8)> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Established { kind, lanes, .. } => Some((*kind, *lanes)),
            _ => None,
        })
        .collect()
}

/// Test 21: `set_lanes` holds from the next handshake, as initiator and as responder; a
/// live session keeps its lanes; `Event::Established` reports what was agreed.
#[test]
fn t21_set_lanes_holds_from_the_next_handshake() {
    let mut pair = Pair::new();
    pair.a_connects(0);
    pair.settle(0);
    // First contact: the default, 2 lanes, reported at each end.
    assert!(lanes_established(&pair.a_events).contains(&(Kind::Normal, 2)));
    assert!(lanes_established(&pair.b_events).contains(&(Kind::Normal, 2)));
    pair.a_events.clear();
    pair.b_events.clear();

    // A as initiator offers 1: agreed 1. The live session keeps its 2 until then.
    assert!(pair.a.set_lanes(&pair.b_id, 1));
    assert!(
        pair.a.tx_lane(&pair.b_id, 1).is_some(),
        "the live session's lane 1"
    );
    pair.a_connects(1_000);
    pair.settle(1_000);
    assert_eq!(lanes_established(&pair.a_events), vec![(Kind::Normal, 1)]);
    assert_eq!(lanes_established(&pair.b_events), vec![(Kind::Normal, 1)]);
    assert!(
        pair.a.tx_lane(&pair.b_id, 1).is_none(),
        "the new session has one"
    );
    assert!(pair.a.tx_lane(&pair.b_id, 0).is_some());

    // A offers 8 (clamped from more); B as responder agrees at most 3.
    pair.a_events.clear();
    pair.b_events.clear();
    assert!(pair.a.set_lanes(&pair.b_id, 200));
    assert!(pair.b.set_lanes(&pair.a_id, 3));
    pair.a_connects(2_000);
    pair.settle(2_000);
    assert_eq!(lanes_established(&pair.a_events), vec![(Kind::Normal, 3)]);
    assert_eq!(lanes_established(&pair.b_events), vec![(Kind::Normal, 3)]);
    assert!(pair.a.tx_lane(&pair.b_id, 2).is_some());
    assert!(pair.a.tx_lane(&pair.b_id, 3).is_none());

    // B as initiator offers its 3; A, as responder, agrees up to its 8.
    pair.a_events.clear();
    pair.b_events.clear();
    pair.b_connects(3_000);
    pair.settle(3_000);
    assert_eq!(lanes_established(&pair.b_events), vec![(Kind::Normal, 3)]);
    assert_eq!(lanes_established(&pair.a_events), vec![(Kind::Normal, 3)]);

    // A, as responder, agrees at most 1, whatever B offers.
    pair.a_events.clear();
    pair.b_events.clear();
    assert!(pair.a.set_lanes(&pair.b_id, 0), "0 is taken as 1");
    pair.b_connects(4_000);
    pair.settle(4_000);
    assert_eq!(lanes_established(&pair.a_events), vec![(Kind::Normal, 1)]);
    assert_eq!(lanes_established(&pair.b_events), vec![(Kind::Normal, 1)]);
    assert!(!pair.a.set_lanes(&[0xee; 16], 2), "a stranger");
}

// ---------------------------------------------------------------------------------
// The prepared key (with tests 18 to 20 in k5-p-crypto and the vectors)
// ---------------------------------------------------------------------------------

/// A lane key holds a prepared key exactly when the provider makes one: under the
/// `aws-lc` test cfg (scripts/check.sh) every lane uses AWS-LC's key set up once.
#[test]
fn a_lane_key_is_prepared_exactly_when_the_provider_makes_one() {
    for alg in [AeadAlg::Aes256Gcm, AeadAlg::ChaCha20Poly1305] {
        let makes = P.aead_key(alg, &[1; 32]).is_some();
        let k = lane_key_for(&P, alg, &[2; 32]).expect("a key");
        assert_eq!(k.is_prepared(), makes);
        let lane = SendLane::new(&P, alg, 0, Zeroizing::new([3; 32]), 0).expect("a lane");
        assert_eq!(lane.current_key().is_prepared(), makes);
        #[cfg(k5p_crypto_test_provider = "aws-lc")]
        assert!(makes, "AWS-LC makes one");
        #[cfg(not(k5p_crypto_test_provider = "aws-lc"))]
        assert!(!makes, "ring and the development provider make none");
    }
}

/// The two calls for `k5p-paths-v1.md` §7.3's lane records. Sealing tells the counter:
/// `seal_ip_in_place` with the session (this machine's index), a lane's guard alone (its
/// session is the handle's), each the counter in the packet's header, one more each time
/// and after a block's counters. The receiver's `accepted` gives the lane's highest
/// counter, its total, and how many above a counter, whichever way the packets came in.
#[test]
fn sealing_tells_the_counter_and_the_receiver_counts_by_counter() {
    let mut pair = connected();
    let (a_index, b_index) = pair.indexes();
    let mut counters = Vec::new();
    let mut held = Vec::new();
    for k in 0..6u8 {
        let mut p = packet(1, k);
        let (r, _) = pair.a_seals(1, &mut p, 1_000);
        let sealed = r.expect("sealed");
        assert_eq!(sealed.session, a_index);
        assert_eq!(sealed.counter, counter_of(&p));
        counters.push(sealed.counter);
        if k == 2 {
            held.push(p);
        } else {
            assert!(pair.b_takes(&mut p, 1_000).0.is_some());
        }
    }
    assert!(
        counters.windows(2).all(|w| w[1] == w[0] + 1),
        "{counters:?}"
    );
    let tx = pair.a_tx(1);
    assert_eq!(tx.session(), a_index);
    let mut g = tx.lock().expect("live");
    let mut p = packet(1, 9);
    let c = g
        .seal_in_place(&P, Class::Ip, &mut p, 1_000)
        .expect("sealed");
    assert_eq!((c, counter_of(&p)), (counters[5] + 1, c));
    let block = g.reserve(&P, Class::Ip, 10, 1_000).expect("a block");
    assert_eq!(block.counters().start, c + 1);
    let mut q = packet(1, 10);
    let after = g
        .seal_in_place(&P, Class::Ip, &mut q, 1_000)
        .expect("sealed");
    assert_eq!(after, c + 11, "after the block's counters");
    drop(g);
    assert!(pair.b_takes(&mut p, 1_000).0.is_some());
    assert!(pair.b_takes(&mut q, 1_000).0.is_some());
    let above = counters[1];
    let got = pair
        .b
        .accepted(&pair.a_id, b_index, 1, Some(above))
        .expect("B's lane 1");
    assert_eq!(got.highest, Some(after));
    assert_eq!(
        got.total, 7,
        "six of A's, less the one held, and two through the guard"
    );
    // Above counters[1]: counters[3..6], c and after (counters[2] is held).
    assert_eq!(got.above, Some(5));
    // The one held arrives late: counted, above as well.
    assert!(pair.b_takes(&mut held[0], 1_000).0.is_some());
    let got = pair
        .b
        .accepted(&pair.a_id, b_index, 1, Some(above))
        .expect("B's lane 1");
    assert_eq!((got.total, got.above), (8, Some(6)));
    // No such lane, session or peer.
    assert_eq!(pair.b.accepted(&pair.a_id, b_index, 9, None), None);
    assert_eq!(pair.b.accepted(&pair.a_id, b_index ^ 1, 1, None), None);
    assert_eq!(pair.b.accepted(&[0x77; 16], b_index, 1, None), None);
}
