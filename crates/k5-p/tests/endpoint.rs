//! Two endpoints back to back (`k5p::endpoint`), and the endpoint's own rules: no state for strangers, no IP on a hub
//! session, and which control frames each kind of session may carry.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::VecDeque;

use common::{Json, observed_negative, same, unhex, vector};
use k5p::endpoint::*;
use k5p::exchange::{ExchangeRandom, KeyStore, StoredKey};
use k5p::handshake::{InitRandom, InitiatorHandshake, RespRandom};
use k5p::initiator::NO_TARGET;
use k5p::join::{invite_id, join_psk, normalize_code};
use k5p::keys::Secret;
use k5p::responder::{OpenGate, ResponderRandom, Source};
use k5p::session::{Kind, Slot};
use k5p::wire::{Class, Init, Payload1, Resp, Suite, Suites};
use k5p_crypto::{Provider, RustCrypto, Zeroizing};

const P: RustCrypto = RustCrypto;
const NETWORK: [u8; 32] = [0x09; 32];

thread_local! {
    /// How many blocks this thread has asked the allocator for.
    static BLOCKS: Cell<usize> = const { Cell::new(0) };
}

/// The system allocator, counting each thread's requests (for the test that a tick allocates nothing).
struct CountingAlloc;

// SAFETY: every method forwards its arguments unchanged to `System`, whose contract is
// the one the caller already upholds. The counter is a thread-local `Cell<usize>` with a
// const initializer, so touching it never allocates and never re-enters this allocator.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = BLOCKS.try_with(|b| b.set(b.get() + 1));
        // SAFETY: the caller's contract for `alloc` is `System::alloc`'s.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator, so from `System`, with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let _ = BLOCKS.try_with(|b| b.set(b.get() + 1));
        // SAFETY: the caller's contract for `alloc_zeroed` is `System::alloc_zeroed`'s.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = BLOCKS.try_with(|b| b.set(b.get() + 1));
        // SAFETY: `ptr` came from `System` with `layout`; the caller upholds the rest.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

fn blocks() -> usize {
    BLOCKS.with(Cell::get)
}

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
        // Not in the first or last byte: X25519 clamps bits of both, so two secrets
        // that differ only there are ONE key, and a gate that remembers ephemeral keys
        // (the real one) drops the second INIT made with it.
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

/// V1's two machines: A is its initiator, B its responder.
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

/// A machine's record as another holds it. It lists both suites, so the suite of a
/// handshake with it is the one the machine that starts it was made for
/// ([`lists_for`]).
fn member(w: &Who) -> Member {
    Member::new(
        w.peer_id,
        P.dh_public(&w.secret),
        Box::new(P.kem_keygen(&w.kem_seed).ek),
    )
    .suites(Suites::BOTH)
}

/// The list of a machine made for the vectors of one suite (§4.1, "Which suite"):
/// both suites for suite 1, suite 2 alone for suite 2. With every record these tests
/// hold listing both ([`member`]), its INITs are in that suite.
fn lists_for(suite: Suite) -> Suites {
    match suite {
        Suite::AesGcm => Suites::BOTH,
        Suite::ChaChaPoly => Suites::TWO,
    }
}

/// A joiner of these tests holds its hub's record from the start, and that record
/// lists what the joiner lists: so its join handshakes are in the suite its machine
/// was made for, the first of them too. (§10: V3 in suite 1, and the join sessions of
/// N61, N62 and N63, "are handshakes of a joiner that holds its hub's record". A
/// joiner that holds none starts in suite 2: N92.)
trait JoinHeld {
    fn join_held(
        &mut self,
        hub_static_key: [u8; 32],
        invite_id: [u8; 8],
        join_psk: Secret,
    ) -> [u8; 16];
}

impl<G: k5p::responder::Gate> JoinHeld for Endpoint<G> {
    fn join_held(
        &mut self,
        hub_static_key: [u8; 32],
        invite_id: [u8; 8],
        join_psk: Secret,
    ) -> [u8; 16] {
        let principal = self.join_through(hub_static_key, invite_id, join_psk);
        assert!(self.join_hub_suites(&principal, self.suites()));
        principal
    }
}

fn endpoint(w: &Who, hub: bool, entropy: &mut dyn Entropy) -> Endpoint<OpenGate> {
    let me = Identity {
        peer_id: w.peer_id,
        network_id: NETWORK,
        static_secret: Zeroizing::new(w.secret),
        kem: P.kem_keygen(&w.kem_seed),
        hub,
    };
    let mut e = Endpoint::new(&P, me, Config::default(), OpenGate, entropy, 0);
    e.set_roster(7, [0x1A; 8]);
    e
}

/// A pair of endpoints that know each other, and the datagrams each has yet to send.
struct Pair<E: Entropy> {
    a: Endpoint<OpenGate>,
    b: Endpoint<OpenGate>,
    a_id: [u8; 16],
    b_id: [u8; 16],
    a_entropy: E,
    b_entropy: E,
    a_out: VecDeque<Vec<u8>>,
    b_out: VecDeque<Vec<u8>>,
    /// What the layers above were handed, at A and at B.
    a_got: Output,
    b_got: Output,
}

impl<E: Entropy + Default> Pair<E> {
    fn new(b_is_hub: bool) -> Self {
        let (wa, wb) = (who(true), who(false));
        let (mut a_entropy, mut b_entropy) = (E::default(), E::default());
        let mut a = endpoint(&wa, false, &mut a_entropy);
        let mut b = endpoint(&wb, b_is_hub, &mut b_entropy);
        a.set_member(member(&wb).hub(b_is_hub), KeyStore::default());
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
            a_got: Output::default(),
            b_got: Output::default(),
        }
    }

    fn keep(out: Output, outbox: &mut VecDeque<Vec<u8>>, got: &mut Output) {
        outbox.extend(out.send.into_iter().map(|d| d.bytes));
        got.ip.extend(out.ip);
        got.control.extend(out.control);
        got.events.extend(out.events);
    }

    fn a_connects(&mut self, now: u64) {
        let mut out = Output::default();
        self.a
            .connect(&P, &self.b_id, now, &mut self.a_entropy, &mut out)
            .expect("A starts a handshake");
        Self::keep(out, &mut self.a_out, &mut self.a_got);
    }

    fn b_connects(&mut self, now: u64) {
        let mut out = Output::default();
        self.b
            .connect(&P, &self.a_id, now, &mut self.b_entropy, &mut out)
            .expect("B starts a handshake");
        Self::keep(out, &mut self.b_out, &mut self.b_got);
    }

    /// Delivers A's next datagram to B.
    fn a_to_b(&mut self, now: u64) -> Vec<u8> {
        let bytes = self.a_out.pop_front().expect("A has a datagram to send");
        let out = self
            .b
            .datagram_in(&P, &bytes, source(), now, &mut self.b_entropy);
        Self::keep(out, &mut self.b_out, &mut self.b_got);
        bytes
    }

    /// Delivers B's next datagram to A.
    fn b_to_a(&mut self, now: u64) -> Vec<u8> {
        let bytes = self.b_out.pop_front().expect("B has a datagram to send");
        let out = self
            .a
            .datagram_in(&P, &bytes, source(), now, &mut self.a_entropy);
        Self::keep(out, &mut self.a_out, &mut self.a_got);
        bytes
    }

    /// Delivers everything, in turn, until neither side has anything to send.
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

    /// Asks both endpoints what is due, and queues what they send.
    fn tick(&mut self, now: u64) {
        let out = self.a.tick(&P, now, &mut self.a_entropy);
        Self::keep(out, &mut self.a_out, &mut self.a_got);
        let out = self.b.tick(&P, now, &mut self.b_entropy);
        Self::keep(out, &mut self.b_out, &mut self.b_got);
    }

    fn a_sends_control(&mut self, ctype: u8, body: &[u8], now: u64) -> Result<(), Refused> {
        let mut out = Output::default();
        let r = self.a.send_control(
            &P,
            &self.b_id,
            &ControlOut { ctype, body },
            now,
            &mut self.a_entropy,
            &mut out,
        );
        Self::keep(out, &mut self.a_out, &mut self.a_got);
        r
    }

    fn b_sends_control(&mut self, ctype: u8, body: &[u8], now: u64) -> Result<(), Refused> {
        let mut out = Output::default();
        let r = self.b.send_control(
            &P,
            &self.a_id,
            &ControlOut { ctype, body },
            now,
            &mut self.b_entropy,
            &mut out,
        );
        Self::keep(out, &mut self.b_out, &mut self.b_got);
        r
    }
}

fn init_values(e_i: u8, kem_seed: u8, index: [u8; 4]) -> InitRandom {
    InitRandom {
        sender_index: u32::from_le_bytes(index),
        e_i: Zeroizing::new([e_i; 32]),
        kem_seed: Zeroizing::new([kem_seed; 64]),
    }
}

/// First contact, run to the end: the restricted session, the exchange, and the
/// handshake §8.5 has the restricted session's initiator start at once.
fn connected(b_is_hub: bool) -> Pair<Counting> {
    let mut pair: Pair<Counting> = Pair::new(b_is_hub);
    pair.a_connects(0);
    pair.settle(0);
    pair
}

#[test]
fn first_contact_ends_on_a_normal_session_with_no_help() {
    let pair = connected(false);
    let a = pair.a.pair_keys(&pair.b_id).expect("known");
    let b = pair.b.pair_keys(&pair.a_id).expect("known");
    assert!(a.current.is_some() && a.current == b.current);
    assert!(a.pending.is_none() && !b.done);
    assert!(matches!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
    assert!(matches!(
        pair.b.session(&pair.a_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
    assert!(
        Slot::RESTRICTED
            .iter()
            .all(|s| pair.a.session(&pair.b_id, *s).is_none()),
        "erased when the normal one came"
    );
    assert!(
        Slot::RESTRICTED
            .iter()
            .all(|s| pair.b.session(&pair.a_id, *s).is_none())
    );
    // One session each: one index in use each.
    assert_eq!((pair.a.indexes(), pair.b.indexes()), (1, 1));
    // Data flows.
    let mut pair = pair;
    let mut packet = vec![0u8; 32];
    packet[0] = 0x45;
    let mut out = Output::default();
    let ip = IpOut {
        class: Class::Ip,
        lane: 1,
        packet: &packet,
    };
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 10, &mut pair.a_entropy, &mut out)
        .expect("sent");
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.settle(10);
    assert_eq!(pair.b_got.ip.len(), 1);
    assert_eq!(&pair.b_got.ip[0].packet[..], &packet[..]);
    assert_eq!(pair.b.counters(), Counters::default());
}

#[test]
fn a_flood_of_strangers_allocates_nothing() {
    let mut entropy = Counting::default();
    let wb = who(false);
    let mut b = endpoint(&wb, false, &mut entropy);
    b.set_member(member(&who(true)), KeyStore::default());
    // INITs that are well formed, addressed to B (a right mac1), from static keys B has
    // never heard of: each costs B its public-key work and leaves nothing behind.
    let strangers = 300u32;
    for n in 0..strangers {
        let mut secret = [0x31u8; 32];
        secret[..4].copy_from_slice(&n.to_le_bytes());
        let init = InitiatorHandshake::start(
            &P,
            Suite::ChaChaPoly,
            &NETWORK,
            Zeroizing::new(secret),
            &P.dh_public(&wb.secret),
            Payload1 {
                roster_epoch: 7,
                roster_head: [0x1A; 8],
                pair_key_id: [0; 8],
                lanes_offered: 2,
                join: false,
                invite_id: [0; 8],
            },
            init_values(0x40, 0x41, n.to_le_bytes()),
        )
        .expect("an INIT");
        let out = b.datagram_in(&P, init.init(), source(), u64::from(n), &mut entropy);
        assert!(
            out.send.is_empty() && out.events.is_empty(),
            "stranger {n} got an answer"
        );
    }
    assert_eq!(
        b.peers(),
        1,
        "state exists for the roster's member and for nobody else"
    );
    assert_eq!(b.indexes(), 0);
    assert_eq!(b.counters().dropped, u64::from(strangers));
    // Junk of every other type likewise.
    for first in [0u8, 2, 3, 4, 5, 6, 7, 8, 0xFF] {
        let mut junk = vec![0u8; 64];
        junk[0] = first;
        assert!(
            b.datagram_in(&P, &junk, source(), 1_000, &mut entropy)
                .send
                .is_empty()
        );
    }
    assert!(
        b.datagram_in(&P, &[], source(), 1_000, &mut entropy)
            .send
            .is_empty()
    );
    assert_eq!((b.peers(), b.indexes()), (1, 0));
    // The member itself is still served.
    let mut a_entropy = Counting { n: 1_000_000 };
    let mut a = endpoint(&who(true), false, &mut a_entropy);
    a.set_member(member(&wb), KeyStore::default());
    let mut out = Output::default();
    a.connect(&P, &wb.peer_id, 2_000, &mut a_entropy, &mut out)
        .expect("starts");
    let answer = b.datagram_in(&P, &out.send[0].bytes, source(), 2_000, &mut entropy);
    assert_eq!(answer.send.len(), 1, "the member gets its RESP");
}

#[test]
fn a_session_with_a_hub_carries_no_ip_and_does_carry_control_frames() {
    // B is a hub. First contact runs as between any two machines.
    let mut pair = connected(true);
    assert!(matches!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
    let mut packet = vec![0u8; 32];
    packet[0] = 0x45;
    for class in [Class::Ip, Class::LatencyCritical] {
        let ip = IpOut {
            class,
            lane: 0,
            packet: &packet,
        };
        let mut out = Output::default();
        assert_eq!(
            pair.a
                .send_ip(&P, &pair.b_id, &ip, 10, &mut pair.a_entropy, &mut out),
            Err(Refused::NotAllowed)
        );
        assert_eq!(
            pair.b
                .send_ip(&P, &pair.a_id, &ip, 10, &mut pair.b_entropy, &mut out),
            Err(Refused::NotAllowed)
        );
        assert!(out.send.is_empty());
    }
    // A relay request, which travels only between a peer and a hub, and a heartbeat.
    pair.a_sends_control(0x38, b"open", 10).expect("to a hub");
    pair.b_sends_control(0x13, b"beat", 10).expect("from a hub");
    pair.settle(10);
    assert_eq!(pair.b_got.control.len(), 1);
    assert_eq!(
        (pair.b_got.control[0].ctype, &pair.b_got.control[0].body[..]),
        (0x38, &b"open"[..])
    );
    assert_eq!(pair.a_got.control.len(), 1);
    assert_eq!(pair.a_got.control[0].ctype, 0x13);
    assert!(pair.a_got.ip.is_empty() && pair.b_got.ip.is_empty());
    // Between two members the relay request is refused at the sender.
    let mut members = connected(false);
    assert_eq!(
        members.a_sends_control(0x38, b"open", 10),
        Err(Refused::NotAllowed)
    );
}

/// A restricted session that stays restricted: B's `PK1` is never delivered.
fn restricted_pair(a_thinks_b_is_a_hub: bool) -> Pair<Counting> {
    let mut pair: Pair<Counting> = Pair::new(false);
    if a_thinks_b_is_a_hub {
        pair.a
            .set_member(member(&who(false)).hub(true), KeyStore::default());
    }
    pair.a_connects(0);
    pair.a_to_b(0); // INIT
    pair.b_to_a(0); // RESP
    pair.a_to_b(0); // CONF
    pair.b_to_a(0); // ACK
    assert_eq!(pair.b_out.len(), 1, "B, the refresher, has sent PK1");
    pair.b_out.clear();
    assert!(matches!(
        pair.a.session(&pair.b_id, Slot::RestrictedMine),
        Some((_, Kind::Restricted))
    ));
    assert!(matches!(
        pair.b.session(&pair.a_id, Slot::RestrictedTheirs),
        Some((_, Kind::Restricted))
    ));
    pair
}

#[test]
fn a_restricted_session_carries_catch_up_frames_and_refuses_the_rest() {
    let mut pair = restricted_pair(false);
    // Allowed: a HEAD. It reaches the layer above at B.
    pair.a_sends_control(0x10, b"head", 1).expect("allowed");
    pair.settle(1);
    assert_eq!(pair.b_got.control.len(), 1);
    assert_eq!(pair.b_got.control[0].ctype, 0x10);
    // Refused at the sender: a pass, a submission, a joiner's frame, a candidate list
    // (neither is a hub), a relay request, an undefined ctype.
    for ctype in [0x16u8, 0x17, 0x20, 0x30, 0x38, 0x07, 0x99] {
        assert_eq!(
            pair.a_sends_control(ctype, b"x", 1),
            Err(Refused::NotAllowed),
            "{ctype:#04x}"
        );
    }
    assert!(pair.a_out.is_empty());
    // No IP either.
    let packet = [0x45u8; 32];
    let mut out = Output::default();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    assert_eq!(
        pair.a
            .send_ip(&P, &pair.b_id, &ip, 1, &mut pair.a_entropy, &mut out),
        Err(Refused::NoSession)
    );
}

#[test]
fn a_candidate_list_on_a_restricted_session_is_refused_by_a_receiver_that_is_no_hub() {
    // A wrongly believes B is a hub, so A's own table lets a candidate list out. B is
    // not a hub and A is not one to B: B drops it and counts it.
    let mut pair = restricted_pair(true);
    pair.a_sends_control(0x30, b"candidates", 1)
        .expect("A's table allows it");
    pair.settle(1);
    assert!(
        pair.b_got.control.is_empty(),
        "never handed to the layer above"
    );
    assert_eq!(pair.b.counters().ctype_refused, 1);
    // A frame the session may carry still arrives afterwards.
    pair.a_sends_control(0x15, b"notice", 1).expect("allowed");
    pair.settle(1);
    assert_eq!(pair.b_got.control.len(), 1);
}

#[test]
fn a_control_only_session_takes_a_pass_and_refuses_a_submission_and_ip() {
    let mut pair = connected(false);
    // B learns that A's lease is out: its session with A now carries no data. A doesn't
    // know and treats the session as normal.
    let mut a_at_b = member(&who(true));
    a_at_b.lease_out = true;
    pair.b.set_member(a_at_b, KeyStore::default());
    pair.a_sends_control(0x17, b"submit", 1)
        .expect("A's table allows it");
    pair.a_sends_control(0x16, b"pass", 1).expect("allowed");
    let packet = [0x45u8; 32];
    let mut out = Output::default();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 1, &mut pair.a_entropy, &mut out)
        .expect("A sends it");
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.settle(1);
    assert_eq!(
        pair.b_got.control.len(),
        1,
        "the pass, and not the submission"
    );
    assert_eq!(pair.b_got.control[0].ctype, 0x16);
    // N38 (`n-negatives`, words only): on a session whose lease is out, a control frame
    // of 0x10 to 0x1F is carried ("control_frame: control") and an IP packet is not.
    assert_eq!(
        observed_negative("N38").get("control_frame").text(),
        "control"
    );
    assert!(pair.b_got.ip.is_empty());
    assert_eq!(pair.b.counters().ctype_refused, 1);
    assert_eq!(pair.b.counters().limited, 1);
    // B itself sends no data and no submission on it.
    assert_eq!(
        pair.b_sends_control(0x17, b"submit", 1),
        Err(Refused::NotAllowed)
    );
    let mut out = Output::default();
    assert_eq!(
        pair.b
            .send_ip(&P, &pair.a_id, &ip, 1, &mut pair.b_entropy, &mut out),
        Err(Refused::NoSession)
    );
}

#[test]
fn the_suspended_members_door_at_a_hub() {
    // B is a hub and holds a suspension notice against A. A doesn't know yet.
    let mut pair: Pair<Counting> = Pair::new(true);
    let mut a_at_b = member(&who(true));
    a_at_b.suspended = true;
    pair.b.set_member(a_at_b, KeyStore::default());
    pair.a_connects(0);
    pair.settle(0);
    // The hub answered the handshake and ran no pair-key exchange through the door.
    assert!(pair.b.session(&pair.a_id, Slot::RestrictedTheirs).is_some());
    let b = pair.b.pair_keys(&pair.a_id).expect("known");
    assert!(b.current.is_none() && !b.done);
    // Through the door the hub accepts an objection, a notice, GET_HELD, GET_PART and the
    // member's candidate list.
    for ctype in [0x1Au8, 0x15, 0x25, 0x27, 0x30] {
        pair.a_sends_control(ctype, b"door", 1)
            .expect("A's own table allows it");
    }
    pair.settle(1);
    let accepted: Vec<u8> = pair.b_got.control.iter().map(|c| c.ctype).collect();
    assert_eq!(accepted, vec![0x1A, 0x15, 0x25, 0x27, 0x30]);
    // Everything else from the suspended machine is dropped and counted: a HEAD, a
    // request for entries, a heartbeat, a pair-key frame, and a CAND_ACK (a hub sends
    // no list, so there is nothing to acknowledge).
    for ctype in [0x10u8, 0x11, 0x13, 0x01, 0x31] {
        pair.a_sends_control(ctype, b"door", 2)
            .expect("A's own table allows it");
    }
    pair.settle(2);
    assert_eq!(
        pair.b_got.control.len(),
        5,
        "nothing more reached the layer above"
    );
    assert_eq!(pair.b.counters().ctype_refused, 5);
    // The hub sends the notice, HEAD, what answers GET_HELD and the CAND_ACK, and
    // nothing else: no list of its own.
    for ctype in [0x15u8, 0x10, 0x1A, 0x12, 0x26, 0x27, 0x31] {
        pair.b_sends_control(ctype, b"hub", 3)
            .expect("the door lets it out");
    }
    for ctype in [0x13u8, 0x16, 0x11, 0x30, 0x01] {
        assert_eq!(
            pair.b_sends_control(ctype, b"hub", 3),
            Err(Refused::NotAllowed),
            "{ctype:#04x}"
        );
    }
    // No traffic is carried for that machine.
    let packet = [0x45u8; 32];
    let mut out = Output::default();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    assert_eq!(
        pair.b
            .send_ip(&P, &pair.a_id, &ip, 3, &mut pair.b_entropy, &mut out),
        Err(Refused::NoSession)
    );
    // A member that is not a hub gives a suspended member no door at all.
    let mut pair: Pair<Counting> = Pair::new(false);
    let mut a_at_b = member(&who(true));
    a_at_b.suspended = true;
    pair.b.set_member(a_at_b, KeyStore::default());
    pair.a_connects(0);
    pair.a_to_b(0);
    assert!(pair.b_out.is_empty(), "no RESP");
}

/// Asks an endpoint what is due at each of its own deadlines up to `until`, and returns
/// what it sent, with the instant.
fn run_alone(
    e: &mut Endpoint<OpenGate>,
    entropy: &mut Counting,
    until: u64,
) -> Vec<(u64, Vec<u8>)> {
    let mut sent = Vec::new();
    let mut steps = 0;
    while let Some(at) = e.next_deadline() {
        if at > until {
            break;
        }
        let out = e.tick(&P, at, entropy);
        sent.extend(out.send.into_iter().map(|d| (at, d.bytes)));
        steps += 1;
        assert!(steps < 10_000, "a deadline at {at} ms never passes");
    }
    sent
}

fn ip_packet() -> Vec<u8> {
    let mut packet = vec![0u8; 32];
    packet[0] = 0x45;
    packet
}

#[test]
fn a_tick_with_nothing_due_allocates_nothing() {
    // The data loop ticks the endpoint at least every 100 ms, whatever the
    // traffic. With a session up and nothing due, a tick asks the allocator for nothing:
    // with a member, and with a hub (whose sessions are looked at for renewal at every
    // tick), on both sides.
    for b_is_hub in [false, true] {
        let mut pair = connected(b_is_hub);
        // The first tick may grow what is kept between ticks.
        let mut now = 100;
        let _ = pair.a.tick(&P, now, &mut pair.a_entropy);
        let _ = pair.b.tick(&P, now, &mut pair.b_entropy);
        let before = blocks();
        let mut sent = 0;
        for _ in 0..50 {
            now += 100;
            sent += pair.a.tick(&P, now, &mut pair.a_entropy).send.len();
            sent += pair.b.tick(&P, now, &mut pair.b_entropy).send.len();
        }
        let asked = blocks() - before;
        assert_eq!(sent, 0, "nothing was due in these 5 seconds");
        assert_eq!(asked, 0, "100 ticks with nothing due (hub: {b_is_hub})");
    }
}

#[test]
fn a_keepalive_goes_out_ten_seconds_after_unanswered_data_and_settles_the_sender() {
    let mut pair = connected(false);
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 1_000, &mut pair.a_entropy, &mut out)
        .expect("sent");
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.settle(1_000);
    assert_eq!(pair.b_got.ip.len(), 1);
    // A now expects to hear something within 15 s; B owes an empty packet at 10 s.
    assert_eq!(pair.a.next_deadline(), Some(16_000));
    assert_eq!(pair.b.next_deadline(), Some(11_000));
    let out = pair.b.tick(&P, 11_000, &mut pair.b_entropy);
    assert_eq!(out.send.len(), 1);
    assert_eq!(out.send[0].bytes.len(), 32, "an empty packet");
    pair.b_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.settle(11_000);
    assert_eq!(pair.a_got.ip.len(), 0, "nothing is delivered");
    // A is heard: no handshake at 16 s. B owes nothing more.
    assert!(pair.a.next_deadline().is_some_and(|at| at > 16_000));
    assert!(pair.a.tick(&P, 16_000, &mut pair.a_entropy).send.is_empty());
    assert!(pair.b.next_deadline().is_some_and(|at| at > 11_000));
}

#[test]
fn a_peer_that_looks_dead_gets_handshakes_under_the_back_off_until_the_session_ends() {
    let mut pair = connected(false);
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 0, &mut pair.a_entropy, &mut out)
        .expect("sent");
    // Nothing A sends from now on arrives anywhere.
    let sent = run_alone(&mut pair.a, &mut pair.a_entropy, 400_000);
    let inits: Vec<u64> = sent
        .iter()
        .filter(|(_, b)| b[0] == 0x01)
        .map(|(at, _)| *at)
        .collect();
    // DEAD_AFTER at 15 s; each attempt resends at 1 s and 3 s and is given up at 5 s; the
    // next waits 1 s, doubling (the jitter byte is 0). The session ends at 180 s, and
    // with it the reason to try.
    // Give-ups at 20, 26, 33, 42, 55, 76 and 113 s; waits of 1, 2, 4, 8, 16, 32 and 60 s.
    let starts = [
        15_000u64, 21_000, 28_000, 37_000, 50_000, 71_000, 108_000, 173_000,
    ];
    let want: Vec<u64> = starts
        .iter()
        .flat_map(|s| [*s, s + 1_000, s + 3_000])
        .collect();
    assert_eq!(inits, want);
    // Each attempt's 1 s resend also asks for a cookie, since none is held.
    let cookie_requests: Vec<u64> = sent
        .iter()
        .filter(|(_, b)| b[0] == 0x07)
        .map(|(at, _)| *at)
        .collect();
    assert_eq!(
        cookie_requests,
        starts.iter().map(|s| s + 1_000).collect::<Vec<_>>()
    );
    assert!(
        sent.iter().all(|(_, b)| b[0] == 0x01 || b[0] == 0x07),
        "and nothing else"
    );
    assert!(
        pair.a.session(&pair.b_id, Slot::Current).is_none(),
        "the session ended at its REJECT_AFTER"
    );
    assert_eq!(pair.a.indexes(), 0, "no index is left in use");
}

/// §9.1 (draft 40): a handshake started by hand is not held by the back-off. During the
/// wait a give-up left, a start for any other cause is refused and a hand-given one goes
/// out at once; it is counted; and it is still refused while a handshake is under way.
/// The count of give-ups is kept: when the hand-given attempt is given up too, the next
/// wait is the next doubling.
#[test]
fn a_hand_given_start_is_not_held_by_the_back_off() {
    let mut pair = connected(false);
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 0, &mut pair.a_entropy, &mut out)
        .expect("sent");
    // Nothing A sends arrives. DEAD_AFTER at 15 s; given up at 20 s (wait 1 s); the next
    // attempt at 21 s, given up at 26 s: a wait of 2 s, to 28 s.
    let sent = run_alone(&mut pair.a, &mut pair.a_entropy, 26_500);
    let inits = |sent: &[(u64, Vec<u8>)]| -> Vec<u64> {
        sent.iter()
            .filter(|(_, b)| b[0] == 0x01)
            .map(|(at, _)| *at)
            .collect()
    };
    assert_eq!(
        inits(&sent),
        [15_000, 16_000, 18_000, 21_000, 22_000, 24_000]
    );
    assert_eq!(pair.a.hand_given_starts(&pair.b_id), Some(0));

    // 26.5 s: inside the wait. Any other cause is refused; by hand it starts.
    let mut out = Output::default();
    assert_eq!(
        pair.a
            .connect(&P, &pair.b_id, 26_500, &mut pair.a_entropy, &mut out),
        Err(Refused::Busy)
    );
    assert!(out.send.is_empty());
    pair.a
        .connect_by_hand(&P, &pair.b_id, 26_500, &mut pair.a_entropy, &mut out)
        .expect("a hand-given start goes unheld");
    assert_eq!(out.send.len(), 1);
    assert_eq!(out.send[0].bytes[0], 0x01, "an INIT");
    assert_eq!(pair.a.hand_given_starts(&pair.b_id), Some(1));
    // While it is under way, even a hand-given start is refused, and not counted.
    let mut again = Output::default();
    assert_eq!(
        pair.a
            .connect_by_hand(&P, &pair.b_id, 26_600, &mut pair.a_entropy, &mut again),
        Err(Refused::Busy)
    );
    assert_eq!(pair.a.hand_given_starts(&pair.b_id), Some(1));
    assert_eq!(
        pair.a
            .connect_by_hand(&P, &[0xEE; 16], 26_600, &mut pair.a_entropy, &mut again),
        Err(Refused::NoSuchPeer)
    );

    // It is given up at 31.5 s. The count of give-ups stands at 2 (it was neither reset
    // by the hand-given start nor raised by its give-up): the wait is 4 s, to 35.5 s.
    // That attempt, an ordinary one, is given up at 40.5 s and waits 4 s again, to
    // 44.5 s: only now does the count go to 3 (had the hand-given give-up counted, this
    // wait would be 8 s).
    let sent = run_alone(&mut pair.a, &mut pair.a_entropy, 45_000);
    assert_eq!(
        inits(&sent),
        [27_500, 29_500, 35_500, 36_500, 38_500, 44_500]
    );
}

/// §9.1 (draft 41): something to send to a peer with which no session exists is a
/// standing want, given once. A machine whose session has gone is asked ONCE to
/// connect; nothing arrives and nobody asks again. It goes on trying by itself, each
/// attempt starting when the back-off's wait ends (at most 8 s with no session), until
/// the caller withdraws the want. A start given by hand sets no want: one attempt.
#[test]
fn something_to_send_is_a_standing_want_given_once() {
    let inits = |sent: &[(u64, Vec<u8>)]| -> Vec<u64> {
        sent.iter()
            .filter(|(_, b)| b[0] == 0x01)
            .map(|(at, _)| *at)
            .collect()
    };
    // Each attempt: its INIT at 0 s, 1 s and 3 s; given up at 5 s.
    let attempts = |starts: &[u64]| -> Vec<u64> {
        starts
            .iter()
            .flat_map(|s| [*s, s + 1_000, s + 3_000])
            .collect()
    };

    // The session goes at its REJECT_AFTER with nothing sent on it meanwhile.
    let mut pair = connected(false);
    let quiet = run_alone(&mut pair.a, &mut pair.a_entropy, 199_000);
    assert!(
        inits(&quiet).is_empty(),
        "no handshake before anyone has something to send"
    );
    assert!(pair.a.session(&pair.b_id, Slot::Current).is_none());
    assert_eq!(pair.a.wants(&pair.b_id), Some(false));

    // 200 s: asked once. The attempt starts; from then nobody asks again.
    let mut out = Output::default();
    pair.a
        .connect(&P, &pair.b_id, 200_000, &mut pair.a_entropy, &mut out)
        .expect("the attempt starts");
    assert_eq!(out.send.len(), 1);
    assert_eq!(pair.a.wants(&pair.b_id), Some(true));
    // Given up at 205 s; waits of 1, 2, 4 and then 8 s (no session: the cap).
    let sent = run_alone(&mut pair.a, &mut pair.a_entropy, 262_000);
    assert_eq!(
        inits(&sent),
        [
            &[201_000, 203_000][..],
            &attempts(&[206_000, 213_000, 222_000, 235_000, 248_000, 261_000])[..17]
        ]
        .concat(),
        "each next attempt starts when its wait ends, with nobody asking"
    );
    // A start refused for the wait is the same want, not a second one: asked again at
    // 266.5 s (the attempt of 261 s was given up at 266 s; its wait runs to 274 s) it is
    // refused as busy, and the attempt still comes at 274 s.
    let mut out = Output::default();
    assert_eq!(
        pair.a
            .connect(&P, &pair.b_id, 266_500, &mut pair.a_entropy, &mut out),
        Err(Refused::Busy)
    );
    let sent = run_alone(&mut pair.a, &mut pair.a_entropy, 275_000);
    // (The attempt of 261 s: its resend at 262 s was in the run above; 264 s is here.)
    assert_eq!(inits(&sent), [264_000, 274_000, 275_000]);

    // The caller withdraws the want: the attempt under way goes to its end (its last
    // resend, at 277 s), and no other follows.
    assert!(pair.a.withdraw_want(&pair.b_id));
    assert!(!pair.a.withdraw_want(&pair.b_id), "it stood once");
    let sent = run_alone(&mut pair.a, &mut pair.a_entropy, 400_000);
    assert_eq!(inits(&sent), [277_000]);

    // A start given by hand is one attempt and sets no want.
    let mut out = Output::default();
    pair.a
        .connect_by_hand(&P, &pair.b_id, 400_000, &mut pair.a_entropy, &mut out)
        .expect("by hand");
    assert_eq!(pair.a.wants(&pair.b_id), Some(false));
    let sent = run_alone(&mut pair.a, &mut pair.a_entropy, 500_000);
    assert_eq!(
        inits(&sent),
        [401_000, 403_000],
        "its two resends, and nothing after"
    );
}

/// §9.1 (draft 41): the want ends when a session exists. The same machine, asked once
/// with the peer unreachable, and then the peer is there: the attempt that starts by
/// itself completes, and with a session the want is gone.
#[test]
fn a_standing_want_ends_when_a_session_exists() {
    let mut pair = connected(false);
    let _ = run_alone(&mut pair.a, &mut pair.a_entropy, 199_000);
    let _ = run_alone(&mut pair.b, &mut pair.b_entropy, 199_000);
    let mut out = Output::default();
    pair.a
        .connect(&P, &pair.b_id, 200_000, &mut pair.a_entropy, &mut out)
        .expect("the attempt starts");
    // Its datagrams are lost; nobody asks again; given up at 205 s, the next at 206 s.
    let _ = run_alone(&mut pair.a, &mut pair.a_entropy, 205_500);
    assert_eq!(pair.a.wants(&pair.b_id), Some(true));
    assert_eq!(
        pair.a.next_deadline(),
        Some(206_000),
        "the wait's end is a deadline"
    );
    // From 206 s the two are connected again: the attempt A starts by itself completes.
    pair.tick(206_000);
    pair.settle(206_000);
    assert!(pair.a.session(&pair.b_id, Slot::Current).is_some());
    pair.tick(206_100);
    pair.settle(206_100);
    assert_eq!(
        pair.a.wants(&pair.b_id),
        Some(false),
        "a session exists: the want is gone"
    );
}

/// §7: "The previous key is erased 3 seconds after the first packet authenticated
/// under the current one." By the clock, with no traffic: what a machine's memory
/// holds after that instant is a forward-secrecy claim.
#[test]
fn a_lanes_previous_key_is_erased_three_seconds_on_with_no_traffic() {
    let mut pair = connected(false);
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let send = |pair: &mut Pair<Counting>, now: u64| {
        let mut out = Output::default();
        pair.a
            .send_ip(&P, &pair.b_id, &ip, now, &mut pair.a_entropy, &mut out)
            .expect("sent");
        pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
        pair.settle(now);
    };
    send(&mut pair, 1_000);
    pair.tick(11_000);
    pair.settle(11_000);
    assert_eq!(
        pair.b.previous_lane_keys(&pair.a_id, Slot::Current),
        Some(0)
    );
    // 60 s after its first packet of phase 0, A's lane moves to phase 1 with its next
    // packet. B follows and keeps phase 0's key.
    send(&mut pair, 61_000);
    assert_eq!(pair.b_got.ip.len(), 2);
    assert_eq!(
        pair.b.previous_lane_keys(&pair.a_id, Slot::Current),
        Some(1)
    );
    // Nothing more arrives. B has a timer for the erasure, 3 s on, before anything else.
    assert_eq!(pair.b.next_deadline(), Some(64_000));
    // Lane by lane: exactly one lane holds a previous key, until that instant; the
    // endpoint knows of no session for another peer or in an empty slot.
    let held: Vec<_> = pair
        .b
        .previous_lane_erase_at(&pair.a_id, Slot::Current)
        .expect("a current session")
        .into_iter()
        .filter(|(_, at)| at.is_some())
        .collect();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].1, Some(64_000));
    assert_eq!(
        pair.b.previous_lane_erase_at(&[0xEE; 16], Slot::Current),
        None
    );
    assert_eq!(
        pair.b.previous_lane_erase_at(&pair.a_id, Slot::Previous),
        None
    );
    let out = pair.b.tick(&P, 63_999, &mut pair.b_entropy);
    assert!(out.send.is_empty());
    assert_eq!(
        pair.b.previous_lane_keys(&pair.a_id, Slot::Current),
        Some(1)
    );
    let out = pair.b.tick(&P, 64_000, &mut pair.b_entropy);
    assert!(out.send.is_empty(), "erasing a key sends nothing");
    assert_eq!(
        pair.b.previous_lane_keys(&pair.a_id, Slot::Current),
        Some(0)
    );
    assert!(pair.b.next_deadline().is_some_and(|at| at > 64_000));
    let after = pair
        .b
        .previous_lane_erase_at(&pair.a_id, Slot::Current)
        .expect("a current session");
    assert!(!after.is_empty() && after.iter().all(|(_, at)| at.is_none()));
}

#[test]
fn each_side_starts_a_new_handshake_at_its_own_rekey_time_when_it_next_sends() {
    // A initiated the current session: 120 s.
    let mut pair = connected(false);
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 119_999, &mut pair.a_entropy, &mut out)
        .expect("sent");
    assert_eq!(out.send.len(), 1);
    let mut out = Output::default();
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 120_000, &mut pair.a_entropy, &mut out)
        .expect("sent");
    assert_eq!(out.send.len(), 2, "the packet, and an INIT");
    assert_eq!((out.send[0].bytes[0], out.send[1].bytes[0]), (0x06, 0x01));
    // Once started, it is not started again.
    let mut out = Output::default();
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 120_001, &mut pair.a_entropy, &mut out)
        .expect("sent");
    assert_eq!(out.send.len(), 1);
    // B was its responder: 135 s, so both don't start together. A control frame counts
    // as something to send.
    let mut pair = connected(false);
    let mut out = Output::default();
    pair.b
        .send_ip(&P, &pair.a_id, &ip, 134_999, &mut pair.b_entropy, &mut out)
        .expect("sent");
    assert_eq!(out.send.len(), 1);
    pair.b_sends_control(0x13, b"beat", 135_000).expect("sent");
    let first_bytes: Vec<u8> = pair.b_out.iter().map(|b| b[0]).collect();
    assert_eq!(first_bytes, vec![0x06, 0x01]);
}

#[test]
fn something_to_send_and_no_session_starts_a_handshake() {
    let mut pair: Pair<Counting> = Pair::new(false);
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    let refused = pair
        .a
        .send_ip(&P, &pair.b_id, &ip, 0, &mut pair.a_entropy, &mut out);
    assert_eq!(
        refused,
        Err(Refused::NoSession),
        "the packet itself is the caller's to hold"
    );
    assert_eq!(out.send.len(), 1);
    assert_eq!(out.send[0].bytes[0], 0x01, "an INIT");
    // While that handshake runs, another packet starts nothing more.
    let mut out = Output::default();
    let _ = pair
        .a
        .send_ip(&P, &pair.b_id, &ip, 1, &mut pair.a_entropy, &mut out);
    assert!(out.send.is_empty());
}

#[test]
fn a_session_with_a_hub_is_renewed_as_soon_as_its_rekey_time_passes() {
    // B is a hub; A initiated the current session at 0.
    let mut pair = connected(true);
    assert_eq!(
        pair.a.next_deadline(),
        Some(120_000),
        "nothing to send is needed"
    );
    let sent = run_alone(&mut pair.a, &mut pair.a_entropy, 120_000);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0].0, sent[0].1[0]),
        (120_000, 0x01),
        "an INIT at 120 s"
    );
    // The hub is always the responder: it starts nothing at 135 s or ever.
    let sent = run_alone(&mut pair.b, &mut pair.b_entropy, 179_000);
    assert!(
        sent.is_empty(),
        "{:?}",
        sent.iter().map(|(t, b)| (*t, b[0])).collect::<Vec<_>>()
    );
    // Between two members nothing is renewed without something to send.
    let mut members = connected(false);
    let sent = run_alone(&mut members.a, &mut members.a_entropy, 179_000);
    assert!(sent.is_empty());
}

#[test]
fn a_control_only_session_is_renewed_by_age_when_something_is_next_sent() {
    let mut pair = connected(false);
    // Both learn the other's lease is out; the next handshake gives a control-only session.
    let mut b_at_a = member(&who(false));
    b_at_a.lease_out = true;
    pair.a.set_member(b_at_a, KeyStore::default());
    let mut a_at_b = member(&who(true));
    a_at_b.lease_out = true;
    pair.b.set_member(a_at_b, KeyStore::default());
    pair.a_connects(1_000);
    pair.settle(1_000);
    assert!(matches!(
        pair.a.session(&pair.b_id, Slot::ControlOnly),
        Some((_, Kind::ControlOnly))
    ));
    assert!(matches!(
        pair.b.session(&pair.a_id, Slot::ControlOnly),
        Some((_, Kind::ControlOnly))
    ));
    // The first session (made at 0, normal, now without data) ends at 180 s; the
    // control-only one was made at 1 s. At 180.5 s it is the only session, it is older
    // than REKEY_AFTER, and a pass sent on it starts a new handshake.
    pair.tick(180_500);
    pair.a_out.clear();
    pair.b_out.clear();
    assert!(pair.a.session(&pair.b_id, Slot::Current).is_none());
    pair.a_sends_control(0x16, b"pass", 180_500)
        .expect("sent on the control-only session");
    assert_eq!(
        pair.a_out.iter().map(|b| b[0]).collect::<Vec<_>>(),
        vec![0x06, 0x01]
    );
    // A restricted session is never renewed by age.
    let mut restricted = restricted_pair(false);
    restricted
        .a_sends_control(0x10, b"head", 130_000)
        .expect("sent");
    assert_eq!(
        restricted.a_out.iter().map(|b| b[0]).collect::<Vec<_>>(),
        vec![0x06]
    );
}

/// Entropy with V1's inputs for the first handshake, which is what the join vector uses;
/// a later handshake gets other values (an index is never reused).
#[derive(Default)]
struct V1Inputs {
    inits: u8,
}

impl Entropy for V1Inputs {
    fn init(&mut self) -> InitRandom {
        self.inits += 1;
        if self.inits == 1 {
            init_values(0x03, 0x05, [0x0A, 0x0B, 0x0C, 0x0D])
        } else {
            init_values(0x40 + self.inits, 0x60 + self.inits, [0xC0 + self.inits; 4])
        }
    }

    fn responder(&mut self) -> ResponderRandom {
        ResponderRandom {
            resp: RespRandom {
                sender_index: u32::from_le_bytes([0x0E, 0x0F, 0x10, 0x11]),
                e_r: Zeroizing::new([0x04; 32]),
                kem_randomness: Zeroizing::new([0x08; 32]),
            },
            cookie_nonce: [0x14; 24],
        }
    }

    fn exchange(&mut self) -> ExchangeRandom {
        panic!("no pair-key exchange runs on a join session")
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        (Zeroizing::new([0x12; 32]), Zeroizing::new([0x13; 32]))
    }

    fn jitter(&mut self) -> u8 {
        0
    }
}

fn machine_of(w: &Who, hub: bool, suite: Suite, entropy: &mut dyn Entropy) -> Endpoint<OpenGate> {
    let me = Identity {
        peer_id: w.peer_id,
        network_id: NETWORK,
        static_secret: Zeroizing::new(w.secret),
        kem: P.kem_keygen(&w.kem_seed),
        hub,
    };
    let mut e = Endpoint::new(
        &P,
        me,
        Config {
            suites: lists_for(suite),
            ..Config::default()
        },
        OpenGate,
        entropy,
        0,
    );
    e.set_roster(7, [0x1A; 8]);
    e
}

/// N91 (draft 88, §4.1 step 1). **(a)** A responder that lists suite 2 alone is given
/// V1's INIT of suite 1, whole and with a good `mac1`: it is dropped at step 1, with no
/// RESP and no cookie reply. Nothing was charged and the duplicate filter did not take
/// its `E_i`: V1's INIT of suite 2, which has the same `E_i`, is then answered as a
/// new INIT. **(b)** A responder that lists both, and holds the initiator's record as
/// listing both (the pair's suite is suite 1), is given V1's INIT of suite 2: it
/// answers, in suite 2. The responder does not ask for the pair's suite.
/// Mutations caught: "the responder answers a suite it does not list", "the responder
/// answers only the pair's suite".
#[test]
fn n91_an_init_in_a_suite_the_responder_does_not_list_and_one_not_the_pairs() {
    let file = vector("v01-restricted");
    let (wa, wb) = (who(true), who(false));
    let v1 = |n: u8, suite: Suite| -> Vec<u8> {
        let init = InitiatorHandshake::start(
            &P,
            suite,
            &NETWORK,
            Zeroizing::new(wa.secret),
            &P.dh_public(&wb.secret),
            Payload1 {
                roster_epoch: 7,
                roster_head: [0x1A; 8],
                pair_key_id: [0; 8],
                lanes_offered: 2,
                join: false,
                invite_id: [0; 8],
            },
            init_values(0x03, 0x05, [0x0A, 0x0B, 0x0C, 0x0D]),
        )
        .expect("an INIT");
        let bytes = init.init().to_vec();
        // It is V1's: its `E_i`, and its `mac1`, which covers every byte before it.
        let v = file.get(&format!("suite {n}")).get("INIT");
        same("V1's E_i", &bytes[8..40], v.get("E_i"));
        same("V1's mac1", &bytes[1368..1384], v.get("mac1"));
        bytes
    };
    let (one, two) = (v1(1, Suite::AesGcm), v1(2, Suite::ChaChaPoly));
    assert_eq!(one[8..40], two[8..40], "the two have one E_i");
    assert_eq!((one[2], two[2]), (1, 2), "and their suites");

    // (a) B lists suite 2 alone.
    let mut entropy = V1Inputs::default();
    let mut b = machine_of(&wb, false, Suite::ChaChaPoly, &mut entropy);
    b.set_member(member(&wa), KeyStore::default());
    assert_eq!(b.suites(), Suites::TWO);
    let out = b.datagram_in(&P, &one, source(), 0, &mut entropy);
    assert!(
        out.send.is_empty() && out.events.is_empty(),
        "(a) an INIT in a suite B does not list is dropped with no reply"
    );
    let out = b.datagram_in(&P, &two, source(), 0, &mut entropy);
    assert_eq!(out.send.len(), 1, "(a) the same E_i in suite 2 is answered");
    assert_eq!(
        (out.send[0].bytes[0], out.send[0].bytes[2]),
        (0x02, 2),
        "(a) with a RESP in suite 2"
    );

    // (b) B lists both, and so does A's record there: the pair's suite is suite 1.
    let mut entropy = V1Inputs::default();
    let mut b = machine_of(&wb, false, Suite::AesGcm, &mut entropy);
    b.set_member(member(&wa), KeyStore::default());
    assert_eq!(b.suites(), Suites::BOTH);
    assert_eq!(b.suite_with(&wa.peer_id), Some(Some(Suite::AesGcm)));
    let out = b.datagram_in(&P, &two, source(), 0, &mut entropy);
    assert_eq!(
        out.send.len(),
        1,
        "(b) an INIT in the other listed suite is answered"
    );
    assert_eq!(
        (out.send[0].bytes[0], out.send[0].bytes[2]),
        (0x02, 2),
        "(b) with a RESP in suite 2"
    );
}

/// N91 on the reference's record (`n91-responder-suites`), on its own bytes. **(a)** B
/// lists suite 2 alone and is given the record's INIT of suite 1: no answer, as the
/// record has it (dropped at §4.1 step 1), one datagram counted as dropped and no index
/// in use; then the record's INIT of suite 2, which has the same `E_i`: B's RESP is the
/// record's, byte for byte. **(b)** B lists both, and the pair's suite is suite 1: the
/// same INIT of suite 2 is answered with the same RESP.
#[test]
fn n91_on_the_references_bytes_the_dropped_init_and_the_two_resps() {
    let all = vector("n91-responder-suites");
    let vectors = all.get("vectors").list();
    assert_eq!(vectors.len(), 1, "one vector");
    assert_eq!(vectors[0].get("id").text(), "N91");
    let cases = vectors[0].get("cases");
    let (wa, wb) = (who(true), who(false));

    // (a) B lists suite 2 alone.
    let a = cases.get("(a) B lists suite 2 alone");
    assert_eq!(a.get("B's list").text(), "2");
    let (one, two) = (
        a.get("the INIT of suite 1 (V1's)"),
        a.get("the INIT of suite 2 (V1's)"),
    );
    let (one_bytes, two_bytes) = (one.get("bytes").bytes(), two.get("bytes").bytes());
    assert_eq!(
        (
            one.get("suite byte").number(),
            two.get("suite byte").number()
        ),
        (1, 2)
    );
    assert_eq!((one_bytes[2], two_bytes[2]), (1, 2), "the INITs' suites");
    same(
        "(a) the first INIT's E_i",
        &one_bytes[8..40],
        one.get("E_i"),
    );
    same(
        "(a) the second INIT's E_i",
        &two_bytes[8..40],
        two.get("E_i"),
    );
    assert_eq!(one_bytes[8..40], two_bytes[8..40], "the two have one E_i");
    let mut entropy = V1Inputs::default();
    let mut b = machine_of(&wb, false, Suite::ChaChaPoly, &mut entropy);
    b.set_member(member(&wa), KeyStore::default());
    assert_eq!(b.suites(), Suites::TWO);
    let first = a.get("0 s: the INIT of suite 1");
    assert!(
        matches!(first.get("answer"), Json::Null),
        "(a) the record has no answer to the first"
    );
    assert_eq!(first.get("dropped at").text(), "4.1/1");
    let before = b.counters().dropped;
    let out = b.datagram_in(&P, &one_bytes, source(), 0, &mut entropy);
    assert!(
        out.send.is_empty() && out.events.is_empty(),
        "(a) the record's INIT of suite 1 is dropped with no reply"
    );
    assert_eq!(b.counters().dropped, before + 1, "(a) and counted");
    assert_eq!(b.indexes(), 0, "(a) nothing is held for it");
    let second = a.get("0.001 s: the INIT of suite 2, same E_i");
    assert_eq!(second.get("answer").text(), "RESP");
    assert_eq!(second.get("suite of the answer").number(), 2);
    let out = b.datagram_in(&P, &two_bytes, source(), 1, &mut entropy);
    assert_eq!(out.send.len(), 1, "(a) the same E_i in suite 2 is answered");
    same("(a) B's RESP", &out.send[0].bytes, second.get("bytes"));
    assert_eq!(
        b.counters().dropped,
        before + 1,
        "(a) and nothing more is dropped"
    );

    // (b) B lists both, and so does A's record there: the pair's suite is suite 1.
    let case = cases.get("(b) both list both suites");
    let lists = case.get("A's list and B's list").list();
    assert_eq!((lists[0].text(), lists[1].text()), ("1,2", "1,2"));
    assert_eq!(
        case.get("the suite A's rule gives the pair (§4.1)")
            .number(),
        1
    );
    let answer = case.get("0 s: V1's INIT of suite 2");
    assert_eq!(answer.get("answer").text(), "RESP");
    assert_eq!(answer.get("suite of the answer").number(), 2);
    let mut entropy = V1Inputs::default();
    let mut b = machine_of(&wb, false, Suite::AesGcm, &mut entropy);
    b.set_member(member(&wa), KeyStore::default());
    assert_eq!(b.suites(), Suites::BOTH);
    assert_eq!(b.suite_with(&wa.peer_id), Some(Some(Suite::AesGcm)));
    let out = b.datagram_in(&P, &two_bytes, source(), 0, &mut entropy);
    assert_eq!(out.send.len(), 1, "(b) an INIT in the other listed suite");
    same("(b) B's RESP", &out.send[0].bytes, answer.get("bytes"));
    assert_eq!(
        answer.get("bytes").bytes(),
        second.get("bytes").bytes(),
        "the record's two RESPs of suite 2 are the same bytes"
    );
}

/// §4.5 step 1, "a listed `suite`": a CONF in a suite the responder does not list is
/// dropped, with no ACK and no session. A and B list both suites, so the handshake is
/// in suite 1; between its RESP and its CONF, B's own record comes to list suite 2
/// alone (an entry it has applied). The CONF's biscuit opens and its tag is good: only
/// the list refuses it. With B's list unchanged the same exchange makes the session.
/// Mutation caught: "the responder takes a CONF in a suite it does not list".
#[test]
fn a_conf_in_a_suite_the_responder_no_longer_lists_is_dropped() {
    let (wa, wb) = (who(true), who(false));
    for changed in [false, true] {
        // Each machine draws for itself (the session that the unchanged run makes is
        // restricted, and a pair-key exchange starts on it).
        let (mut ea, mut eb) = (Counting::default(), Counting { n: 1_000_000 });
        let mut a = machine_of(&wa, false, Suite::AesGcm, &mut ea);
        let mut b = machine_of(&wb, false, Suite::AesGcm, &mut eb);
        a.set_member(member(&wb), KeyStore::default());
        b.set_member(member(&wa), KeyStore::default());
        let mut out = Output::default();
        a.connect(&P, &wb.peer_id, 0, &mut ea, &mut out)
            .expect("A starts");
        assert_eq!(out.send[0].bytes[2], 1, "the INIT is in suite 1");
        let resp = b.datagram_in(&P, &out.send[0].bytes, source(), 0, &mut eb);
        assert_eq!(resp.send.len(), 1, "B answers");
        let conf = a.datagram_in(&P, &resp.send[0].bytes, source(), 0, &mut ea);
        assert_eq!(
            (conf.send[0].bytes[0], conf.send[0].bytes[1]),
            (0x04, 1),
            "A's CONF, in suite 1"
        );
        if changed {
            b.set_suites(Suites::TWO);
        }
        let got = b.datagram_in(&P, &conf.send[0].bytes, source(), 0, &mut eb);
        let held = [Slot::Current, Slot::RestrictedTheirs, Slot::ControlOnly]
            .into_iter()
            .any(|slot| b.session(&wa.peer_id, slot).is_some());
        if changed {
            assert!(
                got.send.is_empty() && got.events.is_empty(),
                "a CONF in a suite B no longer lists gets no ACK"
            );
            assert!(!held, "and makes no session at B");
        } else {
            assert!(
                !got.send.is_empty(),
                "with the list unchanged B sends its ACK"
            );
            assert!(held, "and holds the session");
        }
    }
}

/// V3 and V14 through two endpoints: a joiner with a join code and a hub with the
/// invite. Every handshake message equals the reference's, both ends hold a join
/// session, and the invite is bound to the joiner's static key. Then what a join
/// session may and may not carry, through that real session.
#[test]
fn v3_and_v14_a_join_through_two_endpoints() {
    let file = vector("v03-v14-join");
    for (n, suite) in [(1u8, Suite::AesGcm), (2, Suite::ChaChaPoly)] {
        let v = file.get(&format!("suite {n}"));
        let code = normalize_code(v.get("join code").text()).expect("a code");
        let id = invite_id(&P, &NETWORK, &code);
        let psk = join_psk(&P, &NETWORK, &code, &id).expect("ok");
        let (wj, wh) = (who(true), who(false));
        let mut entropy = V1Inputs::default();
        // The hub holds the invite. The joiner is in nobody's roster and has nobody in its own.
        let mut hub = machine_of(&wh, true, suite, &mut entropy);
        let principal = hub.add_invite(id, Zeroizing::new(*psk));
        let mut joiner = machine_of(&wj, false, suite, &mut entropy);
        assert_eq!(
            joiner.join_held(P.dh_public(&wh.secret), id, Zeroizing::new(*psk)),
            principal
        );
        assert_eq!((hub.peers(), joiner.peers()), (1, 1));
        assert_eq!(hub.invite_bound_to(&id), None);

        let mut out = Output::default();
        joiner
            .connect(&P, &principal, 0, &mut entropy, &mut out)
            .expect("the joiner starts");
        same("INIT", &out.send[0].bytes, v.get("INIT").get("bytes"));
        let resp = hub.datagram_in(&P, &out.send[0].bytes, source(), 0, &mut entropy);
        same("RESP", &resp.send[0].bytes, v.get("RESP").get("bytes"));
        assert_eq!(hub.invite_bound_to(&id), None, "an INIT binds nothing");
        let conf = joiner.datagram_in(&P, &resp.send[0].bytes, source(), 0, &mut entropy);
        same("CONF", &conf.send[0].bytes, v.get("CONF"));
        let ack = hub.datagram_in(&P, &conf.send[0].bytes, source(), 0, &mut entropy);
        same("ACK", &ack.send[0].bytes, v.get("ACK"));
        assert_eq!(
            ack.send.len(),
            1,
            "the hub runs no pair-key exchange on a join session"
        );
        let done = joiner.datagram_in(&P, &ack.send[0].bytes, source(), 0, &mut entropy);
        assert!(done.send.is_empty());

        // V14: the CONF bound the invite to the biscuit's S_i.
        let bound = hub
            .invite_bound_to(&id)
            .expect("bound when the session was created");
        same(
            "the bound static key",
            &bound,
            v.get("invite bound after CONF (biscuit S_i)"),
        );
        assert!(matches!(
            hub.session(&principal, Slot::RestrictedTheirs),
            Some((_, Kind::Join))
        ));
        assert!(matches!(
            joiner.session(&principal, Slot::RestrictedMine),
            Some((_, Kind::Join))
        ));
        assert!(hub.session(&principal, Slot::Current).is_none());

        // What a join session carries: the joiner's frames, and nothing of the roster's
        // other than what §4.9 lists; no pair-key frame; no IP.
        let send = |e: &mut Endpoint<OpenGate>, entropy: &mut V1Inputs, ctype: u8, now: u64| {
            let mut out = Output::default();
            let r = e.send_control(
                &P,
                &principal,
                &ControlOut {
                    ctype,
                    body: b"join",
                },
                now,
                entropy,
                &mut out,
            );
            (r, out.send)
        };
        let (r, sent) = send(&mut joiner, &mut entropy, 0x20, 1);
        r.expect("J_HELLO");
        let got = hub.datagram_in(&P, &sent[0].bytes, source(), 1, &mut entropy);
        assert_eq!(got.control.len(), 1);
        assert_eq!(
            (got.control[0].peer, got.control[0].ctype),
            (principal, 0x20)
        );
        let (r, sent) = send(&mut hub, &mut entropy, 0x21, 1);
        r.expect("J_NONCE");
        assert_eq!(
            joiner
                .datagram_in(&P, &sent[0].bytes, source(), 1, &mut entropy)
                .control[0]
                .ctype,
            0x21
        );
        // Control §8.1's rows 0x28 to 0x2C are none of a join session's (the invite's
        // result, co-signature and withdrawal, and HELD_END): refused both ways too.
        for ctype in [
            0x01u8, 0x05, 0x10, 0x15, 0x16, 0x17, 0x1A, 0x1B, 0x25, 0x38, 0x28, 0x29, 0x2A, 0x2B,
            0x2C,
        ] {
            assert_eq!(
                send(&mut joiner, &mut entropy, ctype, 1).0,
                Err(Refused::NotAllowed),
                "{ctype:#04x}"
            );
            assert_eq!(
                send(&mut hub, &mut entropy, ctype, 1).0,
                Err(Refused::NotAllowed),
                "{ctype:#04x}"
            );
        }
        let packet = ip_packet();
        let ip = IpOut {
            class: Class::Ip,
            lane: 0,
            packet: &packet,
        };
        let mut out = Output::default();
        assert_eq!(
            joiner.send_ip(&P, &principal, &ip, 1, &mut entropy, &mut out),
            Err(Refused::NoSession)
        );
        assert_eq!(
            hub.send_ip(&P, &principal, &ip, 1, &mut entropy, &mut out),
            Err(Refused::NoSession)
        );
        assert!(out.send.is_empty());

        // The hub never initiates on a join session.
        let mut out = Output::default();
        assert_eq!(
            hub.connect(&P, &principal, 1, &mut entropy, &mut out),
            Err(Refused::NotAllowed)
        );
        // The joiner renews like any initiator: at REKEY_AFTER, when it next sends.
        assert_eq!(send(&mut joiner, &mut entropy, 0x22, 119_999).1.len(), 1);
        let (_, sent) = send(&mut joiner, &mut entropy, 0x22, 120_000);
        assert_eq!(
            sent.iter().map(|d| d.bytes[0]).collect::<Vec<_>>(),
            vec![0x06, 0x01]
        );

        // Another machine with the same code is now refused: the invite is bound.
        let other = Who {
            peer_id: [0x55; 16],
            secret: [0x31; 32],
            kem_seed: [0x32; 64],
        };
        let mut second = machine_of(&other, false, suite, &mut entropy);
        second.join_held(P.dh_public(&wh.secret), id, Zeroizing::new(*psk));
        let mut out = Output::default();
        second
            .connect(&P, &principal, 2, &mut entropy, &mut out)
            .expect("it tries");
        let before = hub.counters().dropped;
        assert!(
            hub.datagram_in(&P, &out.send[0].bytes, source(), 2, &mut entropy)
                .send
                .is_empty()
        );
        assert_eq!(hub.counters().dropped, before + 1);
        // Ending the invite ends its session and its state.
        hub.remove_join(&id);
        assert_eq!((hub.peers(), hub.indexes()), (0, 0));
    }
}

/// N61 (§4.9, draft 60), this crate's own reading until the reference has the row: an
/// invite that has ended while its join session is up takes no new join handshake, and
/// the session goes on. Two runs for each suite: (a) the joiner's INIT for a new
/// handshake after the end; (b) a CONF of a handshake the joiner began BEFORE the end,
/// arriving after it. In both, a control frame crosses each way on the session that is
/// up, after the end.
#[test]
fn n61_an_ended_invite_takes_no_new_join_handshake_and_its_session_goes_on() {
    let file = vector("v03-v14-join");
    for (n, suite) in [(1u8, Suite::AesGcm), (2, Suite::ChaChaPoly)] {
        let v = file.get(&format!("suite {n}"));
        let code = normalize_code(v.get("join code").text()).expect("a code");
        let id = invite_id(&P, &NETWORK, &code);
        let psk = join_psk(&P, &NETWORK, &code, &id).expect("ok");
        for conf_in_flight in [false, true] {
            let what = format!("suite {n}, a CONF in flight: {conf_in_flight}");
            let (wj, wh) = (who(true), who(false));
            let mut entropy = V1Inputs::default();
            let mut hub = machine_of(&wh, true, suite, &mut entropy);
            let principal = hub.add_invite(id, Zeroizing::new(*psk));
            let mut joiner = machine_of(&wj, false, suite, &mut entropy);
            joiner.join_held(P.dh_public(&wh.secret), id, Zeroizing::new(*psk));
            // The join session, as V3 makes it.
            let mut out = Output::default();
            joiner
                .connect(&P, &principal, 0, &mut entropy, &mut out)
                .expect("the joiner starts");
            let resp = hub.datagram_in(&P, &out.send[0].bytes, source(), 0, &mut entropy);
            let conf = joiner.datagram_in(&P, &resp.send[0].bytes, source(), 0, &mut entropy);
            let ack = hub.datagram_in(&P, &conf.send[0].bytes, source(), 0, &mut entropy);
            joiner.datagram_in(&P, &ack.send[0].bytes, source(), 0, &mut entropy);
            assert!(hub.invite_bound_to(&id).is_some(), "{what}");
            let up = hub.session(&principal, Slot::RestrictedTheirs).map(|s| s.0);
            assert!(up.is_some(), "{what}");
            let send = |e: &mut Endpoint<OpenGate>, entropy: &mut V1Inputs, ctype: u8, now: u64| {
                let mut out = Output::default();
                let r = e.send_control(
                    &P,
                    &principal,
                    &ControlOut {
                        ctype,
                        body: b"join",
                    },
                    now,
                    entropy,
                    &mut out,
                );
                (r, out.send)
            };
            // The joiner renews at REKEY_AFTER, when it next sends: a frame, and an INIT.
            let (_, sent) = send(&mut joiner, &mut entropy, 0x22, 120_000);
            assert_eq!(
                sent.iter().map(|d| d.bytes[0]).collect::<Vec<_>>(),
                vec![0x06, 0x01],
                "{what}"
            );
            let init = sent[1].bytes.clone();
            let before = hub.counters().dropped;
            if conf_in_flight {
                // The INIT is answered while the invite is live; the invite ends; the
                // CONF then arrives.
                let resp = hub.datagram_in(&P, &init, source(), 120_000, &mut entropy);
                assert_eq!(
                    resp.send.len(),
                    1,
                    "{what}: a RESP while the invite is live"
                );
                assert!(hub.end_invite(&id), "{what}");
                let conf =
                    joiner.datagram_in(&P, &resp.send[0].bytes, source(), 120_000, &mut entropy);
                assert_eq!(conf.send[0].bytes[0], 0x04, "{what}: the joiner's CONF");
                let got = hub.datagram_in(&P, &conf.send[0].bytes, source(), 120_001, &mut entropy);
                assert!(got.send.is_empty(), "{what}: no ACK");
            } else {
                assert!(hub.end_invite(&id), "{what}");
                let got = hub.datagram_in(&P, &init, source(), 120_000, &mut entropy);
                assert!(got.send.is_empty(), "{what}: no RESP and no cookie");
            }
            assert_eq!(
                hub.counters().dropped,
                before + 1,
                "{what}: dropped and counted"
            );
            assert!(!hub.end_invite(&id), "{what}: ended once");
            // No second session, and the one that was up is the one that is up.
            assert_eq!(
                hub.session(&principal, Slot::RestrictedTheirs).map(|s| s.0),
                up,
                "{what}"
            );
            assert!(hub.session(&principal, Slot::Current).is_none(), "{what}");
            // N61's two frames: a J_REFUSED from the hub and a J_HELLO from the joiner.
            let (r, sent) = send(&mut hub, &mut entropy, 0x24, 121_000);
            r.unwrap_or_else(|e| panic!("{what}: the hub's frame: {e:?}"));
            let frame = sent
                .iter()
                .find(|d| d.bytes[0] == 0x06)
                .unwrap_or_else(|| panic!("{what}: a transport packet"));
            let got = joiner.datagram_in(&P, &frame.bytes, source(), 121_000, &mut entropy);
            assert_eq!(got.control.len(), 1, "{what}: delivered at the joiner");
            assert_eq!(got.control[0].ctype, 0x24, "{what}");
            let (r, sent) = send(&mut joiner, &mut entropy, 0x20, 121_000);
            r.unwrap_or_else(|e| panic!("{what}: the joiner's frame: {e:?}"));
            let frame = sent
                .iter()
                .find(|d| d.bytes[0] == 0x06)
                .unwrap_or_else(|| panic!("{what}: a transport packet"));
            let got = hub.datagram_in(&P, &frame.bytes, source(), 121_000, &mut entropy);
            assert_eq!(got.control.len(), 1, "{what}: delivered at the hub");
            assert_eq!(
                (got.control[0].peer, got.control[0].ctype),
                (principal, 0x20),
                "{what}"
            );
            // The invite is a principal until it is removed; then it and its session go.
            assert_eq!(hub.peers(), 1, "{what}");
            hub.remove_join(&id);
            assert_eq!((hub.peers(), hub.indexes()), (0, 0), "{what}");
        }
    }
}

/// N82 (§4.9, draft 77), this crate's own reading until the reference's record is in: a
/// hub under a suspension of its own. Its join session of 0 s is erased at 5 s, when the
/// notice against the hub is in force there, and no packet is sent on it; the invite is
/// still live and still bound. A join INIT at 10 s is dropped at step 6. The suspension
/// ends at 30 s; the INIT of 40 s is answered, and a `J_HELLO` at 45 s on the session it
/// makes is delivered. At 50 s another static key with the same code is dropped: the
/// invite kept its binding. And a handshake the hub answered at 4 s makes no session
/// when its CONF comes after the notice (§4.5 step 4). (Each later INIT is from the
/// joiner started again with the same static key and the same code.)
#[test]
fn n82_a_hub_under_a_suspension_of_its_own_answers_no_join_and_keeps_its_invite() {
    let file = vector("v03-v14-join");
    for (n, suite) in [(1u8, Suite::AesGcm), (2, Suite::ChaChaPoly)] {
        let v = file.get(&format!("suite {n}"));
        let code = normalize_code(v.get("join code").text()).expect("a code");
        let id = invite_id(&P, &NETWORK, &code);
        let psk = join_psk(&P, &NETWORK, &code, &id).expect("ok");
        for conf_in_flight in [false, true] {
            let what = format!("suite {n}, a CONF in flight: {conf_in_flight}");
            let (wj, wh) = (who(true), who(false));
            let mut entropy = V1Inputs::default();
            let mut hub = machine_of(&wh, true, suite, &mut entropy);
            let principal = hub.add_invite(id, Zeroizing::new(*psk));
            // A joiner with `w`'s static key and the code, and the INIT it sends at `now`.
            let starts = |w: &Who, entropy: &mut V1Inputs, now: u64| {
                let mut joiner = machine_of(w, false, suite, entropy);
                joiner.join_held(P.dh_public(&wh.secret), id, Zeroizing::new(*psk));
                let mut out = Output::default();
                joiner
                    .connect(&P, &principal, now, entropy, &mut out)
                    .expect("the joiner starts");
                assert_eq!(out.send[0].bytes[0], 0x01, "an INIT");
                (joiner, out.send[0].bytes.clone())
            };
            // 0 s: the join session, as V3 makes it. The invite is bound at its CONF.
            let (mut joiner, init) = starts(&wj, &mut entropy, 0);
            let resp = hub.datagram_in(&P, &init, source(), 0, &mut entropy);
            let conf = joiner.datagram_in(&P, &resp.send[0].bytes, source(), 0, &mut entropy);
            let ack = hub.datagram_in(&P, &conf.send[0].bytes, source(), 0, &mut entropy);
            joiner.datagram_in(&P, &ack.send[0].bytes, source(), 0, &mut entropy);
            let bound = hub.invite_bound_to(&id);
            assert_eq!(bound, Some(P.dh_public(&wj.secret)), "{what}");
            let up = hub
                .session(&principal, Slot::RestrictedTheirs)
                .map(|s| s.0)
                .unwrap_or_else(|| panic!("{what}: the join session"));
            // 4 s, in one run: a handshake the hub answers just before the notice.
            let pending = conf_in_flight.then(|| {
                let (mut again, init) = starts(&wj, &mut entropy, 4_000);
                let resp = hub.datagram_in(&P, &init, source(), 4_000, &mut entropy);
                assert_eq!(resp.send.len(), 1, "{what}: a RESP before the notice");
                let conf =
                    again.datagram_in(&P, &resp.send[0].bytes, source(), 4_000, &mut entropy);
                assert_eq!(conf.send[0].bytes[0], 0x04, "{what}: the joiner's CONF");
                conf.send[0].bytes.clone()
            });
            // 5 s: a notice against the hub itself is in force at it.
            hub.clock(5_000);
            hub.set_suspended(true);
            assert!(
                Slot::ALL
                    .iter()
                    .all(|slot| hub.session(&principal, *slot).is_none()),
                "{what}: every join session is erased"
            );
            let told = hub.tick(&P, 5_000, &mut entropy);
            assert!(told.send.is_empty(), "{what}: no packet is sent on it");
            assert!(
                told.events.iter().any(|e| matches!(
                    e,
                    Event::Erased { peer, session } if *peer == principal && *session == up
                )),
                "{what}: the layer above is told"
            );
            assert_eq!(hub.invite_bound_to(&id), bound, "{what}: still bound");
            assert_eq!(hub.peers(), 1, "{what}: the invite is kept");
            // The CONF of the handshake of 4 s: no ACK and no session.
            if let Some(conf) = pending {
                let before = hub.counters().dropped;
                let got = hub.datagram_in(&P, &conf, source(), 5_001, &mut entropy);
                assert!(got.send.is_empty(), "{what}: no ACK");
                assert_eq!(hub.counters().dropped, before + 1, "{what}");
            }
            // 10 s: a join INIT, the same static key and the same code.
            let before = hub.counters().dropped;
            let (_, init) = starts(&wj, &mut entropy, 10_000);
            let got = hub.datagram_in(&P, &init, source(), 10_000, &mut entropy);
            assert!(got.send.is_empty(), "{what}: no RESP and no cookie at 10 s");
            assert_eq!(
                hub.counters().dropped,
                before + 1,
                "{what}: dropped and counted"
            );
            assert!(
                Slot::ALL
                    .iter()
                    .all(|slot| hub.session(&principal, *slot).is_none()),
                "{what}: and no session"
            );
            assert_eq!(hub.invite_bound_to(&id), bound, "{what}");
            // 30 s: the suspension is no longer in force at the hub. It starts nothing.
            hub.clock(30_000);
            hub.set_suspended(false);
            let quiet = hub.tick(&P, 30_000, &mut entropy);
            assert!(quiet.send.is_empty(), "{what}: the hub starts no handshake");
            // 40 s: the INIT is answered, and the handshake makes a join session.
            let (mut joiner, init) = starts(&wj, &mut entropy, 40_000);
            let resp = hub.datagram_in(&P, &init, source(), 40_000, &mut entropy);
            assert_eq!(resp.send.len(), 1, "{what}: a RESP at 40 s");
            let conf = joiner.datagram_in(&P, &resp.send[0].bytes, source(), 40_000, &mut entropy);
            let ack = hub.datagram_in(&P, &conf.send[0].bytes, source(), 40_000, &mut entropy);
            assert_eq!(ack.send.len(), 1, "{what}: the ACK");
            joiner.datagram_in(&P, &ack.send[0].bytes, source(), 40_000, &mut entropy);
            assert!(
                hub.session(&principal, Slot::RestrictedTheirs).is_some(),
                "{what}: a join session at the hub"
            );
            // 45 s: a J_HELLO on it is delivered at the hub.
            let mut out = Output::default();
            joiner
                .send_control(
                    &P,
                    &principal,
                    &ControlOut {
                        ctype: 0x20,
                        body: b"join",
                    },
                    45_000,
                    &mut entropy,
                    &mut out,
                )
                .unwrap_or_else(|e| panic!("{what}: the joiner's frame: {e:?}"));
            let frame = out
                .send
                .iter()
                .find(|d| d.bytes[0] == 0x06)
                .unwrap_or_else(|| panic!("{what}: a transport packet"));
            let got = hub.datagram_in(&P, &frame.bytes, source(), 45_000, &mut entropy);
            assert_eq!(got.control.len(), 1, "{what}: delivered at the hub");
            assert_eq!(
                (got.control[0].peer, got.control[0].ctype),
                (principal, 0x20),
                "{what}"
            );
            // 50 s: another static key with the same code. The invite kept its binding.
            let before = hub.counters().dropped;
            let (_, init) = starts(&who_c(), &mut entropy, 50_000);
            let got = hub.datagram_in(&P, &init, source(), 50_000, &mut entropy);
            assert!(got.send.is_empty(), "{what}: no RESP at 50 s");
            assert_eq!(hub.counters().dropped, before + 1, "{what}");
            assert_eq!(hub.invite_bound_to(&id), bound, "{what}");
        }
    }
}

/// N62 (§4.9, draft 61) at two real endpoints, this crate's own reading until the
/// reference's record is in: on V3's join session each end tries to send a control frame
/// of every `ctype` from 0x00 to 0xFF, before any `J_DONE` and again after one has been
/// sent by the hub and delivered to the joiner. What an end may send is the row's list
/// for its direction and time; everything else is refused at the sender, and nothing is
/// put on the wire for it. Each frame that IS sent is given to the other end, which
/// delivers it. (What a RECEIVER does with a frame its sender should not have sent is
/// the table's own test, `tests/ctypes.rs`, judged for all 256 at both ends: an endpoint
/// cannot be made to send one.) And the two halves of "after": a hub that has sent a
/// `J_DONE` the joiner never got sends an ENTRY, and the joiner drops and counts it.
#[test]
fn n62_what_a_join_session_carries_each_way_before_and_after_j_done() {
    let file = vector("v03-v14-join");
    let v = file.get("suite 2");
    let code = normalize_code(v.get("join code").text()).expect("a code");
    let id = invite_id(&P, &NETWORK, &code);
    let psk = join_psk(&P, &NETWORK, &code, &id).expect("ok");
    let joined = || {
        let (wj, wh) = (who(true), who(false));
        let mut entropy = V1Inputs::default();
        let mut hub = machine_of(&wh, true, Suite::ChaChaPoly, &mut entropy);
        let principal = hub.add_invite(id, Zeroizing::new(*psk));
        let mut joiner = machine_of(&wj, false, Suite::ChaChaPoly, &mut entropy);
        joiner.join_held(P.dh_public(&wh.secret), id, Zeroizing::new(*psk));
        let mut out = Output::default();
        joiner
            .connect(&P, &principal, 0, &mut entropy, &mut out)
            .expect("the joiner starts");
        let resp = hub.datagram_in(&P, &out.send[0].bytes, source(), 0, &mut entropy);
        let conf = joiner.datagram_in(&P, &resp.send[0].bytes, source(), 0, &mut entropy);
        let ack = hub.datagram_in(&P, &conf.send[0].bytes, source(), 0, &mut entropy);
        joiner.datagram_in(&P, &ack.send[0].bytes, source(), 0, &mut entropy);
        (hub, joiner, principal, entropy)
    };
    let one = |from: &mut Endpoint<OpenGate>,
               principal: &[u8; 16],
               entropy: &mut V1Inputs,
               ctype: u8,
               now: u64| {
        let mut out = Output::default();
        let r = from.send_control(
            &P,
            principal,
            &ControlOut { ctype, body: b"x" },
            now,
            entropy,
            &mut out,
        );
        (r, out.send)
    };
    // One end tries every ctype; what goes on the wire is given to the other end, which
    // must deliver it. Returns the ctypes sent.
    let sweep = |from: &mut Endpoint<OpenGate>,
                 to: &mut Endpoint<OpenGate>,
                 principal: &[u8; 16],
                 entropy: &mut V1Inputs,
                 now: u64|
     -> Vec<u8> {
        let mut sent = Vec::new();
        for ctype in 0..=255u8 {
            let (r, wire) = one(from, principal, entropy, ctype, now);
            match r {
                Ok(()) => {
                    assert_eq!(wire.len(), 1, "{ctype:#04x}: one packet");
                    let got = to.datagram_in(&P, &wire[0].bytes, source(), now, entropy);
                    assert_eq!(got.control.len(), 1, "{ctype:#04x}: delivered");
                    assert_eq!(got.control[0].ctype, ctype);
                    sent.push(ctype);
                }
                Err(e) => {
                    assert_eq!(e, Refused::NotAllowed, "{ctype:#04x}");
                    assert!(wire.is_empty(), "{ctype:#04x}: nothing on the wire");
                }
            }
        }
        sent
    };
    let (mut hub, mut joiner, principal, mut entropy) = joined();
    // Before J_DONE, the joiner.
    assert_eq!(
        sweep(&mut joiner, &mut hub, &principal, &mut entropy, 1_000),
        [0x20, 0x22, 0x30, 0x31],
        "from the joiner, before"
    );
    // The hub's sweep sends 0x21 and then 0x23: from that frame on it is "after" for
    // the hub (it sent one) and for the joiner (one was delivered). So 0x12 and 0x13,
    // tried before 0x23, are refused, and 0x26 and 0x27, tried after it, go.
    assert_eq!(
        sweep(&mut hub, &mut joiner, &principal, &mut entropy, 2_000),
        [0x21, 0x23, 0x24, 0x26, 0x27, 0x30, 0x31],
        "from the hub: before J_DONE up to 0x23, after it from there"
    );
    // After J_DONE, both whole.
    assert_eq!(
        sweep(&mut joiner, &mut hub, &principal, &mut entropy, 3_000),
        [0x11, 0x20, 0x22, 0x27, 0x30, 0x31],
        "from the joiner, after"
    );
    assert_eq!(
        sweep(&mut hub, &mut joiner, &principal, &mut entropy, 4_000),
        [0x12, 0x13, 0x21, 0x23, 0x24, 0x26, 0x27, 0x30, 0x31],
        "from the hub, after"
    );
    assert_eq!(
        (
            hub.counters().ctype_refused,
            joiner.counters().ctype_refused
        ),
        (0, 0),
        "nothing that was sent was refused where it arrived"
    );

    // The hub before any J_DONE, whole: on a fresh pair, 0x23 set aside.
    let (mut hub, mut joiner, principal, mut entropy) = joined();
    let before: Vec<u8> = (0..=255u8)
        .filter(|c| *c != 0x23)
        .filter(|c| one(&mut hub, &principal, &mut entropy, *c, 1_000).0.is_ok())
        .collect();
    assert_eq!(
        before,
        [0x21, 0x24, 0x30, 0x31],
        "from the hub, before (0x23 apart)"
    );
    // The hub sends J_DONE and the joiner never gets it: the hub is "after", the joiner
    // is not. The hub's ENTRY goes on the wire; the joiner drops it and counts it.
    let (r, lost) = one(&mut hub, &principal, &mut entropy, 0x23, 2_000);
    r.expect("J_DONE is sent");
    let (r, wire) = one(&mut hub, &principal, &mut entropy, 0x12, 2_000);
    r.expect("after its own J_DONE the hub sends an ENTRY");
    let refused = joiner.counters().ctype_refused;
    let dropped = joiner.counters().dropped;
    let got = joiner.datagram_in(&P, &wire[0].bytes, source(), 2_000, &mut entropy);
    assert!(
        got.control.is_empty(),
        "a joiner to which no J_DONE was delivered takes no 0x12"
    );
    assert_eq!(joiner.counters().ctype_refused, refused + 1);
    assert_eq!(
        joiner.counters().dropped,
        dropped,
        "it authenticated: refused by its type"
    );
    // And the joiner, not being "after", sends no GET_ENTRIES.
    assert_eq!(
        one(&mut joiner, &principal, &mut entropy, 0x11, 2_000).0,
        Err(Refused::NotAllowed)
    );
    // The lost J_DONE arrives late: from then the joiner is "after" too.
    let got = joiner.datagram_in(&P, &lost[0].bytes, source(), 2_500, &mut entropy);
    assert_eq!(got.control.len(), 1);
    let (r, wire) = one(&mut joiner, &principal, &mut entropy, 0x11, 2_500);
    r.expect("GET_ENTRIES after J_DONE was delivered");
    let got = hub.datagram_in(&P, &wire[0].bytes, source(), 2_500, &mut entropy);
    assert_eq!(
        got.control.len(),
        1,
        "a hub that has sent J_DONE takes 0x11"
    );
}

/// V3's join session in suite 1, made at two endpoints of this crate on V3's bytes: the
/// hub (holding the invite), the joiner, the invite's principal and id, the entropy.
fn v3_join_suite_1() -> (
    Endpoint<OpenGate>,
    Endpoint<OpenGate>,
    [u8; 16],
    [u8; 8],
    V1Inputs,
) {
    let file = vector("v03-v14-join");
    let v = file.get("suite 1");
    let code = normalize_code(v.get("join code").text()).expect("a code");
    let id = invite_id(&P, &NETWORK, &code);
    let psk = join_psk(&P, &NETWORK, &code, &id).expect("ok");
    let (wj, wh) = (who(true), who(false));
    let mut entropy = V1Inputs::default();
    let mut hub = machine_of(&wh, true, Suite::AesGcm, &mut entropy);
    let principal = hub.add_invite(id, Zeroizing::new(*psk));
    let mut joiner = machine_of(&wj, false, Suite::AesGcm, &mut entropy);
    joiner.join_held(P.dh_public(&wh.secret), id, Zeroizing::new(*psk));
    let mut out = Output::default();
    joiner
        .connect(&P, &principal, 0, &mut entropy, &mut out)
        .expect("the joiner starts");
    same("INIT", &out.send[0].bytes, v.get("INIT").get("bytes"));
    let resp = hub.datagram_in(&P, &out.send[0].bytes, source(), 0, &mut entropy);
    let conf = joiner.datagram_in(&P, &resp.send[0].bytes, source(), 0, &mut entropy);
    same("CONF", &conf.send[0].bytes, v.get("CONF"));
    let ack = hub.datagram_in(&P, &conf.send[0].bytes, source(), 0, &mut entropy);
    joiner.datagram_in(&P, &ack.send[0].bytes, source(), 0, &mut entropy);
    (hub, joiner, principal, id, entropy)
}

/// N61 on the reference's bytes (`spec/vectors/n61-ended-invite.json`, suite 1, on V3's
/// join). The hub is this crate's; every packet the joiner sends after V3 is the
/// record's, given to the hub at the record's second: the INIT of a second handshake
/// while the invite is live (answered); after the invite's end, a new INIT and the CONF
/// of the handshake begun before it (each dropped: no answer, one more drop counted, no
/// second session); the record's two control packets at 23 s on the session that is up
/// (its `J_HELLO` delivered at this hub, its `J_REFUSED` delivered at V3's joiner); at
/// 180 s the session is gone, and the third INIT is dropped.
///
/// THE CONTROL: the same bytes at a second hub, the same but for its invite still being
/// live, ARE answered: the INIT at 21 s with a RESP, the CONF at 22 s with an ACK and a
/// new join session. So the bytes are good at this crate's hub, and what drops them
/// at the first is the invite's end and nothing else. (This crate reports that a
/// datagram was dropped, not at which step; the record's "4.1/6" and "4.5/4" are what
/// the control shows.) The hub's own RESP at 10 s is not compared with the record's:
/// its ephemeral values and its index are the record's own, and this hub is given V1's.
///
/// One thing here is the daemon's and not in the record: the endpoint keeps an ended
/// invite as a principal until `remove_join`, which the daemon calls when the
/// principal's last session has gone. The test calls it at 180 s, as the daemon would.
#[test]
fn n61_on_the_references_bytes_an_ended_invite_and_the_same_bytes_at_a_live_one() {
    let record = vector("n61-ended-invite");
    assert_eq!(record.get("id").text(), "N61");
    let steps = record.get("steps").list();
    assert_eq!(steps.len(), 8);
    let step = |t: u64| -> &Json {
        steps
            .iter()
            .find(|s| s.get("t").number() == t)
            .unwrap_or_else(|| panic!("no step at {t} s"))
    };
    for ended in [true, false] {
        let what = if ended {
            "the invite ended"
        } else {
            "the control: the invite live"
        };
        let (mut hub, mut joiner, principal, id, mut entropy) = v3_join_suite_1();
        let up = hub
            .session(&principal, Slot::RestrictedTheirs)
            .expect("the join session");
        let indexes = hub.indexes();
        // t = 10: a second handshake begins while the invite is live.
        let init = step(10).get("INIT").bytes();
        let got = hub.datagram_in(&P, &init, source(), 10_000, &mut entropy);
        assert_eq!(got.send.len(), 1, "{what}: a RESP at 10 s");
        assert_eq!(got.send[0].bytes[0], 0x02, "{what}");
        // t = 20: the invite ends.
        if ended {
            assert!(hub.end_invite(&id), "{what}");
        }
        // t = 21: a new INIT. t = 22: the CONF of the handshake begun before the end.
        let before = hub.counters().dropped;
        let init = step(21).get("INIT").bytes();
        let at21 = hub.datagram_in(&P, &init, source(), 21_000, &mut entropy);
        let conf = step(22).get("CONF").bytes();
        let at22 = hub.datagram_in(&P, &conf, source(), 22_000, &mut entropy);
        if !ended {
            assert_eq!(at21.send.len(), 1, "{what}: the INIT is answered");
            assert_eq!(at21.send[0].bytes[0], 0x02, "{what}: with a RESP");
            assert_eq!(at22.send.len(), 1, "{what}: the CONF is answered");
            assert_eq!(at22.send[0].bytes.len(), 32, "{what}: with an ACK");
            assert_eq!(hub.counters().dropped, before, "{what}: nothing dropped");
            // The CONF made a join session: a new one in the place of V3's (a renewed
            // join session takes the slot of the one before it).
            let now = hub.session(&principal, Slot::RestrictedTheirs);
            assert!(
                now.is_some() && now != Some(up),
                "{what}: a new join session"
            );
            continue;
        }
        assert!(step(21).get("result").text().starts_with("dropped at"));
        assert!(step(22).get("result").text().starts_with("dropped at"));
        assert!(at21.send.is_empty(), "{what}: no answer to the INIT");
        assert!(at22.send.is_empty(), "{what}: no answer to the CONF");
        assert_eq!(hub.counters().dropped, before + 2, "{what}: both counted");
        assert_eq!(
            (
                hub.session(&principal, Slot::RestrictedTheirs),
                hub.indexes()
            ),
            (Some(up), indexes),
            "{what}: the session that was up, and no other"
        );
        // t = 23: one control frame each way on the session that is up. The record
        // writes each as "<its name> (<its ctype>): <the packet>".
        let named = |key: &str, name: &str| -> Vec<u8> {
            let text = step(23).get(key).text();
            let (label, packet) = text
                .split_once(": ")
                .unwrap_or_else(|| panic!("{key}: {text}"));
            assert_eq!(label, name, "{what}: the frame the record sealed");
            unhex(packet)
        };
        let packet = named("joiner to hub", "J_HELLO (0x20)");
        let to_hub = hub.datagram_in(&P, &packet, source(), 23_000, &mut entropy);
        assert_eq!(to_hub.control.len(), 1, "{what}: delivered at the hub");
        assert_eq!(
            (to_hub.control[0].peer, to_hub.control[0].ctype),
            (principal, 0x20),
            "{what}: a J_HELLO"
        );
        let packet = named("hub to joiner", "J_REFUSED (0x24), code 2");
        let to_joiner = joiner.datagram_in(&P, &packet, source(), 23_000, &mut entropy);
        assert_eq!(
            to_joiner.control.len(),
            1,
            "{what}: delivered at the joiner"
        );
        assert_eq!(
            (
                to_joiner.control[0].ctype,
                to_joiner.control[0].body.as_slice()
            ),
            (0x24, &[2u8][..]),
            "{what}: a J_REFUSED, code 2"
        );
        assert!(step(23).get("result").text().starts_with("both delivered"));
        assert_eq!(
            (
                hub.counters().ctype_refused,
                joiner.counters().ctype_refused
            ),
            (0, 0),
            "{what}"
        );
        // t = 180: REJECT_AFTER. The session is gone; the daemon then removes the invite.
        hub.tick(&P, 179_999, &mut entropy);
        assert_eq!(
            hub.session(&principal, Slot::RestrictedTheirs),
            Some(up),
            "{what}"
        );
        hub.tick(&P, 180_000, &mut entropy);
        assert!(
            hub.session(&principal, Slot::RestrictedTheirs).is_none(),
            "{what}"
        );
        hub.remove_join(&id);
        assert_eq!((hub.peers(), hub.indexes()), (0, 0), "{what}: no principal");
        // t = 181: a third INIT.
        let before = hub.counters().dropped;
        let init = step(181).get("INIT").bytes();
        let at181 = hub.datagram_in(&P, &init, source(), 181_000, &mut entropy);
        assert!(at181.send.is_empty(), "{what}: no answer at 181 s");
        assert_eq!(hub.counters().dropped, before + 1, "{what}");
        assert!(
            step(181)
                .get("result")
                .text()
                .starts_with("dropped as for an unknown invite")
        );
    }
}

/// N62 on the reference's bytes (`spec/vectors/n62-join-session-frames.json`, suite 1,
/// on V3's join session): what a RECEIVER does. The record seals a frame of every
/// `ctype` each way, before and after `J_DONE`, those its sender refuses too ("forced
/// onto the wire"). Each of its 1,024 packets is given to the real endpoint at the
/// other end, in the record's order, and what that endpoint does is compared with the
/// record's "at the receiver": delivered (one control frame of that `ctype`), or
/// dropped after authentication and counted (nothing delivered, one more in
/// `ctype_refused`, and NOT one more in `dropped`: it authenticated).
///
/// How "after `J_DONE`" comes about here, as in the record: the joiner is after it when
/// the record's own `0x23` packet, the last of the hub's first sweep, is delivered to
/// it; the hub is after it when it sends one, which this test has this crate's hub do
/// between the sweeps (its own packet, not put anywhere).
///
/// The record's "sent" (what a SENDER does) is compared with this crate's table for
/// that end and time. The packets this crate's own senders seal are not compared with
/// the record's bytes: the record gives a refused frame the next counter and seals it,
/// and a sender of this crate that refuses a frame seals nothing and uses no counter,
/// so the two differ in their counters from the first refusal on.
///
/// Then the record's third part, a `J_DONE` that is lost, on a session made again: this
/// hub's own `J_DONE` is the record's packet but for one byte and the tag (the record
/// seals every frame with `msg_no` 1; a session's first message here has 0, as §8.1
/// says); the joiner's forced `0x11` is delivered at the hub, which has sent
/// `J_DONE`, and this crate's joiner refuses to send one; the hub's `0x12` is dropped
/// and counted at the joiner, to which no `J_DONE` was delivered.
#[test]
fn n62_on_the_references_bytes_what_each_end_does_with_every_ctype() {
    use k5p::ctypes::{Carrier, Direction, allowed};
    let record = vector("n62-join-session-frames");
    assert_eq!(record.get("id").text(), "N62");
    let ctype_of = |row: &Json| -> u8 {
        u8::from_str_radix(row.get("ctype").text().trim_start_matches("0x"), 16).expect("a ctype")
    };
    // One of the record's packets at its receiver.
    let take = |to: &mut Endpoint<OpenGate>, entropy: &mut V1Inputs, row: &Json, what: &str| {
        let ctype = ctype_of(row);
        let (refused, dropped) = (to.counters().ctype_refused, to.counters().dropped);
        let got = to.datagram_in(&P, &row.get("packet").bytes(), source(), 1_000, entropy);
        match row.get("at the receiver").text() {
            "delivered" => {
                assert_eq!(got.control.len(), 1, "{what} {ctype:#04x}: delivered");
                assert_eq!(got.control[0].ctype, ctype, "{what} {ctype:#04x}");
                assert_eq!(
                    got.control[0].body, [0u8; 8],
                    "{what} {ctype:#04x}: its body"
                );
                assert_eq!(to.counters().ctype_refused, refused, "{what} {ctype:#04x}");
            }
            "dropped after authentication and counted" => {
                assert!(got.control.is_empty(), "{what} {ctype:#04x}: not delivered");
                assert_eq!(
                    to.counters().ctype_refused,
                    refused + 1,
                    "{what} {ctype:#04x}: counted as a refused type"
                );
            }
            other => panic!("{what} {ctype:#04x}: a verdict this test does not know: {other}"),
        }
        assert_eq!(
            to.counters().dropped,
            dropped,
            "{what} {ctype:#04x}: it authenticated"
        );
        assert!(
            got.send.is_empty() && got.ip.is_empty(),
            "{what} {ctype:#04x}"
        );
    };
    // The record's "sent" against this crate's table for the sending end.
    let sender = |row: &Json, carrier: Carrier, i_am_hub: bool, what: &str| {
        let ctype = ctype_of(row);
        let theirs = matches!(row.get("sent"), Json::Bool(true));
        assert_eq!(
            allowed(carrier, true, i_am_hub, Direction::Out, ctype),
            theirs,
            "{what} {ctype:#04x}: whether its sender sends it"
        );
    };
    let (mut hub, mut joiner, principal, _, mut entropy) = v3_join_suite_1();
    let mut seen = 0;
    for (part, carrier) in [
        ("before J_DONE", Carrier::Join),
        ("after J_DONE", Carrier::JoinDone),
    ] {
        if part == "after J_DONE" {
            // The hub is "after" from the moment it sends a J_DONE on the session.
            let mut out = Output::default();
            hub.send_control(
                &P,
                &principal,
                &ControlOut {
                    ctype: 0x23,
                    body: &[0; 8],
                },
                1_000,
                &mut entropy,
                &mut out,
            )
            .expect("the hub sends J_DONE");
        }
        let rows = record.get(part).get("from the joiner").list();
        assert_eq!(rows.len(), 256, "{part}");
        for row in rows {
            sender(row, carrier, false, part);
            take(
                &mut hub,
                &mut entropy,
                row,
                &format!("{part}, from the joiner"),
            );
            seen += 1;
        }
        let rows = record.get(part).get("from the hub").list();
        assert_eq!(rows.len(), 256, "{part}");
        if part == "before J_DONE" {
            assert_eq!(
                ctype_of(&rows[255]),
                0x23,
                "the record's J_DONE is the last of the sweep"
            );
        }
        for row in rows {
            sender(row, carrier, true, part);
            take(
                &mut joiner,
                &mut entropy,
                row,
                &format!("{part}, from the hub"),
            );
            seen += 1;
        }
    }
    assert_eq!(seen, 1024);

    // A J_DONE that is lost, on the session made again.
    let lost = record.get("a J_DONE lost").list();
    assert_eq!(lost.len(), 3);
    let (mut hub, mut joiner, principal, _, mut entropy) = v3_join_suite_1();
    let mut out = Output::default();
    hub.send_control(
        &P,
        &principal,
        &ControlOut {
            ctype: 0x23,
            body: &[0; 8],
        },
        1_000,
        &mut entropy,
        &mut out,
    )
    .expect("the hub sends J_DONE");
    // This hub's own J_DONE is not the record's packet in one byte, and is not compared:
    // the record seals every frame with `msg_no` 1 (its fixed inputs say so), and the
    // first message a sender of this crate sends on a session has `msg_no` 0 (§8.1:
    // "starts at 0"). Everything else of the two packets is the same.
    let (mine, theirs) = (&out.send[0].bytes, lost[0].get("packet").bytes());
    assert_eq!(mine.len(), theirs.len());
    let differ: Vec<usize> = (0..mine.len()).filter(|i| mine[*i] != theirs[*i]).collect();
    assert_eq!(
        differ
            .iter()
            .filter(|i| **i < mine.len() - 16)
            .copied()
            .collect::<Vec<_>>(),
        [22],
        "apart from the tag, only the low byte of msg_no (plaintext offset 6) differs"
    );
    assert_eq!(
        mine[22] ^ theirs[22],
        0x01,
        "msg_no 0 here, 1 in the record"
    );
    // 0x11 from the joiner, which has taken no J_DONE: refused there; forced, the hub
    // takes it.
    assert_eq!(ctype_of(&lost[1]), 0x11);
    let mut none = Output::default();
    assert_eq!(
        joiner.send_control(
            &P,
            &principal,
            &ControlOut {
                ctype: 0x11,
                body: &[0; 8],
            },
            1_000,
            &mut entropy,
            &mut none,
        ),
        Err(Refused::NotAllowed)
    );
    assert!(none.send.is_empty());
    take(
        &mut hub,
        &mut entropy,
        &lost[1],
        "a J_DONE lost, from the joiner",
    );
    // 0x12 from the hub, which has sent J_DONE: sent; the joiner takes none.
    assert_eq!(ctype_of(&lost[2]), 0x12);
    assert!(matches!(lost[2].get("sent"), Json::Bool(true)));
    let mut out = Output::default();
    hub.send_control(
        &P,
        &principal,
        &ControlOut {
            ctype: 0x12,
            body: &[0; 8],
        },
        1_000,
        &mut entropy,
        &mut out,
    )
    .expect("the hub sends an ENTRY after its J_DONE");
    take(
        &mut joiner,
        &mut entropy,
        &lost[2],
        "a J_DONE lost, from the hub",
    );
}

/// N63 on the reference's bytes (`spec/vectors/n63-load-rule.json`, suite 1; K5P draft
/// 62, §4.6): the load rule counts the INITs that step 4 lets on. The responder is this
/// crate's, with the REAL gate and `LOAD_RATE` 4, and knows the record's member; every
/// INIT is the record's, given at the record's instant from the record's address.
/// - Five junk INITs (a new `E_i` each, a good `mac1`, no `mac2`, junk sealed fields):
///   each is dropped with no answer, one more drop counted. (The record says each is
///   "taken to step 5" and dropped there; this crate reports that a datagram was
///   dropped, not at which step. That they were COUNTED by the load rule, which only an
///   INIT that passed step 4 is, is what the next line shows.)
/// - The sixth junk INIT, and the member's own INIT without `mac2` (V1's): each gets a
///   cookie reply, compared with the record's byte for byte. Nothing but the five junk
///   INITs can have put the responder under load.
/// - The member's next INIT 2.5 seconds later: a RESP, compared with the record's byte
///   for byte.
///
/// A responder that counted only INITs that step 5 found good would give the sixth and
/// V1's no cookie: `scripts/mutate-load-rule.sh` makes this crate do that, and this
/// test fails.
#[test]
fn n63_on_the_references_bytes_the_load_rule_counts_what_step_4_lets_on() {
    let record = vector("n63-load-rule");
    assert_eq!(record.get("id").text(), "N63");
    let steps = record.get("steps").list();
    assert_eq!(steps.len(), 8);
    let (wa, wb) = (who(true), who(false));
    let mut entropy = V1Inputs::default();
    let me = Identity {
        peer_id: wb.peer_id,
        network_id: NETWORK,
        static_secret: Zeroizing::new(wb.secret),
        kem: P.kem_keygen(&wb.kem_seed),
        hub: false,
    };
    let mut b = Endpoint::new(
        &P,
        me,
        Config {
            suites: Suites::BOTH,
            ..Config::default()
        },
        k5p::gate::RealGate::with_load_rate(4),
        &mut entropy,
        0,
    );
    b.set_roster(7, [0x1A; 8]);
    b.set_member(member(&wa), KeyStore::default());
    // "198.18.9.1:40000" as a source.
    let from = |text: &str| -> Source {
        let (ip, port) = text.rsplit_once(':').unwrap_or_else(|| panic!("{text}"));
        let mut addr = [0u8; 16];
        addr[10..12].copy_from_slice(&[0xff, 0xff]);
        for (i, part) in ip.split('.').enumerate() {
            addr[12 + i] = part.parse().unwrap_or_else(|_| panic!("{text}"));
        }
        Source {
            addr,
            port: port.parse().unwrap_or_else(|_| panic!("{text}")),
        }
    };
    for (i, step) in steps.iter().enumerate() {
        let what = step.get("what").text();
        // The record's seconds have one decimal: 1.0, 1.1, … 4.1.
        let t: f64 = step
            .get("t")
            .text()
            .parse()
            .unwrap_or_else(|_| panic!("{what}: its time"));
        let now = (t * 1000.0).round() as u64;
        let dropped = b.counters().dropped;
        let got = b.datagram_in(
            &P,
            &step.get("INIT").bytes(),
            from(step.get("from").text()),
            now,
            &mut entropy,
        );
        match step.get("answer") {
            Json::Null => {
                assert!(i < 5, "{what}: only the five junk INITs go unanswered");
                assert!(got.send.is_empty(), "{what}: no answer");
                assert_eq!(b.counters().dropped, dropped + 1, "{what}: dropped");
            }
            answer => {
                assert_eq!(got.send.len(), 1, "{what}: one answer, {}", answer.text());
                same(what, &got.send[0].bytes, step.get("answer bytes"));
                let first = got.send[0].bytes[0];
                match answer.text() {
                    "cookie reply" => assert_eq!(first, 0x03, "{what}"),
                    "RESP" => assert_eq!(first, 0x02, "{what}"),
                    other => panic!("{what}: an answer this test does not know: {other}"),
                }
            }
        }
    }
}

/// N18, on the reference's bytes (`spec/vectors/n-negatives.json`, on V3's join in suite
/// 2): the join CONF creates the session at 0.1 s; replayed (a) at 2 s from another
/// address while the session is live: the SAME ACK as at creation, byte for byte, to
/// that address, and a joiner that has it drops it as a replay; (b) again at 2.5 s:
/// nothing (one such ACK a second); (c) at 181 s, after the session ended at 180.1 s
/// and with the biscuit key renewed at 120 s, so that the biscuit still opens under the
/// previous key: dropped. No second session; the invite stays bound.
#[test]
fn n18_a_replayed_join_conf_makes_no_second_session() {
    let observed = vector("n-negatives");
    let observed = observed
        .get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == "N18")
        .expect("N18")
        .get("observed");
    assert_eq!(observed.get("suite").number(), 2);
    let file = vector("v03-v14-join");
    let v = file.get("suite 2");
    let code = normalize_code(v.get("join code").text()).expect("a code");
    let id = invite_id(&P, &NETWORK, &code);
    let psk = join_psk(&P, &NETWORK, &code, &id).expect("ok");
    let (wj, wh) = (who(true), who(false));
    let mut entropy = V1Inputs::default();
    let mut hub = machine_of(&wh, true, Suite::ChaChaPoly, &mut entropy);
    let principal = hub.add_invite(id, Zeroizing::new(*psk));
    let mut joiner = machine_of(&wj, false, Suite::ChaChaPoly, &mut entropy);
    joiner.join_held(P.dh_public(&wh.secret), id, Zeroizing::new(*psk));
    let t0 = 100;
    let mut out = Output::default();
    joiner
        .connect(&P, &principal, t0, &mut entropy, &mut out)
        .expect("the joiner starts");
    let resp = hub.datagram_in(&P, &out.send[0].bytes, source(), t0, &mut entropy);
    let conf = joiner.datagram_in(&P, &resp.send[0].bytes, source(), t0, &mut entropy);
    let conf = conf.send[0].bytes.clone();
    same("CONF", &conf, observed.get("CONF"));
    let ack = hub.datagram_in(&P, &conf, source(), t0, &mut entropy);
    let first_ack = ack.send[0].bytes.clone();
    same("the ACK at creation", &first_ack, observed.get("first_ACK"));
    assert!(
        joiner
            .datagram_in(&P, &first_ack, source(), t0, &mut entropy)
            .send
            .is_empty()
    );
    let live = hub
        .session(&principal, Slot::RestrictedTheirs)
        .expect("the join session");
    let joined = joiner
        .session(&principal, Slot::RestrictedMine)
        .expect("joined");
    let bound = hub.invite_bound_to(&id).expect("bound");
    let held = (hub.peers(), hub.indexes());
    let unchanged = |hub: &Endpoint<OpenGate>| {
        assert_eq!(hub.session(&principal, Slot::RestrictedTheirs), Some(live));
        assert!(hub.session(&principal, Slot::Current).is_none());
        assert_eq!((hub.peers(), hub.indexes()), held);
        assert_eq!(hub.invite_bound_to(&id), Some(bound));
    };

    // (a) at 2 s, from another address.
    let mut elsewhere = source();
    elsewhere.addr[15] ^= 0x01;
    elsewhere.port = 9_300;
    let again = hub.datagram_in(&P, &conf, elsewhere, 2_000, &mut entropy);
    assert_eq!(again.send.len(), 1, "one ACK");
    assert_eq!(
        again.send[0].to,
        To::Source(elsewhere),
        "to the address the copy came from"
    );
    same(
        "the ACK for the replay",
        &again.send[0].bytes,
        observed.get("replay_while_live_ACK"),
    );
    assert_eq!(
        again.send[0].bytes, first_ack,
        "the same bytes: nothing is sealed"
    );
    assert!(again.control.is_empty() && again.ip.is_empty());
    unchanged(&hub);
    // At the joiner, which has the first ACK, it is a replay: dropped, the session as it was.
    assert!(
        observed
            .get("replay_while_live")
            .text()
            .ends_with("it is a replay: 6/replay")
    );
    let before = joiner.counters().dropped;
    assert!(
        joiner
            .datagram_in(&P, &again.send[0].bytes, source(), 2_000, &mut entropy)
            .send
            .is_empty()
    );
    assert_eq!(joiner.counters().dropped, before + 1);
    assert_eq!(
        joiner.session(&principal, Slot::RestrictedMine),
        Some(joined)
    );

    // (b) a second copy at 2.5 s: one such ACK a second.
    assert_eq!(observed.get("second_copy_in_that_second").text(), "4.5/5");
    let before = hub.counters().dropped;
    let again = hub.datagram_in(&P, &conf, elsewhere, 2_500, &mut entropy);
    assert!(again.send.is_empty());
    assert_eq!(hub.counters().dropped, before + 1, "dropped and counted");
    unchanged(&hub);

    // (c) at 181 s. The biscuit key is renewed at 120 s and the old one kept; the
    // session ends at 180.1 s.
    for now in [120_000u64, 180_100] {
        let _ = hub.tick(&P, now, &mut entropy);
    }
    assert!(hub.session(&principal, Slot::RestrictedTheirs).is_none());
    assert_eq!(
        observed.get("replay_after_the_session_ended").text(),
        "4.5/5"
    );
    let before = hub.counters().dropped;
    let late = hub.datagram_in(&P, &conf, elsewhere, 181_000, &mut entropy);
    assert!(late.send.is_empty(), "no ACK, no RESP, nothing");
    assert_eq!(hub.counters().dropped, before + 1);
    assert!(hub.session(&principal, Slot::RestrictedTheirs).is_none());
    assert!(hub.session(&principal, Slot::Current).is_none());
    assert_eq!(observed.get("sessions_created_by_the_replays").number(), 0);
    assert_eq!(
        hub.invite_bound_to(&id),
        Some(bound),
        "the invite stays bound"
    );
}

/// Entropy with N11's fixed inputs for a machine's first INIT and first RESP, the
/// record's `bk` and `rk`, and counting values for everything else.
struct N11Inputs {
    inits: u32,
    resps: u32,
    rest: Counting,
}

impl Entropy for N11Inputs {
    fn init(&mut self) -> InitRandom {
        self.inits += 1;
        if self.inits == 1 {
            init_values(0x53, 0x73, [0x93; 4])
        } else {
            self.rest.init()
        }
    }

    fn responder(&mut self) -> ResponderRandom {
        self.resps += 1;
        if self.resps == 1 {
            ResponderRandom {
                resp: RespRandom {
                    sender_index: u32::from_le_bytes([0xA3; 4]),
                    e_r: Zeroizing::new([0x63; 32]),
                    kem_randomness: Zeroizing::new([0x83; 32]),
                },
                cookie_nonce: [0x14; 24],
            }
        } else {
            self.rest.responder()
        }
    }

    fn exchange(&mut self) -> ExchangeRandom {
        self.rest.exchange()
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        (Zeroizing::new([0x12; 32]), Zeroizing::new([0x13; 32]))
    }

    fn jitter(&mut self) -> u8 {
        0
    }
}

/// N11 on the reference's bytes (`spec/vectors/n-scenarios.json`, "fixed inputs"):
/// handshake 3 after V1 and V8, B initiating to A with V8's pair key, in suite 2. B's
/// CONF creates the session at A at 1 s; A then starts a handshake of its own, which
/// stays in AwaitResp; the same CONF again at 3 s gets the ACK of 1 s, byte for byte.
#[test]
fn n11_on_the_reference_bytes() {
    let scenario = vector("n-scenarios");
    let n11 = scenario.get("N10, N11").get("N11");
    let fixed = n11.get("fixed inputs");
    assert_eq!(fixed.get("suite").number(), 2);
    let (wa, wb) = (who(true), who(false));
    same("A's peer_id", &wa.peer_id, fixed.get("A: peer_id"));
    same("B's peer_id", &wb.peer_id, fixed.get("B: peer_id"));
    let pair_key = || {
        KeyStore::new(
            Some(StoredKey {
                key: Zeroizing::new(fixed.get("pair_key (V8's, current at both)").array()),
                id: fixed.get("B: pair_key_id named (V8's key)").array(),
                made_ms: Some(0),
            }),
            None,
        )
    };
    let mut a_entropy = N11Inputs {
        inits: 1,
        resps: 0,
        rest: Counting::default(),
    };
    let mut b_entropy = N11Inputs {
        inits: 0,
        resps: 1,
        rest: Counting::default(),
    };
    let mut a = machine_of(&wa, false, Suite::ChaChaPoly, &mut a_entropy);
    let mut b = machine_of(&wb, false, Suite::ChaChaPoly, &mut b_entropy);
    a.set_member(member(&wb), pair_key());
    b.set_member(member(&wa), pair_key());
    let b_address = Source {
        addr: fixed.get("B's address").list()[0].array(),
        port: fixed.get("B's address").list()[1].number() as u16,
    };
    let t = 1_000;

    // Handshake 3, B to A.
    let mut out = Output::default();
    b.connect(&P, &wa.peer_id, t, &mut b_entropy, &mut out)
        .expect("B starts");
    same("INIT", &out.send[0].bytes, fixed.get("INIT"));
    let resp = a.datagram_in(&P, &out.send[0].bytes, b_address, t, &mut a_entropy);
    same("RESP", &resp.send[0].bytes, fixed.get("RESP"));
    let conf = b.datagram_in(&P, &resp.send[0].bytes, source(), t, &mut b_entropy);
    let conf = conf.send[0].bytes.clone();
    same("CONF", &conf, n11.get("CONF"));
    let ack = a.datagram_in(&P, &conf, b_address, t, &mut a_entropy);
    let first_ack = ack.send[0].bytes.clone();
    same(
        "the ACK at creation",
        &first_ack,
        n11.get("ACK at creation"),
    );
    let live = a.session(&wb.peer_id, Slot::Current).expect("the session");
    assert!(matches!(live.1, Kind::Normal));

    // A's own handshake to B, started by hand at 2 s, as in the reference's record: its INIT goes out and is never
    // answered, so A is in AwaitResp. (Started after B's CONF, not before: a CONF that
    // creates a normal session abandons a handshake that is still in AwaitResp, §5.)
    let mut out = Output::default();
    a.connect(&P, &wb.peer_id, 2_000, &mut a_entropy, &mut out)
        .expect("A starts its own handshake");
    assert_eq!(out.send[0].bytes[0], 0x01);
    let deadline = a.next_deadline();
    let held = (a.peers(), a.indexes());

    // The CONF again at 3 s.
    let again = a.datagram_in(&P, &conf, b_address, 3_000, &mut a_entropy);
    assert_eq!(again.send.len(), 1, "one ACK");
    assert_eq!(again.send[0].to, To::Source(b_address));
    same(
        "the ACK for the replay",
        &again.send[0].bytes,
        n11.get("ACK sent for the replay"),
    );
    assert_eq!(
        again.send[0].bytes, first_ack,
        "the same bytes: nothing is sealed"
    );
    assert!(again.control.is_empty() && again.ip.is_empty() && again.events.is_empty());
    assert_eq!(a.session(&wb.peer_id, Slot::Current), Some(live));
    assert_eq!((a.peers(), a.indexes()), held);
    assert_eq!(a.next_deadline(), deadline, "no timer moved");
    // And still in AwaitResp afterwards: the INIT goes out again at its 1 s timer.
    let at = deadline.expect("a timer");
    assert_eq!(
        at, 3_000,
        "due at the instant of the replay, and still due after it"
    );
    let out = a.tick(&P, at, &mut a_entropy);
    assert!(
        out.send.iter().any(|d| d.bytes[0] == 0x01),
        "A resends its INIT again"
    );
}

/// N11 (`spec/vectors/n-scenarios.json`; a scenario, so its outcome is compared, not its
/// bytes): a replay of the peer's CONF of the live session, while this machine's own
/// handshake to that peer is in AwaitResp: the same ACK as when the session was
/// created, byte for byte; nothing sealed; no state change; the outstanding handshake
/// is not abandoned.
#[test]
fn n11_a_replayed_conf_of_the_live_session_gets_the_same_ack_and_changes_nothing() {
    let scenario = vector("n-scenarios");
    let n11 = scenario.get("N10, N11").get("N11");
    same(
        "the reference's own two ACKs are one",
        &n11.get("ACK at creation").bytes(),
        n11.get("ACK sent for the replay"),
    );
    // First contact, by hand, keeping the CONF that created the normal session at B
    // and the first thing B sent in answer to it: the ACK.
    let mut pair: Pair<Counting> = Pair::new(false);
    pair.a_connects(0);
    let (mut conf, mut ack) = (None, None);
    let mut rounds = 0;
    while !pair.a_out.is_empty() || !pair.b_out.is_empty() {
        if !pair.a_out.is_empty() {
            let before = pair.b_out.len();
            let bytes = pair.a_to_b(0);
            if bytes[0] == 0x04 {
                ack = pair.b_out.get(before).cloned();
                conf = Some(bytes);
            }
        }
        if !pair.b_out.is_empty() {
            pair.b_to_a(0);
        }
        rounds += 1;
        assert!(rounds < 1_000);
    }
    let (conf, ack) = (conf.expect("a CONF"), ack.expect("its ACK"));
    assert_eq!(
        (ack[0], ack.len(), &ack[8..16]),
        (0x06, 32, &[0u8; 8][..]),
        "counter 0"
    );
    let live = pair
        .b
        .session(&pair.a_id, Slot::Current)
        .expect("the normal session");
    assert!(matches!(live.1, Kind::Normal));

    // B renews its biscuit key at 120 s (the old one is kept), and at 135 s, its rekey
    // time as the responder, a control frame makes it start a handshake of its own.
    pair.tick(120_000);
    pair.a_out.clear();
    pair.b_out.clear();
    pair.b_sends_control(0x13, b"beat", 135_000).expect("sent");
    let first: Vec<u8> = pair.b_out.iter().map(|b| b[0]).collect();
    assert_eq!(first, vec![0x06, 0x01], "the frame, and B's INIT");
    pair.b_out.clear(); // A never gets the INIT: B stays in AwaitResp.
    let deadline = pair.b.next_deadline();
    let held = (pair.b.peers(), pair.b.indexes());

    // The live session's CONF again.
    let again = pair
        .b
        .datagram_in(&P, &conf, source(), 135_001, &mut pair.b_entropy);
    assert_eq!(again.send.len(), 1, "one ACK");
    assert_eq!(again.send[0].bytes, ack, "the same ACK, byte for byte");
    assert_eq!(again.send[0].to, To::Source(source()));
    assert!(again.control.is_empty() && again.ip.is_empty() && again.events.is_empty());
    // No state change: the same sessions and indexes, and not one timer moved (a
    // resend is not something sent for KEEPALIVE_AFTER or DEAD_AFTER).
    assert_eq!(pair.b.session(&pair.a_id, Slot::Current), Some(live));
    assert_eq!((pair.b.peers(), pair.b.indexes()), held);
    assert_eq!(pair.b.next_deadline(), deadline);
    // B's own handshake is still outstanding: its INIT is resent at its timer.
    let at = deadline.expect("the INIT's resend timer");
    assert_eq!(at, 136_000);
    let out = pair.b.tick(&P, at, &mut pair.b_entropy);
    assert!(
        out.send.iter().any(|d| d.bytes[0] == 0x01),
        "B resends its INIT"
    );
    let observed = n11.get("observed").text();
    assert!(
        observed.starts_with(
            "ACK sent, byte for byte the ACK A sent when the session was created (counter 0); nothing sealed; sessions unchanged (counters included); A's handshake"
        ) && observed.ends_with("still in AwaitResp"),
        "{observed}"
    );

    // N11b (`n-negatives.json`): the same CONF 100 times in one second, from 100
    // addresses of 198.18.6.0/24: one ACK, to the first copy's source; 99 dropped and
    // counted; no state change.
    let negatives = vector("n-negatives");
    let n11b = negatives
        .get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == "N11b")
        .expect("N11b")
        .get("observed");
    let from = |i: u8| {
        let mut addr = [0u8; 16];
        addr[10..12].copy_from_slice(&[0xff, 0xff]);
        addr[12..].copy_from_slice(&[198, 18, 6, i]);
        Source { addr, port: 9_300 }
    };
    let dropped = pair.b.counters().dropped;
    let mut acks = Vec::new();
    for i in 1..=100u8 {
        let out = pair.b.datagram_in(
            &P,
            &conf,
            from(i),
            140_000 + u64::from(i) * 9,
            &mut pair.b_entropy,
        );
        acks.extend(out.send);
    }
    assert_eq!(acks.len() as u64, n11b.get("acks").number());
    assert_eq!(acks[0].to, To::Source(from(1)));
    assert_eq!(n11b.get("ack_to").text(), "198.18.6.1:9300");
    assert_eq!(acks[0].bytes, ack);
    assert_eq!(
        pair.b.counters().dropped - dropped,
        n11b.get("dropped_and_counted").number()
    );
    assert_eq!(pair.b.session(&pair.a_id, Slot::Current), Some(live));
    assert_eq!((pair.b.peers(), pair.b.indexes()), held);
}

#[test]
fn a_machine_that_is_no_hub_answers_no_join() {
    let code = normalize_code("0123456789ABCDEFGHJK").expect("a code");
    let id = invite_id(&P, &NETWORK, &code);
    let psk = join_psk(&P, &NETWORK, &code, &id).expect("ok");
    let mut entropy = V1Inputs::default();
    let mut not_a_hub = machine_of(&who(false), false, Suite::ChaChaPoly, &mut entropy);
    not_a_hub.add_invite(id, Zeroizing::new(*psk));
    let mut joiner = machine_of(&who(true), false, Suite::ChaChaPoly, &mut entropy);
    let principal = joiner.join_held(P.dh_public(&who(false).secret), id, Zeroizing::new(*psk));
    let mut out = Output::default();
    joiner
        .connect(&P, &principal, 0, &mut entropy, &mut out)
        .expect("starts");
    assert!(
        not_a_hub
            .datagram_in(&P, &out.send[0].bytes, source(), 0, &mut entropy)
            .send
            .is_empty()
    );
}

#[test]
fn the_small_path_mark_through_the_endpoint_sends_no_whole_init() {
    // §4.8: with the mark set and no cookie held, the handshake starts with a cookie
    // request, and the INIT follows as fragments.
    let mut pair: Pair<Counting> = Pair::new(false);
    assert!(pair.a.set_small_path(&pair.b_id, &NO_TARGET, true, 0));
    assert!(
        !pair.a.set_small_path(&[0xee; 16], &NO_TARGET, true, 0),
        "a peer this machine doesn't know"
    );
    pair.a_connects(0);
    assert_eq!(pair.a_out.len(), 1);
    assert_eq!(
        (pair.a_out[0][0], pair.a_out[0].len()),
        (0x07, 64),
        "a cookie request, not an INIT"
    );
    // The whole handshake then runs on fragments: no handshake datagram either side
    // sends is as long as an INIT or a RESP. (Transport packets, type 0x06, are the
    // path rules' to size, not the handshake's.)
    let mut longest = 0;
    let mut note = |bytes: Vec<u8>| {
        if bytes[0] != 0x06 {
            longest = longest.max(bytes.len());
        }
    };
    let mut rounds = 0;
    while !pair.a_out.is_empty() || !pair.b_out.is_empty() {
        if !pair.a_out.is_empty() {
            note(pair.a_to_b(0));
        }
        if !pair.b_out.is_empty() {
            note(pair.b_to_a(0));
        }
        rounds += 1;
        assert!(rounds < 1_000, "the two endpoints never stop talking");
    }
    assert!(
        [Slot::Current, Slot::RestrictedMine, Slot::RestrictedTheirs]
            .iter()
            .any(|slot| pair.a.session(&pair.b_id, *slot).is_some()),
        "a session came of it"
    );
    assert!(
        (1..=728).contains(&longest),
        "the longest handshake datagram was {longest} bytes"
    );

    // Cleared again, the INIT goes whole.
    let mut pair: Pair<Counting> = Pair::new(false);
    pair.a.set_small_path(&pair.b_id, &NO_TARGET, true, 0);
    pair.a.set_small_path(&pair.b_id, &NO_TARGET, false, 0);
    pair.a_connects(0);
    assert_eq!((pair.a_out[0][0], pair.a_out[0].len()), (0x01, 1400));
}

#[test]
fn an_ip_packet_sealed_and_opened_in_place_through_two_endpoints() {
    let mut pair = connected(false);
    let packet = ip_packet();
    // The copying call and the in-place call, on the same session, differ only in the
    // counter; here the in-place one is opened in place at the other end.
    let mut buf = vec![0u8; 16 + packet.len() + 16];
    buf[16..16 + packet.len()].copy_from_slice(&packet);
    let mut out = Output::default();
    pair.a
        .seal_ip_in_place(
            &P,
            &pair.b_id,
            Class::Ip,
            0,
            &mut buf,
            1,
            &mut pair.a_entropy,
            &mut out,
        )
        .expect("a normal session carries it");
    assert!(out.send.is_empty(), "the packet is in the caller's buffer");
    assert_eq!(buf[0], 0x06, "a transport packet");
    assert_ne!(&buf[16..48], &packet[..], "encrypted where it lay");

    let sealed = buf.clone();
    let dropped = pair.b.counters().dropped;
    let opened = pair
        .b
        .datagram_in_place(&P, &mut buf, source(), 1, &mut pair.b_entropy, &mut out)
        .expect("an IP packet");
    assert_eq!(opened.peer, pair.a_id);
    assert_eq!((opened.class, opened.lane), (Class::Ip, 0));
    assert_eq!(opened.plaintext, 16..48);
    assert_eq!(&buf[opened.plaintext], &packet[..]);
    assert!(out.ip.is_empty(), "nothing is copied into the output");
    assert_eq!(pair.b.counters().dropped, dropped);

    // The same datagram again: a replay. Nothing is handed over, it is counted, and
    // the buffer holds no plaintext.
    let mut again = sealed.clone();
    out.clear();
    assert!(
        pair.b
            .datagram_in_place(&P, &mut again, source(), 1, &mut pair.b_entropy, &mut out)
            .is_none()
    );
    assert_eq!(pair.b.counters().dropped, dropped + 1);
    assert_eq!(&again[16..48], &[0u8; 32][..]);

    // The copying call gives what it always gave.
    let got = pair
        .a
        .send_ip(
            &P,
            &pair.b_id,
            &IpOut {
                class: Class::Ip,
                lane: 0,
                packet: &packet,
            },
            2,
            &mut pair.a_entropy,
            &mut out,
        )
        .map(|()| out.send.pop().expect("the sealed packet").bytes)
        .expect("sent");
    let delivered = pair
        .b
        .datagram_in(&P, &got, source(), 2, &mut pair.b_entropy);
    assert_eq!(delivered.ip.len(), 1);
    assert_eq!(&delivered.ip[0].packet[..], &packet[..]);

    // A refused seal leaves the caller its packet: a peer with no session.
    let mut lonely: Pair<Counting> = Pair::new(false);
    let mut buf = vec![0u8; 16 + packet.len() + 16];
    buf[16..16 + packet.len()].copy_from_slice(&packet);
    let before = buf.clone();
    let mut out = Output::default();
    assert_eq!(
        lonely.a.seal_ip_in_place(
            &P,
            &lonely.b_id,
            Class::Ip,
            0,
            &mut buf,
            0,
            &mut lonely.a_entropy,
            &mut out,
        ),
        Err(Refused::NoSession)
    );
    assert_eq!(buf, before);
    assert_eq!(out.send.len(), 1, "and a handshake starts, as with send_ip");
}

#[test]
fn a_probe_is_sealed_under_the_session_named_and_reaches_the_path_rules() {
    let mut pair = connected(false);
    let (a_index, _) = pair.a.session(&pair.b_id, Slot::Current).expect("normal");
    let (b_index, _) = pair.b.session(&pair.a_id, Slot::Current).expect("normal");
    let request = [0x5a; 64];
    let mut out = Output::default();

    // Refused: a stranger, a session that isn't there, a plaintext that isn't padded.
    assert_eq!(
        pair.a
            .seal_probe(&P, &[0xee; 16], a_index, 0, &request, 5, &mut out),
        Err(Refused::NoSuchPeer)
    );
    assert_eq!(
        pair.a
            .seal_probe(&P, &pair.b_id, !a_index, 0, &request, 5, &mut out),
        Err(Refused::NoSession)
    );
    assert_eq!(
        pair.a
            .seal_probe(&P, &pair.b_id, a_index, 0, &request[..47], 5, &mut out),
        Err(Refused::NotAllowed)
    );
    assert!(out.send.is_empty());

    let deadline = pair.a.next_deadline();
    pair.a
        .seal_probe(&P, &pair.b_id, a_index, 0, &request, 5, &mut out)
        .expect("a normal session carries a probe");
    assert_eq!(out.send.len(), 1, "the probe, and no handshake");
    let probe = out.send.pop().expect("one");
    assert_eq!(probe.to, To::Peer(pair.b_id));
    assert_eq!(probe.session, Some(a_index));
    assert_eq!(probe.bytes.len(), 16 + 64 + 16);
    assert_eq!(
        (probe.bytes[0], probe.bytes[1]),
        (0x06, 0x04),
        "class 0, bit 2"
    );
    assert_eq!(
        pair.a.next_deadline(),
        deadline,
        "a probe sent arms no timer"
    );

    // At B it goes to the path rules, with the session it came on, and nowhere else.
    let deadline = pair.b.next_deadline();
    let got = pair
        .b
        .datagram_in(&P, &probe.bytes, source(), 5, &mut pair.b_entropy);
    assert!(got.ip.is_empty() && got.control.is_empty() && got.send.is_empty());
    assert_eq!(got.probes.len(), 1);
    assert_eq!(got.probes[0].peer, pair.a_id);
    assert_eq!(got.probes[0].session, b_index);
    assert_eq!(&got.probes[0].packet[..], &request[..]);
    assert_eq!(
        pair.b.next_deadline(),
        deadline,
        "a probe received is owed no keepalive"
    );

    // The response goes back under the session the request arrived on.
    let response = [0xa5; 48];
    out.clear();
    pair.b
        .seal_probe(&P, &pair.a_id, b_index, 0, &response, 6, &mut out)
        .expect("sealed");
    assert_eq!(out.send[0].session, Some(b_index));
    let got = pair
        .a
        .datagram_in(&P, &out.send[0].bytes, source(), 6, &mut pair.a_entropy);
    assert_eq!(got.probes.len(), 1);
    assert_eq!(got.probes[0].session, a_index);
    assert_eq!(&got.probes[0].packet[..], &response[..]);
}

#[test]
fn a_session_without_data_carries_a_probe_on_lane_0_only() {
    let mut pair = restricted_pair(false);
    let (a_index, _) = pair
        .a
        .session(&pair.b_id, Slot::RestrictedMine)
        .expect("restricted");
    let (b_index, _) = pair
        .b
        .session(&pair.a_id, Slot::RestrictedTheirs)
        .expect("restricted");
    let mut out = Output::default();
    assert_eq!(
        pair.a
            .seal_probe(&P, &pair.b_id, a_index, 1, &[1; 48], 1, &mut out),
        Err(Refused::NotAllowed),
        "lane 1"
    );
    pair.a
        .seal_probe(&P, &pair.b_id, a_index, 0, &[1; 48], 1, &mut out)
        .expect("lane 0");
    assert_eq!(out.send.len(), 1);
    let got = pair
        .b
        .datagram_in(&P, &out.send[0].bytes, source(), 1, &mut pair.b_entropy);
    assert_eq!(got.probes.len(), 1);
    assert_eq!(got.probes[0].session, b_index);
}

/// What k5-p hands over says which datagrams are a resend (`Datagram::resend`;
/// `k5p-paths-v1.md` §9, draft 27): those the §9.1 timer of a handshake sends at 1 s and
/// at 3 s, and no other. Not the first INIT, and no datagram of a session.
#[test]
fn resend_a_datagram_is_marked_one_only_when_the_handshakes_timer_sends_the_init_again() {
    let mut pair: Pair<Counting> = Pair::new(false);
    let mut out = Output::default();
    pair.a
        .connect(&P, &pair.b_id, 0, &mut pair.a_entropy, &mut out)
        .expect("starts");
    assert!(
        !out.send.is_empty() && out.send.iter().all(|d| !d.resend),
        "the first INIT is no resend"
    );
    let quiet = pair.a.tick(&P, 999, &mut pair.a_entropy);
    assert!(quiet.send.is_empty(), "nothing is due before 1 s");
    for at in [1_000, 3_000] {
        let again = pair.a.tick(&P, at, &mut pair.a_entropy);
        assert!(
            !again.send.is_empty() && again.send.iter().all(|d| d.resend && d.session.is_none()),
            "the timer's resend at {at} ms: every datagram of it is marked"
        );
    }
    // A handshake that is answered: its RESP and its CONF are no resends.
    let mut pair: Pair<Counting> = Pair::new(false);
    let mut out = Output::default();
    pair.a
        .connect(&P, &pair.b_id, 0, &mut pair.a_entropy, &mut out)
        .expect("starts");
    let resp = pair
        .b
        .datagram_in(&P, &out.send[0].bytes, source(), 1, &mut pair.b_entropy);
    assert!(
        !resp.send.is_empty() && resp.send.iter().all(|d| !d.resend),
        "the RESP"
    );
    let conf = pair
        .a
        .datagram_in(&P, &resp.send[0].bytes, source(), 2, &mut pair.a_entropy);
    assert!(
        !conf.send.is_empty() && conf.send.iter().all(|d| !d.resend),
        "the CONF"
    );
    // A session's datagrams are never one.
    let mut pair = connected(false);
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 1_000, &mut pair.a_entropy, &mut out)
        .expect("sent");
    assert!(!out.send.is_empty() && out.send.iter().all(|d| !d.resend));
    let owed = pair.b.tick(&P, 11_000, &mut pair.b_entropy);
    assert!(owed.send.iter().all(|d| !d.resend));
}

/// `Endpoint::handshake_resend_due` and `handshake_resends_due`: when the §9.1 timer of
/// a handshake next sends the INIT again, so that a caller can name the address the
/// resend goes to before the `tick` that builds it (`k5p-paths-v1.md` §9). And that the
/// resend is built for the address named then: here an address marked small, for which
/// no cookie is held, so the resend is the cookie request alone (§9.1).
#[test]
fn resend_due_says_when_and_the_tick_builds_the_resend_for_the_address_named_before_it() {
    let mut pair: Pair<Counting> = Pair::new(false);
    assert_eq!(
        pair.a.handshake_resend_due(&pair.b_id),
        None,
        "no handshake"
    );
    assert_eq!(
        pair.a.handshake_resend_due(&[0xEE; 16]),
        None,
        "no such peer"
    );
    let mut out = Output::default();
    pair.a
        .connect(&P, &pair.b_id, 0, &mut pair.a_entropy, &mut out)
        .expect("starts");
    assert_eq!(out.send.len(), 1, "a whole INIT");
    assert_eq!(pair.a.handshake_resend_due(&pair.b_id), Some(1_000));
    assert!(pair.a.handshake_resends_due(999).is_empty(), "not yet due");
    assert_eq!(pair.a.handshake_resends_due(1_000), [pair.b_id]);
    // The caller names another address for the resend, one marked small, before the
    // tick that fires it.
    let mut other = source();
    other.port = 51_999;
    assert!(pair.a.set_small_path(&pair.b_id, &other, true, 1_000));
    assert!(pair.a.handshake_target_changed(&pair.b_id, &other));
    let resend = pair.a.tick(&P, 1_000, &mut pair.a_entropy);
    assert_eq!(resend.send.len(), 1, "one datagram");
    assert!(
        resend.send[0].resend && resend.send[0].bytes.len() == 64,
        "the resend is built for the address named: small and with no cookie, so the \
         cookie request alone"
    );
    assert_eq!(pair.a.handshake_resend_due(&pair.b_id), Some(3_000));
    assert!(pair.a.handshake_resends_due(2_999).is_empty());
    let again = pair.a.tick(&P, 3_000, &mut pair.a_entropy);
    assert!(!again.send.is_empty() && again.send.iter().all(|d| d.resend));
    assert_eq!(
        pair.a.handshake_resend_due(&pair.b_id),
        None,
        "both resends have gone: the give-up is no resend"
    );
    assert!(pair.a.handshake_resends_due(60_000).is_empty());
}

#[test]
fn a_datagram_names_the_session_that_sealed_it_and_a_handshake_message_names_none() {
    let mut pair: Pair<Counting> = Pair::new(false);
    let mut out = Output::default();
    pair.a
        .connect(&P, &pair.b_id, 0, &mut pair.a_entropy, &mut out)
        .expect("starts");
    assert!(!out.send.is_empty());
    assert!(
        out.send.iter().all(|d| d.session.is_none()),
        "an INIT is sealed by no session"
    );

    let mut pair = connected(false);
    let (a_index, _) = pair.a.session(&pair.b_id, Slot::Current).expect("normal");
    let (b_index, _) = pair.b.session(&pair.a_id, Slot::Current).expect("normal");
    // An IP packet.
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 1_000, &mut pair.a_entropy, &mut out)
        .expect("sent");
    assert_eq!(out.send.len(), 1);
    assert_eq!(out.send[0].session, Some(a_index));
    let got = pair
        .b
        .datagram_in(&P, &out.send[0].bytes, source(), 1_000, &mut pair.b_entropy);
    assert_eq!(got.ip.len(), 1);
    // The empty packet B owes for it, 10 s on.
    let out = pair.b.tick(&P, 11_000, &mut pair.b_entropy);
    assert_eq!(out.send.len(), 1);
    assert_eq!(out.send[0].session, Some(b_index));
    // A control message's segments.
    let mut out = Output::default();
    pair.a
        .send_control(
            &P,
            &pair.b_id,
            &ControlOut {
                ctype: 0x30,
                body: b"candidates",
            },
            2_000,
            &mut pair.a_entropy,
            &mut out,
        )
        .expect("a normal session carries a candidate list");
    assert!(!out.send.is_empty());
    assert!(out.send.iter().all(|d| d.session == Some(a_index)));
}

#[test]
fn every_packet_that_authenticates_leaves_one_trace_and_a_replay_leaves_none() {
    let mut pair = connected(false);
    let (a_index, _) = pair.a.session(&pair.b_id, Slot::Current).expect("normal");
    let (b_index, _) = pair.b.session(&pair.a_id, Slot::Current).expect("normal");
    let heard = |session: u32, peer: [u8; 16], empty: bool| Heard {
        peer,
        session,
        lane: 0,
        empty,
    };

    // An IP packet: handed over, and not among the heard.
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 1_000, &mut pair.a_entropy, &mut out)
        .expect("sent");
    let got = pair
        .b
        .datagram_in(&P, &out.send[0].bytes, source(), 1_000, &mut pair.b_entropy);
    assert_eq!(got.ip.len(), 1);
    assert!(got.heard.is_empty());

    // The empty packet B owes for it: heard at A, as empty.
    let keepalive = pair.b.tick(&P, 11_000, &mut pair.b_entropy);
    assert_eq!(keepalive.send.len(), 1);
    let got = pair.a.datagram_in(
        &P,
        &keepalive.send[0].bytes,
        source(),
        11_000,
        &mut pair.a_entropy,
    );
    assert_eq!(got.heard, vec![heard(a_index, pair.b_id, true)]);
    assert!(got.ip.is_empty() && got.probes.is_empty() && got.control.is_empty());
    // The same datagram again is a replay: it never arrived.
    let again = pair.a.datagram_in(
        &P,
        &keepalive.send[0].bytes,
        source(),
        11_000,
        &mut pair.a_entropy,
    );
    assert!(again.heard.is_empty());

    // A control message in several segments: each segment is heard, the message is
    // handed over once, with the last.
    let body = vec![0x42u8; 3_000];
    let mut out = Output::default();
    pair.a
        .send_control(
            &P,
            &pair.b_id,
            &ControlOut {
                ctype: 0x30,
                body: &body,
            },
            12_000,
            &mut pair.a_entropy,
            &mut out,
        )
        .expect("a normal session carries a candidate list");
    assert!(out.send.len() > 1, "more than one segment");
    let last = out.send.len() - 1;
    for (n, d) in out.send.iter().enumerate() {
        let got = pair
            .b
            .datagram_in(&P, &d.bytes, source(), 12_000, &mut pair.b_entropy);
        assert_eq!(got.heard, vec![heard(b_index, pair.a_id, false)], "{n}");
        assert_eq!(got.control.len(), usize::from(n == last), "{n}");
    }

    // A probe: among the probes, and not among the heard.
    let mut out = Output::default();
    pair.a
        .seal_probe(&P, &pair.b_id, a_index, 0, &[7; 48], 13_000, &mut out)
        .expect("sealed");
    let got = pair.b.datagram_in(
        &P,
        &out.send[0].bytes,
        source(),
        13_000,
        &mut pair.b_entropy,
    );
    assert_eq!(got.probes.len(), 1);
    assert!(got.heard.is_empty());

    // Opened in place, the same: an empty packet gives no IP packet and one heard.
    let mut again = Output::default();
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 20_000, &mut pair.a_entropy, &mut again)
        .expect("sent");
    pair.b.datagram_in(
        &P,
        &again.send[0].bytes,
        source(),
        20_000,
        &mut pair.b_entropy,
    );
    let keepalive = pair.b.tick(&P, 30_000, &mut pair.b_entropy);
    let mut bytes = keepalive.send[0].bytes.clone();
    let mut out = Output::default();
    assert!(
        pair.a
            .datagram_in_place(
                &P,
                &mut bytes,
                source(),
                30_000,
                &mut pair.a_entropy,
                &mut out
            )
            .is_none()
    );
    assert_eq!(out.heard, vec![heard(a_index, pair.b_id, true)]);
    out.clear();
    assert!(out.heard.is_empty());
}

#[test]
fn a_packet_its_session_may_not_carry_is_heard_and_not_handed_over() {
    // B learns that A's lease is out: its session with A carries no data (§6). A doesn't
    // know and sends an IP packet, which authenticates at B and is dropped.
    let mut pair = connected(false);
    let (b_index, _) = pair.b.session(&pair.a_id, Slot::Current).expect("normal");
    let mut a_at_b = member(&who(true));
    a_at_b.lease_out = true;
    pair.b.set_member(a_at_b, KeyStore::default());
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    pair.a
        .send_ip(&P, &pair.b_id, &ip, 1_000, &mut pair.a_entropy, &mut out)
        .expect("A sends it");
    let limited = pair.b.counters().limited;
    let got = pair
        .b
        .datagram_in(&P, &out.send[0].bytes, source(), 1_000, &mut pair.b_entropy);
    assert!(got.ip.is_empty());
    assert_eq!(pair.b.counters().limited, limited + 1);
    // N38 (`n-negatives`, words only): a peer whose lease has expired sends an IP
    // packet: "ip_packet: 6/limited".
    assert_eq!(
        observed_negative("N38").get("ip_packet").text(),
        "6/limited"
    );
    assert_eq!(
        got.heard,
        vec![Heard {
            peer: pair.a_id,
            session: b_index,
            lane: 0,
            empty: false,
        }]
    );
}

/// The restricted sessions each endpoint holds with the other: (this machine's own, the
/// peer's), as indexes.
fn restricted_of(e: &Endpoint<OpenGate>, peer: &[u8; 16]) -> (Option<u32>, Option<u32>) {
    let index = |slot| {
        e.session(peer, slot).map(|(i, kind)| {
            assert_eq!(kind, Kind::Restricted, "{slot:?}");
            i
        })
    };
    (index(Slot::RestrictedMine), index(Slot::RestrictedTheirs))
}

/// N45 (K5P d34 §5, §8.4, §8.5): both machines send a restricted INIT to each other at
/// once (a first contact), and both handshakes complete. Each end holds both restricted
/// sessions, one in each slot; one pair-key exchange runs, in the session that was
/// Established first at R; the next handshake is normal, and when its session is
/// Established at an end both restricted sessions are erased there.
#[test]
fn n45_two_machines_that_start_a_first_contact_at_once_keep_both_and_run_one_exchange() {
    let mut pair: Pair<Counting> = Pair::new(false);
    // B's values differ from A's (both would otherwise count from the same start).
    pair.b_entropy = Counting { n: 1_000 };
    assert!(
        pair.b.pair_keys(&pair.a_id).expect("known").refresher,
        "B is R"
    );
    assert!(!pair.a.pair_keys(&pair.b_id).expect("known").refresher);
    pair.a_connects(0);
    pair.b_connects(0);
    // The INITs cross. Each answers the other's with a RESP and sends CONF on its own.
    pair.a_to_b(0); // A's INIT: B's RESP
    pair.b_to_a(0); // B's INIT: A's RESP
    pair.b_to_a(0); // B's RESP: A's CONF
    pair.a_to_b(0); // A's RESP: B's CONF
    assert_eq!(
        (pair.a_out.len(), pair.b_out.len()),
        (1, 1),
        "the two CONFs"
    );

    // A's CONF reaches B: the restricted session A initiated is the first Established at
    // B, R, which starts the exchange in it at once (its ACK, then PK1, on that session).
    let conf = pair.a_out.pop_front().expect("A's CONF");
    let out = pair
        .b
        .datagram_in(&P, &conf, source(), 0, &mut pair.b_entropy);
    let (b_mine, b_theirs) = restricted_of(&pair.b, &pair.a_id);
    let first_at_r = b_theirs.expect("A's session, Established at B");
    assert!(b_mine.is_none(), "B's own waits for its ACK");
    assert!(out.send.len() >= 2, "the ACK and PK1: {:?}", out.send);
    assert!(
        out.send.iter().all(|d| d.session == Some(first_at_r)),
        "the ACK and PK1, on the first session Established at R"
    );
    Pair::<Counting>::keep(out, &mut pair.b_out, &mut pair.b_got);

    // Everything B sent reaches A: B's CONF (A's second restricted session), B's ACK (A's
    // own is Established), and PK1, which A answers with PK2 in the session it came in.
    while !pair.b_out.is_empty() {
        pair.b_to_a(0);
    }
    let (a_mine, a_theirs) = restricted_of(&pair.a, &pair.b_id);
    assert!(
        a_mine.is_some() && a_theirs.is_some(),
        "A holds both, one in each slot"
    );
    assert!(
        pair.a
            .pair_keys(&pair.b_id)
            .expect("known")
            .pending
            .is_some()
    );

    // A's ACK reaches B: B's own session is Established while the exchange is under way.
    // It starts nothing.
    pair.a_to_b(0);
    let (b_mine, b_theirs) = restricted_of(&pair.b, &pair.a_id);
    assert!(b_mine.is_some(), "B's own is Established now");
    assert_eq!(b_theirs, Some(first_at_r), "and the first stays");
    assert!(
        pair.b_out.is_empty(),
        "no second PK1: {:?}",
        pair.b_out.len()
    );

    // PK2 reaches B, which commits and answers with PK3; the session's initiator (A)
    // commits on PK3 and starts a normal handshake at once.
    pair.settle(0);
    let a = pair.a.pair_keys(&pair.b_id).expect("known");
    let b = pair.b.pair_keys(&pair.a_id).expect("known");
    let key = b.current.expect("committed at R");
    assert_eq!(a.current, Some(key), "and at O");
    for (e, peer) in [(&pair.a, &pair.b_id), (&pair.b, &pair.a_id)] {
        assert!(matches!(
            e.session(peer, Slot::Current),
            Some((_, Kind::Normal))
        ));
        assert_eq!(
            restricted_of(e, peer),
            (None, None),
            "both restricted sessions erased when the normal one was Established"
        );
    }
    assert_eq!((pair.a.indexes(), pair.b.indexes()), (1, 1));

    // One exchange: nothing left pending starts a second, however long the pair waits
    // (the next is the age trigger's, 24 hours on).
    for now in [1_000u64, 5_000, 31_000, 61_000, 119_000] {
        pair.tick(now);
        pair.settle(now);
        assert_eq!(
            pair.b.pair_keys(&pair.a_id).expect("known").current,
            Some(key),
            "at {now} ms"
        );
        assert_eq!(
            pair.a.pair_keys(&pair.b_id).expect("known").current,
            Some(key)
        );
    }
}

/// K5P d34 §5: someone holding R's X25519 key (and nothing else) opens a restricted
/// session at O beside the one O initiated. It lands in the slot for sessions the peer
/// initiated and never displaces O's own; the honest first contact goes on to a normal
/// session, which erases both.
#[test]
fn an_impostor_restricted_session_never_displaces_the_one_this_machine_initiated() {
    let mut pair: Pair<Counting> = Pair::new(false);
    // A (O) initiates; B (R) answers and sends PK1, held back for now.
    pair.a_connects(0);
    pair.a_to_b(0); // INIT
    pair.b_to_a(0); // RESP
    pair.a_to_b(0); // CONF
    pair.b_to_a(0); // ACK
    let (mine, theirs) = restricted_of(&pair.a, &pair.b_id);
    let honest = mine.expect("A's own restricted session");
    assert!(theirs.is_none());
    assert!(!pair.b_out.is_empty(), "B's PK1 waits");

    // The impostor: B's peer_id and X25519 secret, no pair key (there is none yet), a KEM
    // key of its own (it doesn't hold B's).
    let stolen = Who {
        kem_seed: [0x5A; 64],
        ..who(false)
    };
    for k in 0..3u64 {
        let now = 10 + k;
        // A new endpoint for each attempt: an attacker keeps no back-off, and since
        // draft 36 (§9.1) an endpoint of ours waits after a handshake that gave a
        // restricted session.
        let mut impostor_entropy = Counting {
            n: 5_000 + 100 * u32::try_from(k).expect("small"),
        };
        let mut impostor = endpoint(&stolen, false, &mut impostor_entropy);
        impostor.set_member(member(&who(true)), KeyStore::default());
        let mut out = Output::default();
        impostor
            .connect(&P, &pair.a_id, now, &mut impostor_entropy, &mut out)
            .expect("the impostor starts a handshake");
        let init = out.send.remove(0).bytes;
        let resp = pair
            .a
            .datagram_in(&P, &init, source(), now, &mut pair.a_entropy);
        let resp = resp.send[0].bytes.clone();
        let conf = impostor.datagram_in(&P, &resp, source(), now, &mut impostor_entropy);
        let conf = conf.send[0].bytes.clone();
        let ack = pair
            .a
            .datagram_in(&P, &conf, source(), now, &mut pair.a_entropy);
        assert!(!ack.send.is_empty(), "A answers with its ACK");
        let _ = impostor.datagram_in(&P, &ack.send[0].bytes, source(), now, &mut impostor_entropy);
        let (mine, theirs) = restricted_of(&pair.a, &pair.b_id);
        assert_eq!(mine, Some(honest), "A's own session, untouched");
        assert!(theirs.is_some(), "the impostor's, in the peer's slot");
        assert!(pair.a.session(&pair.b_id, Slot::Current).is_none());
    }

    // The honest exchange still runs in A's own session, and ends on a normal session.
    pair.settle(20);
    let a = pair.a.pair_keys(&pair.b_id).expect("known");
    let b = pair.b.pair_keys(&pair.a_id).expect("known");
    assert!(a.current.is_some() && a.current == b.current);
    assert!(matches!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
    assert_eq!(
        restricted_of(&pair.a, &pair.b_id),
        (None, None),
        "the normal session erased both, the impostor's included"
    );
}

/// Through two endpoints: O restarts in the middle of a first contact. R (B here)
/// is in AwaitPK2 on the restricted session O's old process initiated when O's new
/// process handshakes: the new restricted session replaces the old one in its slot, R
/// abandons the exchange with the session it ran in, and starts it again on the new
/// session at once, with no further session and no `PK_REQ`. The pair ends on a normal
/// session.
#[test]
fn o_restarts_in_the_middle_of_a_first_contact_and_the_pair_still_comes_up() {
    let mut pair: Pair<Counting> = Pair::new(false);
    assert!(
        pair.b.pair_keys(&pair.a_id).expect("known").refresher,
        "B is R"
    );
    pair.a_connects(0);
    pair.a_to_b(0); // INIT: B's RESP
    pair.b_to_a(0); // RESP: A's CONF
    pair.a_to_b(0); // CONF: Established at B, which sends its ACK and PK1
    let (_, old) = restricted_of(&pair.b, &pair.a_id);
    let old = old.expect("the session A initiated, Established at B");
    assert!(!pair.b_out.is_empty(), "the ACK and PK1");

    // A's process dies and starts again: no session, no key, and what B sent is lost.
    pair.b_out.clear();
    pair.a_out.clear();
    let (wa, wb) = (who(true), who(false));
    pair.a = endpoint(&wa, false, &mut pair.a_entropy);
    pair.a.set_member(member(&wb), KeyStore::default());
    let now = 1_000;
    pair.a_connects(now);
    pair.a_to_b(now); // INIT: B's RESP
    pair.b_to_a(now); // RESP: A's CONF
    pair.a_to_b(now); // CONF: the new session replaces the old one at B
    let (_, new) = restricted_of(&pair.b, &pair.a_id);
    let new = new.expect("the new session");
    assert_ne!(new, old, "replaced in its slot");

    // The old session was replaced in its slot, so it is gone before the new one becomes
    // Established (§5): R's exchange on it is abandoned and the new session, the only
    // one, is a trigger in the same call. The `PK1` goes out with the ACK.
    assert!(
        pair.b_out.len() >= 2,
        "the ACK and the PK1 on the new session: {}",
        pair.b_out.len()
    );
    pair.settle(now);

    let a = pair.a.pair_keys(&pair.b_id).expect("known");
    let b = pair.b.pair_keys(&pair.a_id).expect("known");
    assert!(a.current.is_some() && a.current == b.current);
    assert!(matches!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
    assert!(matches!(
        pair.b.session(&pair.a_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
    for (e, peer) in [(&pair.a, &pair.b_id), (&pair.b, &pair.a_id)] {
        assert!(
            Slot::RESTRICTED
                .iter()
                .all(|s| e.session(peer, *s).is_none()),
            "erased when the normal one came"
        );
    }
}

/// Observed: one side restarts with its static keys and no pair key, the other
/// keeps a stale normal session and sends on it. What each side holds and counts, read
/// every 100 ms. `restart_a`: which side restarts.
fn q_p_5_observe(
    restart_a: bool,
    wrong_kem: bool,
    kept_sends: bool,
) -> (Pair<Counting>, Vec<u64>, [u64; 2]) {
    let mut pair = connected(false);
    // The restart: a new endpoint of the same identity, with no pair key.
    // `wrong_kem`: it comes back with another ML-KEM key than the roster has for it, so
    // no exchange with it can finish (as with someone who holds only its X25519 key).
    let mut back = who(restart_a);
    if wrong_kem {
        back.kem_seed = [0x5E; 64];
    }
    if restart_a {
        pair.a = endpoint(&back, false, &mut pair.a_entropy);
        pair.a.set_member(member(&who(false)), KeyStore::default());
    } else {
        pair.b = endpoint(&back, false, &mut pair.b_entropy);
        pair.b.set_member(member(&who(true)), KeyStore::default());
    }
    pair.a_out.clear();
    pair.b_out.clear();
    // One packet at 1 s: from the side that kept its keys, on its stale session
    // (`kept_sends`), or from the side that restarted, which has no session.
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    // A side with no session is refused the packet and starts a handshake for it.
    if restart_a == kept_sends {
        let sent = pair
            .b
            .send_ip(&P, &pair.a_id, &ip, 1_000, &mut pair.b_entropy, &mut out);
        assert!(sent.is_ok() || !kept_sends);
        Pair::<Counting>::keep(out, &mut pair.b_out, &mut pair.b_got);
    } else {
        let sent = pair
            .a
            .send_ip(&P, &pair.b_id, &ip, 1_000, &mut pair.a_entropy, &mut out);
        assert!(sent.is_ok() || !kept_sends);
        Pair::<Counting>::keep(out, &mut pair.a_out, &mut pair.a_got);
    }
    let mut inits = Vec::new();
    let mut now = 1_000;
    while now <= 60_000 {
        pair.tick(now);
        let mut rounds = 0;
        while !pair.a_out.is_empty() || !pair.b_out.is_empty() {
            if !pair.a_out.is_empty() && pair.a_to_b(now)[0] == 0x01 {
                inits.push(now);
            }
            if !pair.b_out.is_empty() && pair.b_to_a(now)[0] == 0x01 {
                inits.push(now);
            }
            rounds += 1;
            assert!(rounds < 1_000, "the exchange at {now} never settles");
        }
        now += 100;
    }
    let ignored = [
        pair.a.counters().pair_key_ignored,
        pair.b.counters().pair_key_ignored,
    ];
    (pair, inits, ignored)
}

/// Spec draft 36, §8.4 and §9.1: a peer that restarts with its static keys and
/// no pair key, in both roles. The side that kept its keys sends on its stale session;
/// `DEAD_AFTER` judges it dead 15 s later; from then it does not count for the pair-key
/// tests, so the restricted session that side's handshake gives carries the exchange,
/// and a normal session follows at once. Before draft 36 nothing crossed until the stale
/// session's `REJECT_AFTER`, and a handshake started at every timer pass meanwhile.
#[test]
fn q_p_5_a_peer_that_restarts_without_its_pair_keys_is_back_when_the_stale_session_is_dead() {
    for restart_a in [false, true] {
        let (pair, inits, ignored) = q_p_5_observe(restart_a, false, true);
        assert!(
            (2..=3).contains(&inits.len()) && inits.iter().all(|at| *at == 16_000),
            "one handshake under DEAD_AFTER and the one after the commit, 15 s after the \
             unanswered packet at 1 s: {inits:?}"
        );
        assert_eq!(ignored, [0, 0], "no pair-key frame was ignored");
        for (keys, current) in [
            (
                pair.a.pair_keys(&pair.b_id),
                pair.a.session(&pair.b_id, Slot::Current),
            ),
            (
                pair.b.pair_keys(&pair.a_id),
                pair.b.session(&pair.a_id, Slot::Current),
            ),
        ] {
            assert!(
                keys.expect("a pair").current.is_some(),
                "a pair key at each side"
            );
            assert!(
                matches!(current, Some((_, Kind::Normal))),
                "a normal session at each side"
            );
        }
    }
}

/// §9.1 (draft 36), vector N48's rule: a peer that answers every handshake restricted
/// and never finishes an exchange (its ML-KEM key is not the roster's). A restricted
/// completion counts as a give-up: the attempts under `DEAD_AFTER` wait 1 s, 2 s, 4 s …
/// (the jitter byte is 0), where before they started at every timer pass. The side that
/// kept its keys still has its session and its key.
#[test]
fn q_p_5_a_peer_that_never_finishes_an_exchange_gets_handshakes_under_the_back_off() {
    for restart_a in [false, true] {
        let (pair, inits, _) = q_p_5_observe(restart_a, true, true);
        assert_eq!(inits, [16_000, 17_000, 19_000, 23_000, 31_000, 47_000]);
        let (keys, current) = if restart_a {
            (
                pair.b.pair_keys(&pair.a_id),
                pair.b.session(&pair.a_id, Slot::Current),
            )
        } else {
            (
                pair.a.pair_keys(&pair.b_id),
                pair.a.session(&pair.b_id, Slot::Current),
            )
        };
        assert!(
            keys.expect("a pair").current.is_some(),
            "its stored key is untouched"
        );
        assert!(
            matches!(current, Some((_, Kind::Normal))),
            "its session is still current"
        );
    }
}

/// Drafts 50 and 51 (§8.4, §8.5; vector N59's rule at two endpoints). One side restarts
/// with its static keys and no pair key and starts a handshake at 1 s; the side that
/// kept its keys holds a stale normal session and has NOTHING to send. `kept_starts_none`:
/// every INIT of the side that kept its keys is lost, whole or in fragments (a hub's
/// case: it starts none).
/// `mid_exchange`: the side that kept its keys, if it is R, is asked for a refresh at
/// 500 ms, so it is in AwaitPK2 on the stale session with a `PK1` nothing answers.
/// Gives the pair, and the first instant the restarted side held a normal session.
fn n59_run(restart_a: bool, kept_starts_none: bool, mid_exchange: bool) -> (Pair<Counting>, u64) {
    let mut pair = connected(false);
    let back = who(restart_a);
    if restart_a {
        pair.a = endpoint(&back, false, &mut pair.a_entropy);
        pair.a.set_member(member(&who(false)), KeyStore::default());
    } else {
        pair.b = endpoint(&back, false, &mut pair.b_entropy);
        pair.b.set_member(member(&who(true)), KeyStore::default());
    }
    pair.a_out.clear();
    pair.b_out.clear();
    let mut back_at = None;
    let mut now = 500;
    while now <= 60_000 {
        if now == 500 && mid_exchange {
            let mut out = Output::default();
            if restart_a {
                pair.b
                    .refresh_pair_key(&P, &pair.a_id, now, &mut pair.b_entropy, &mut out);
                Pair::<Counting>::keep(out, &mut pair.b_out, &mut pair.b_got);
            } else {
                pair.a
                    .refresh_pair_key(&P, &pair.b_id, now, &mut pair.a_entropy, &mut out);
                Pair::<Counting>::keep(out, &mut pair.a_out, &mut pair.a_got);
            }
        }
        if now == 1_000 {
            if restart_a {
                pair.a_connects(now);
            } else {
                pair.b_connects(now);
            }
        }
        pair.tick(now);
        let mut rounds = 0;
        while !pair.a_out.is_empty() || !pair.b_out.is_empty() {
            // The side that kept its keys is B when A restarted, and A otherwise.
            let a_init = pair.a_out.front().is_some_and(|d| is_an_init(d));
            if kept_starts_none && !restart_a && a_init {
                pair.a_out.pop_front();
            } else if !pair.a_out.is_empty() {
                pair.a_to_b(now);
            }
            let b_init = pair.b_out.front().is_some_and(|d| is_an_init(d));
            if kept_starts_none && restart_a && b_init {
                pair.b_out.pop_front();
            } else if !pair.b_out.is_empty() {
                pair.b_to_a(now);
            }
            rounds += 1;
            assert!(rounds < 1_000, "the exchange at {now} never settles");
        }
        let current = if restart_a {
            pair.a.session(&pair.b_id, Slot::Current)
        } else {
            pair.b.session(&pair.a_id, Slot::Current)
        };
        if back_at.is_none() && matches!(current, Some((_, Kind::Normal))) {
            back_at = Some(now);
        }
        now += 100;
    }
    let back_at = back_at.expect("the restarted side gets a normal session within 60 s");
    (pair, back_at)
}

/// An INIT, whole or one of its fragments (§4.8: a fragment's third byte is the type of
/// the message it carries).
fn is_an_init(datagram: &[u8]) -> bool {
    datagram[0] == 0x01 || (datagram[0] == 0x05 && datagram[2] == 0x01)
}

/// What the side that kept its keys counts, and whether it is the pair's refresher.
fn n59_kept(pair: &Pair<Counting>, restart_a: bool) -> (u64, bool) {
    if restart_a {
        (
            pair.b.counters().pair_key_pings,
            pair.b.pair_keys(&pair.a_id).expect("a pair").refresher,
        )
    } else {
        (
            pair.a.counters().pair_key_pings,
            pair.a.pair_keys(&pair.b_id).expect("a pair").refresher,
        )
    }
}

fn n59_both_hold_one_key_and_a_normal_session(pair: &Pair<Counting>) {
    let a = pair.a.pair_keys(&pair.b_id).expect("a pair");
    let b = pair.b.pair_keys(&pair.a_id).expect("a pair");
    assert!(a.current.is_some(), "a pair key");
    assert_eq!(a.current, b.current, "the same key at both");
    assert!(matches!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
    assert!(matches!(
        pair.b.session(&pair.a_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
}

/// §8.5 (drafts 50 and 51), where draft 36 stated a limit of up to 180 s: only the
/// restarted machine has anything to send. When its restricted session becomes
/// Established at the side that kept its keys, that side sends one `PK_PING` on its
/// stale session; nothing answers, `DEAD_AFTER` judges it dead 15 s later, and the pair
/// is back: in both roles, and whether or not the side that kept its keys can start a
/// handshake. With R the side that kept its keys and starting none, this is the hub
/// that is a refresher (vector N59 (a)): the restricted session already Established is
/// the trigger at the moment the stale one is dead (§8.4).
#[test]
fn n59_a_side_that_kept_its_keys_and_sends_nothing_pings_and_the_pair_is_back_in_fifteen_seconds() {
    let mut roles = Vec::new();
    for restart_a in [false, true] {
        for kept_starts_none in [false, true] {
            let (pair, back_at) = n59_run(restart_a, kept_starts_none, false);
            let (pings, kept_is_r) = n59_kept(&pair, restart_a);
            roles.push(kept_is_r);
            assert_eq!(
                pings, 1,
                "one PK_PING, for the first restricted session (restart_a {restart_a}, \
                 kept_starts_none {kept_starts_none})"
            );
            assert!(
                (16_000..=17_000).contains(&back_at),
                "15 s after the ping at 1 s, and one exchange: {back_at} (restart_a \
                 {restart_a}, kept_starts_none {kept_starts_none}, kept is R {kept_is_r})"
            );
            n59_both_hold_one_key_and_a_normal_session(&pair);
        }
    }
    assert!(
        roles.contains(&true) && roles.contains(&false),
        "both roles were the side that kept its keys"
    );
}

/// §8.4 (draft 50), vector N59 (b): R kept its keys, starts no handshake, and is in
/// AwaitPK2 on the stale session (its `PK1` at 500 ms, never answered). It sends no
/// `PK_PING` when the restricted session becomes Established: the 15 s already run from
/// that `PK1`. At 15.5 s the stale session is dead; R abandons that exchange and starts
/// a new one on the restricted session, which commits.
#[test]
fn n59_b_r_in_await_pk2_on_the_dead_session_abandons_it_for_the_restricted_one() {
    let mut ran = 0;
    for restart_a in [false, true] {
        // Only the world in which the side that kept its keys is R.
        let (_, kept_is_r) = n59_kept(&connected(false), restart_a);
        if !kept_is_r {
            continue;
        }
        ran += 1;
        let (pair, back_at) = n59_run(restart_a, true, true);
        let (pings, _) = n59_kept(&pair, restart_a);
        assert_eq!(pings, 0, "the PK1 at 500 ms is already unanswered");
        assert!(
            (15_500..=16_500).contains(&back_at),
            "15 s after the PK1 at 500 ms, and one exchange: {back_at}"
        );
        n59_both_hold_one_key_and_a_normal_session(&pair);
    }
    assert_eq!(ran, 1, "exactly one of the two is the refresher");
}

/// §8.5 (draft 51): a `PK_PING` changes nothing at its receiver and is counted nowhere,
/// and a peer that is there answers it within `KEEPALIVE_AFTER`, so nothing dies: the
/// sender starts no handshake under `DEAD_AFTER` and keeps its session. The frame is
/// given to a live pair on its normal session.
#[test]
fn a_pk_ping_does_nothing_at_its_receiver_and_a_live_peer_answers_within_keepalive_after() {
    let mut pair = connected(false);
    let before = (pair.a.counters(), pair.b.counters());
    let session = pair.a.session(&pair.b_id, Slot::Current);
    let keys = (
        pair.a.pair_keys(&pair.b_id).expect("a pair").current,
        pair.b.pair_keys(&pair.a_id).expect("a pair").current,
    );
    pair.a_sends_control(0x06, &[], 1_000)
        .expect("a PK_PING travels on a normal session");
    pair.settle(1_000);
    assert!(
        pair.b_got.control.is_empty(),
        "it is not given to the caller"
    );
    let mut inits = 0;
    let mut now = 1_100;
    while now <= 30_000 {
        pair.tick(now);
        let mut rounds = 0;
        while !pair.a_out.is_empty() || !pair.b_out.is_empty() {
            if !pair.a_out.is_empty() && pair.a_to_b(now)[0] == 0x01 {
                inits += 1;
            }
            if !pair.b_out.is_empty() && pair.b_to_a(now)[0] == 0x01 {
                inits += 1;
            }
            rounds += 1;
            assert!(rounds < 1_000, "the exchange at {now} never settles");
        }
        now += 100;
    }
    let after = (pair.a.counters(), pair.b.counters());
    assert_eq!(after.1.pair_key_ignored, before.1.pair_key_ignored);
    assert_eq!(after.1.dropped, before.1.dropped);
    assert_eq!(after.1.ctype_refused, before.1.ctype_refused);
    assert_eq!(
        (
            pair.a.pair_keys(&pair.b_id).expect("a pair").current,
            pair.b.pair_keys(&pair.a_id).expect("a pair").current,
        ),
        keys,
        "no key moved"
    );
    assert_eq!(
        inits, 0,
        "B's empty packet at KEEPALIVE_AFTER answered it: no handshake under DEAD_AFTER"
    );
    assert_eq!(pair.a.session(&pair.b_id, Slot::Current), session);
}

/// Vector N34 (d)'s rule at two endpoints, and rule A's stated cost (§8.4, draft 36): O
/// (A) holds a normal session that is dead; someone with R's X25519 key and not its
/// ML-KEM key handshakes restricted and sends `PK1`. O takes it: a PENDING key now
/// exists. It never becomes the key in use, since no `PK3` of the impostor's can carry
/// a right tag; O's stored key and its session are untouched. When the real R comes
/// back (without its pair key), its exchange replaces that pending key and commits.
#[test]
fn q_p_5_an_impostors_pending_key_is_never_used_and_the_real_exchange_replaces_it() {
    let b_id = connected(false).b_id;
    let original = connected(false)
        .a
        .pair_keys(&b_id)
        .expect("a pair")
        .current
        .expect("the first contact's key");
    // 60 s of the impostor (the restarted side with another ML-KEM key), A sending.
    let (mut pair, _, _) = q_p_5_observe(false, true, true);
    let a = pair.a.pair_keys(&pair.b_id).expect("a pair");
    assert_eq!(
        a.current,
        Some(original),
        "the key in use is the one from before"
    );
    let impostors = a.pending.expect("the impostor's PK1 left a pending key");
    assert_ne!(impostors, original);
    assert!(matches!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((_, Kind::Normal))
    ));

    // The real R is back, with its own ML-KEM key and no pair key.
    pair.b = endpoint(&who(false), false, &mut pair.b_entropy);
    pair.b.set_member(member(&who(true)), KeyStore::default());
    pair.a_out.clear();
    pair.b_out.clear();
    let mut now = 60_100;
    while now <= 120_000 {
        pair.tick(now);
        pair.settle(now);
        now += 100;
    }
    let a = pair.a.pair_keys(&pair.b_id).expect("a pair");
    let b = pair.b.pair_keys(&pair.a_id).expect("a pair");
    let agreed = a.current.expect("a key in use");
    assert_eq!(b.current, Some(agreed), "the real pair's new key, at both");
    assert!(agreed != original && agreed != impostors);
    assert_eq!(a.pending, None, "the impostor's pending key is gone");
    assert!(matches!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
    assert!(matches!(
        pair.b.session(&pair.a_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
}

/// The stored pair keys are read out, a machine restarts WITH them, and its
/// first handshake gives a normal session at once: no restricted session, no wait. The
/// refresh §8.4 owes after a restart then runs, and both ends move to a new key.
#[test]
fn stored_keys_carry_a_pair_across_a_restart_with_no_restricted_session() {
    let mut pair = connected(false);
    let at_a = pair.a.stored_keys(&pair.b_id).expect("a pair");
    let at_b = pair.b.stored_keys(&pair.a_id).expect("a pair");
    let key = at_b.current.expect("B's current key");
    assert_eq!(
        *at_a.current.expect("A's current key"),
        *key,
        "one key, the same bytes at both ends"
    );
    let stored_id = pair.b.pair_keys(&pair.a_id).expect("a pair").current;
    assert!(pair.a.stored_keys(&[0xEE; 16]).is_none(), "no such peer");

    // B restarts with what it stored (a key read from disk has no age).
    let store = KeyStore::new(
        Some(StoredKey::loaded(&P, key)),
        at_b.previous.map(|k| StoredKey::loaded(&P, k)),
    );
    pair.b = endpoint(&who(false), false, &mut pair.b_entropy);
    pair.b.set_member(member(&who(true)), store);
    assert_eq!(
        pair.b.pair_keys(&pair.a_id).expect("a pair").current,
        stored_id,
        "the key given back has the id it had"
    );
    pair.a_out.clear();
    pair.b_out.clear();
    pair.a_got = Output::default();
    pair.b_got = Output::default();
    pair.b_connects(1_000);
    pair.settle(1_000);

    let kinds = |got: &Output| -> Vec<Kind> {
        got.events
            .iter()
            .filter_map(|e| match e {
                Event::Established { kind, .. } => Some(*kind),
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        kinds(&pair.a_got),
        [Kind::Normal],
        "at A: one session, normal"
    );
    assert_eq!(
        kinds(&pair.b_got),
        [Kind::Normal],
        "at B: one session, normal"
    );
    // The refresh a restart owes has run on that session: a new key at both ends.
    let a = pair.a.pair_keys(&pair.b_id).expect("a pair");
    let b = pair.b.pair_keys(&pair.a_id).expect("a pair");
    assert!(a.current.is_some() && a.current == b.current);
    assert_ne!(b.current, stored_id, "the key read from disk was refreshed");
}

/// N36b (`spec/vectors/n-negatives.json`): "the real RESP replayed first from
/// 198.18.0.2: CONF still goes to the address the INIT was sent to". The case is words
/// only; what it observed is "the INIT's destination; the RESP's source is not used".
/// Here that is a fact about what this crate hands the path layer: the CONF is
/// addressed to the PEER, as the INIT was, and never to the source a RESP came from.
/// (Which address "the peer" is at is the path rules' to say, `k5p-paths-v1.md`; this
/// crate holds no address of a peer at all.)
#[test]
fn n36b_the_conf_goes_where_the_init_went_and_never_to_a_resps_source() {
    let file = vector("n-negatives");
    let case = file
        .get("vectors")
        .list()
        .iter()
        .find(|v| v.get("id").text() == "N36b")
        .expect("N36b");
    assert!(
        case.get("observed")
            .get("conf_sent_to")
            .text()
            .ends_with("(the INIT's destination; the RESP's source is not used)"),
        "N36b's record has moved"
    );
    let (wa, wb) = (who(true), who(false));
    let mut entropy = Counting::default();
    let mut a = endpoint(&wa, false, &mut entropy);
    let mut b = endpoint(&wb, false, &mut entropy);
    a.set_member(member(&wb), KeyStore::default());
    b.set_member(member(&wa), KeyStore::default());
    let mut out = Output::default();
    a.connect(&P, &wb.peer_id, 0, &mut entropy, &mut out)
        .expect("A starts");
    let init = out.send[0].clone();
    assert_eq!(init.to, To::Peer(wb.peer_id));
    let resp = b.datagram_in(&P, &init.bytes, source(), 0, &mut entropy);
    assert_eq!(
        resp.send[0].to,
        To::Source(source()),
        "a RESP goes back to where its INIT came from"
    );
    // The real RESP reaches A first from an address that is not B's.
    let mut elsewhere = source();
    elsewhere.addr[12..].copy_from_slice(&[198, 18, 0, 2]);
    elsewhere.port = 40_000;
    let answer = a.datagram_in(&P, &resp.send[0].bytes, elsewhere, 0, &mut entropy);
    assert!(
        !answer.send.is_empty(),
        "A answers the real RESP with its CONF"
    );
    for d in &answer.send {
        assert_eq!(
            d.to,
            To::Peer(wb.peer_id),
            "everything A sends on that RESP is addressed to the peer, as the INIT was"
        );
    }
    // The same RESP again, from B's own address: used already, nothing is sent.
    let again = a.datagram_in(&P, &resp.send[0].bytes, source(), 0, &mut entropy);
    assert!(
        again.send.is_empty(),
        "a second copy of the RESP is dropped"
    );
    // And the handshake completes through the CONF that went to the peer.
    let ack = b.datagram_in(&P, &answer.send[0].bytes, source(), 0, &mut entropy);
    assert!(!ack.send.is_empty(), "B answers the CONF");
    a.datagram_in(&P, &ack.send[0].bytes, source(), 0, &mut entropy);
    assert!(a.session(&wb.peer_id, Slot::RestrictedMine).is_some());
    assert!(b.session(&wa.peer_id, Slot::RestrictedTheirs).is_some());
}

/// N5b (`n-negatives`, words only): "a suspended, not removed, member handshakes with a
/// hub, naming its pair key; then sends an IP packet": "session: control-only" and
/// "ip_packet: 6/limited (counted)". (The door test above is a first contact, with no
/// pair key; this is the case as the reference ran it.)
#[test]
fn n5b_a_suspended_member_naming_its_pair_key_gets_a_control_only_session_at_a_hub() {
    let o = observed_negative("N5b");
    assert_eq!(o.get("session").text(), "control-only");
    assert_eq!(o.get("ip_packet").text(), "6/limited (counted)");
    // A and the hub B have a pair key and a normal session.
    let mut pair = connected(true);
    assert!(
        pair.a
            .pair_keys(&pair.b_id)
            .expect("known")
            .current
            .is_some()
    );
    // B learns that A is suspended. A does not know.
    let mut a_at_b = member(&who(true));
    a_at_b.suspended = true;
    pair.b.set_member(a_at_b, KeyStore::default());
    // §2: every session with it is erased at once; the pair key is kept.
    assert!(
        pair.b.session(&pair.a_id, Slot::Current).is_none(),
        "N5b: the session made before the suspension is erased at the hub"
    );
    assert!(
        pair.b
            .pair_keys(&pair.a_id)
            .expect("known")
            .current
            .is_some()
    );
    // A handshakes again, naming its pair key.
    pair.a_connects(1_000);
    pair.settle(1_000);
    assert!(
        matches!(
            pair.b.session(&pair.a_id, Slot::ControlOnly),
            Some((_, Kind::ControlOnly))
        ),
        "N5b: the hub's session with the suspended member is control-only"
    );
    assert!(
        pair.b.session(&pair.a_id, Slot::Current).is_none(),
        "N5b: the hub holds no normal session with a suspended member"
    );
    // The door's address list (draft 109): the member's CAND is taken and the hub's
    // CAND_ACK goes to it; a CAND_ACK from the member is dropped and counted, and the
    // hub's end sends no CAND.
    pair.b_got = Output::default();
    let refused = pair.b.counters().ctype_refused;
    for ctype in [0x30u8, 0x31] {
        pair.a_sends_control(ctype, b"door", 1_500)
            .expect("A's own end is a normal session's");
    }
    pair.settle(1_500);
    assert_eq!(handed(&pair.b_got), [0x30], "N5b: the CAND alone");
    assert_eq!(pair.b.counters().ctype_refused, refused + 1);
    pair.a_got = Output::default();
    pair.b_sends_control(0x31, b"ack", 1_600)
        .expect("the hub acknowledges the list");
    assert_eq!(
        pair.b_sends_control(0x30, b"list", 1_600),
        Err(Refused::NotAllowed),
        "N5b: a hub sends no list"
    );
    pair.settle(1_600);
    assert_eq!(handed(&pair.a_got), [0x31]);
    // The record's last step, "sends an IP packet ... 6/limited (counted)", is not
    // replayed through two endpoints: a member of this crate sends no IP to a hub at all
    // (refused at the sender, below), so no packet reaches the hub. What a control-only
    // session does with IP that DOES arrive (dropped after it authenticates, counted) is
    // `tests/session.rs` `a_session_without_data_sends_and_accepts_only_lane_0_control_traffic`.
    let packet = ip_packet();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    assert_eq!(
        pair.a
            .send_ip(&P, &pair.b_id, &ip, 2_000, &mut pair.a_entropy, &mut out),
        Err(Refused::NotAllowed)
    );
    assert!(out.send.is_empty());
}

/// N38 (`n-negatives`, words only), its first field: "a peer whose lease has expired
/// (admit = control-only) handshakes with a pair key on a direct path": "session:
/// control-only". (Its other two fields are read by the two tests of a control-only
/// session above.)
#[test]
fn n38_a_handshake_with_a_pair_key_while_the_lease_is_out_makes_a_control_only_session() {
    assert_eq!(
        observed_negative("N38").get("session").text(),
        "control-only"
    );
    let mut pair = connected(false);
    assert!(
        pair.a
            .pair_keys(&pair.b_id)
            .expect("known")
            .current
            .is_some()
    );
    // B learns that A's lease is out. A handshakes again, naming the pair key.
    let mut a_at_b = member(&who(true));
    a_at_b.lease_out = true;
    pair.b.set_member(a_at_b, KeyStore::default());
    pair.a_connects(1_000);
    pair.settle(1_000);
    assert!(
        matches!(
            pair.b.session(&pair.a_id, Slot::ControlOnly),
            Some((_, Kind::ControlOnly))
        ),
        "N38: the session that handshake makes at B is control-only"
    );
    assert!(
        pair.b.session(&pair.a_id, Slot::RestrictedTheirs).is_none(),
        "N38: a pair key was used: it is not a restricted session"
    );
}

/// §4 (draft 46; relay row EN27): a datagram that did not arrive in a relay envelope and
/// whose source address begins `FF` is dropped before anything else. Such a source is
/// the name of a relayed peer, whose first eight bytes anyone can compute; the same INIT
/// given as what it claims to be, the inner packet of an envelope, is answered.
#[test]
fn a_datagram_outside_an_envelope_with_a_relayed_name_as_its_source_is_dropped() {
    let (wa, wb) = (who(true), who(false));
    let mut entropy = Counting::default();
    let mut a = endpoint(&wa, false, &mut entropy);
    let mut b = endpoint(&wb, false, &mut entropy);
    a.set_member(member(&wb), KeyStore::default());
    b.set_member(member(&wa), KeyStore::default());
    let mut out = Output::default();
    a.connect(&P, &wb.peer_id, 0, &mut entropy, &mut out)
        .expect("A starts");
    let init = out.send[0].bytes.clone();
    let mut name = Source {
        addr: [0x5A; 16],
        port: 0,
    };
    name.addr[0] = RELAY_NAME_FIRST;
    // Outside an envelope: nothing is answered, nothing is made, and it is counted.
    for port in [0u16, 51820] {
        let forged = Source { port, ..name };
        let got = b.datagram_in(&P, &init, forged, 0, &mut entropy);
        assert!(got.send.is_empty(), "no RESP and no cookie reply");
    }
    assert_eq!(b.counters().relay_name_outside_envelope, 2);
    assert_eq!((b.peers(), b.indexes()), (1, 0), "nothing was made");
    // Every transport packet, CONF and fragment too: the first byte of the datagram
    // does not matter.
    for first in [0x02u8, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00] {
        let mut junk = init.clone();
        junk[0] = first;
        assert!(
            b.datagram_in(&P, &junk, name, 0, &mut entropy)
                .send
                .is_empty()
        );
    }
    assert_eq!(b.counters().relay_name_outside_envelope, 10);
    // As the inner packet of an envelope, under that name: answered, to that name.
    let got = b.relayed_datagram_in(&P, &init, name, &wa.peer_id, 0, &mut entropy);
    assert_eq!(got.send.len(), 1, "a RESP");
    assert_eq!(got.send[0].to, To::Source(name));
    assert_eq!(b.counters().relay_name_outside_envelope, 10);
    // And what is not a name is not taken as one.
    let dropped = b.counters().dropped;
    let got = b.relayed_datagram_in(&P, &init, source(), &wa.peer_id, 0, &mut entropy);
    assert!(got.send.is_empty());
    assert_eq!(b.counters().dropped, dropped + 1);
}

/// A third machine, C: a member both endpoints know and neither is talking to.
fn who_c() -> Who {
    Who {
        peer_id: [0x4C; 16],
        secret: [0x0C; 32],
        kem_seed: [0x0D; 64],
    }
}

/// The name a relay gives a path (relay §5): `FF`, then bytes that tell the names apart.
fn relayed_name(tag: u8) -> Source {
    let mut name = Source {
        addr: [tag; 16],
        port: 0,
    };
    name.addr[0] = RELAY_NAME_FIRST;
    name
}

/// A pair in which each side also knows C, for relay §4 peer step 4: "the inner
/// packet's principal MUST be the peer that path set names".
struct Crossed {
    pair: Pair<Counting>,
    c: [u8; 16],
}

impl Crossed {
    fn new() -> Crossed {
        let mut pair: Pair<Counting> = Pair::new(false);
        let wc = who_c();
        pair.a.set_member(member(&wc), KeyStore::default());
        pair.b.set_member(member(&wc), KeyStore::default());
        Crossed {
            pair,
            c: wc.peer_id,
        }
    }

    /// B is given `bytes` as the inner packet of an envelope whose path set names `named`.
    fn give_b(&mut self, bytes: &[u8], named: [u8; 16]) -> Output {
        self.pair.b.relayed_datagram_in(
            &P,
            bytes,
            relayed_name(0xA1),
            &named,
            0,
            &mut self.pair.b_entropy,
        )
    }

    /// A is given `bytes` the same way.
    fn give_a(&mut self, bytes: &[u8], named: [u8; 16]) -> Output {
        self.pair.a.relayed_datagram_in(
            &P,
            bytes,
            relayed_name(0xB2),
            &named,
            0,
            &mut self.pair.a_entropy,
        )
    }

    /// Delivers everything both sides have queued, each under the right name, until
    /// neither has anything to send.
    fn settle(&mut self) {
        let (a, b) = (self.pair.a_id, self.pair.b_id);
        let mut rounds = 0;
        while !self.pair.a_out.is_empty() || !self.pair.b_out.is_empty() {
            if let Some(bytes) = self.pair.a_out.pop_front() {
                let out = self.give_b(&bytes, a);
                Pair::<Counting>::keep(out, &mut self.pair.b_out, &mut self.pair.b_got);
            }
            if let Some(bytes) = self.pair.b_out.pop_front() {
                let out = self.give_a(&bytes, b);
                Pair::<Counting>::keep(out, &mut self.pair.a_out, &mut self.pair.a_got);
            }
            rounds += 1;
            assert!(rounds < 1_000, "the two endpoints never stop talking");
        }
    }
}

fn nothing(out: &Output) -> bool {
    out.send.is_empty() && out.ip.is_empty() && out.control.is_empty() && out.events.is_empty()
}

/// Relay §4 peer step 4, EN12: an INIT whose `S_i` belongs to anyone but the peer
/// the path set names is dropped after it is opened and before anything is answered.
#[test]
fn an_init_under_another_peers_relayed_path_is_not_answered() {
    let mut x = Crossed::new();
    x.pair.a_connects(0);
    let init = x.pair.a_out.pop_front().expect("A's INIT");
    let made = (x.pair.b.peers(), x.pair.b.indexes());
    // The path set names C, and the INIT is A's.
    let c = x.c;
    let out = x.give_b(&init, c);
    assert!(nothing(&out), "no RESP and no cookie reply");
    assert_eq!(x.pair.b.counters().relay_wrong_principal, 1);
    assert_eq!(
        (x.pair.b.peers(), x.pair.b.indexes()),
        made,
        "nothing was made"
    );
    // The same INIT on a path that names A is answered: nothing of it was used up.
    let a = x.pair.a_id;
    let out = x.give_b(&init, a);
    assert_eq!(out.send.len(), 1, "a RESP");
    assert_eq!(x.pair.b.counters().relay_wrong_principal, 1);
}

/// The same for a RESP at the initiator: the handshake it answers is toward B, and the
/// path it came on names C.
#[test]
fn a_resp_under_another_peers_relayed_path_is_not_taken() {
    let mut x = Crossed::new();
    x.pair.a_connects(0);
    let init = x.pair.a_out.pop_front().expect("A's INIT");
    let a = x.pair.a_id;
    let resp = x.give_b(&init, a).send.remove(0).bytes;
    let c = x.c;
    let out = x.give_a(&resp, c);
    assert!(nothing(&out), "no CONF");
    assert_eq!(x.pair.a.counters().relay_wrong_principal, 1);
    // On B's own path it is taken, and the CONF goes out.
    let b = x.pair.b_id;
    let out = x.give_a(&resp, b);
    assert_eq!(out.send.len(), 1, "a CONF");
    // The corner the check's place decides: first contact runs to its end, so A has
    // sessions with B and no handshake under way. The old RESP again, under C's path:
    // its index names no handshake, which is the ordinary drop (§4.3 step 2) whatever
    // path it came on, and is not counted as a wrong principal.
    Pair::<Counting>::keep(out, &mut x.pair.a_out, &mut x.pair.a_got);
    x.settle();
    assert!(x.pair.a.session(&b, Slot::Current).is_some());
    let (wrong, dropped) = (
        x.pair.a.counters().relay_wrong_principal,
        x.pair.a.counters().dropped,
    );
    let out = x.give_a(&resp, c);
    assert!(nothing(&out));
    assert_eq!(x.pair.a.counters().relay_wrong_principal, wrong);
    assert_eq!(x.pair.a.counters().dropped, dropped + 1);
}

/// A CONF: no session is made, no ACK is queued, and the session it would have replaced
/// is where it was.
#[test]
fn a_conf_under_another_peers_relayed_path_makes_no_session() {
    let mut x = Crossed::new();
    x.pair.a_connects(0);
    let init = x.pair.a_out.pop_front().expect("A's INIT");
    let (a, b, c) = (x.pair.a_id, x.pair.b_id, x.c);
    let resp = x.give_b(&init, a).send.remove(0).bytes;
    let conf = x.give_a(&resp, b).send.remove(0).bytes;
    let made = x.pair.b.indexes();
    let out = x.give_b(&conf, c);
    assert!(nothing(&out), "no ACK and no event");
    assert_eq!(x.pair.b.counters().relay_wrong_principal, 1);
    assert_eq!(x.pair.b.indexes(), made);
    assert!(
        Slot::ALL
            .iter()
            .all(|slot| x.pair.b.session(&a, *slot).is_none()),
        "B has no session with A"
    );
    // On A's own path the same CONF makes the session.
    let out = x.give_b(&conf, a);
    assert!(!out.send.is_empty(), "the ACK");
    assert!(
        Slot::ALL
            .iter()
            .any(|slot| x.pair.b.session(&a, *slot).is_some())
    );
}

/// A transport packet: dropped BEFORE it is opened, so it moves no replay window and
/// nothing in it is acted on; the same bytes on the right path are then taken as if they
/// had never been seen. Shown for the first two transport packets of a first contact
/// (the ACK, which is what makes the initiator's session, and the packet after it, which
/// on first contact carries the pair-key exchange's first frame, §8.5), and then for an
/// IP packet.
#[test]
fn a_transport_packet_under_another_peers_relayed_path_is_not_opened() {
    let mut x = Crossed::new();
    let (a, b, c) = (x.pair.a_id, x.pair.b_id, x.c);
    x.pair.a_connects(0);
    let mut crossed = 0;
    let mut rounds = 0;
    while crossed < 2 {
        rounds += 1;
        assert!(rounds < 40, "two transport packets never came");
        for from_a in [true, false] {
            let next = if from_a {
                x.pair.a_out.pop_front()
            } else {
                x.pair.b_out.pop_front()
            };
            let Some(bytes) = next else {
                continue;
            };
            if bytes[0] == 0x06 && crossed < 2 {
                crossed += 1;
                // Under C's path: nothing happens at all.
                let out = if from_a {
                    x.give_b(&bytes, c)
                } else {
                    x.give_a(&bytes, c)
                };
                assert!(
                    nothing(&out),
                    "transport packet {crossed} was acted on under another peer's path"
                );
                let pair_key = if from_a {
                    x.pair.b.pair_keys(&a)
                } else {
                    x.pair.a.pair_keys(&b)
                };
                assert!(
                    pair_key.is_none_or(|k| k.current.is_none()),
                    "no pair key was agreed by it"
                );
            }
            // Under the sender's own path the very same packet is taken: its counter
            // was not used up by the drop.
            let out = if from_a {
                x.give_b(&bytes, a)
            } else {
                x.give_a(&bytes, b)
            };
            assert!(!nothing(&out) || bytes[0] != 0x06, "the packet was lost");
            if from_a {
                Pair::<Counting>::keep(out, &mut x.pair.b_out, &mut x.pair.b_got);
            } else {
                Pair::<Counting>::keep(out, &mut x.pair.a_out, &mut x.pair.a_got);
            }
        }
    }
    assert_eq!(
        x.pair.a.counters().relay_wrong_principal + x.pair.b.counters().relay_wrong_principal,
        2
    );
    // First contact runs to its end on the right paths; then an IP packet.
    x.settle();
    assert!(matches!(
        x.pair.b.session(&a, Slot::Current),
        Some((_, Kind::Normal))
    ));
    let (ka, kb) = (
        x.pair.a.pair_keys(&b).expect("known"),
        x.pair.b.pair_keys(&a).expect("known"),
    );
    assert!(
        ka.current.is_some() && ka.current == kb.current,
        "the pair key was agreed"
    );
    let mut packet = vec![0u8; 32];
    packet[0] = 0x45;
    let ip = IpOut {
        class: Class::Ip,
        lane: 1,
        packet: &packet,
    };
    let mut out = Output::default();
    x.pair
        .a
        .send_ip(&P, &b, &ip, 10, &mut x.pair.a_entropy, &mut out)
        .expect("sent");
    let sealed = out.send.remove(0).bytes;
    let before = x.pair.b.counters().relay_wrong_principal;
    let out = x.give_b(&sealed, c);
    assert!(
        nothing(&out),
        "an IP packet was delivered from another peer's path"
    );
    assert_eq!(x.pair.b.counters().relay_wrong_principal, before + 1);
    let out = x.give_b(&sealed, a);
    assert_eq!(out.ip.len(), 1, "and on A's own path it is delivered");
    assert_eq!(&out.ip[0].packet[..], &packet[..]);
}

/// The join rows of the reference's record of relay §4 peer step 4 (`relay-step4`): the
/// join vector's flow (V3), with its INIT and then its CONF given to the hub as the
/// inner packet of an envelope. An invite is never the peer a path set names, so both
/// are dropped and counted whatever peer K5P is told, the invite's own principal
/// included; nothing is answered, no session is made and the invite is not bound. The
/// same bytes given directly are then answered as the join vector says, byte for byte.
#[test]
fn relay_step4_a_join_on_a_relayed_path_is_dropped_at_the_hub() {
    let record = vector("relay-step4");
    let init_row = record.get("INIT").get("a join's INIT, relayed");
    let conf_row = record.get("CONF").get("a join's CONF, relayed");
    for row in [init_row, conf_row] {
        assert!(
            row.get("verdict")
                .text()
                .starts_with("dropped at relay 4/4")
        );
    }
    assert_eq!(init_row.get("answered").text(), "nothing");
    assert!(matches!(
        init_row.get("a principal budget charged"),
        Json::Bool(false)
    ));
    assert_eq!(conf_row.get("sessions made").number(), 0);
    assert!(matches!(conf_row.get("invite bound"), Json::Bool(false)));

    let file = vector("v03-v14-join");
    for (n, suite) in [(1u8, Suite::AesGcm), (2, Suite::ChaChaPoly)] {
        let v = file.get(&format!("suite {n}"));
        let code = normalize_code(v.get("join code").text()).expect("a code");
        let id = invite_id(&P, &NETWORK, &code);
        let psk = join_psk(&P, &NETWORK, &code, &id).expect("ok");
        let (wj, wh, wc) = (who(true), who(false), who_c());
        let mut entropy = V1Inputs::default();
        let mut hub = machine_of(&wh, true, suite, &mut entropy);
        hub.set_member(member(&wc), KeyStore::default());
        let principal = hub.add_invite(id, Zeroizing::new(*psk));
        let mut joiner = machine_of(&wj, false, suite, &mut entropy);
        joiner.join_held(P.dh_public(&wh.secret), id, Zeroizing::new(*psk));
        let made = (hub.peers(), hub.indexes());

        let mut out = Output::default();
        joiner
            .connect(&P, &principal, 0, &mut entropy, &mut out)
            .expect("the joiner starts");
        let init = out.send.remove(0).bytes;
        same("INIT", &init, v.get("INIT").get("bytes"));
        // The INIT, relayed: under a path naming C, and under one "naming" the invite.
        let mut wrong = 0;
        for named in [wc.peer_id, principal] {
            let got =
                hub.relayed_datagram_in(&P, &init, relayed_name(0xA1), &named, 0, &mut entropy);
            wrong += 1;
            assert!(nothing(&got), "suite {n}: a relayed join INIT was answered");
            assert_eq!(hub.counters().relay_wrong_principal, wrong);
            assert_eq!((hub.peers(), hub.indexes()), made);
        }
        // Directly: answered as the vector says, so nothing of the invite was used up.
        let resp = hub.datagram_in(&P, &init, source(), 0, &mut entropy);
        same("RESP", &resp.send[0].bytes, v.get("RESP").get("bytes"));
        let conf = joiner.datagram_in(&P, &resp.send[0].bytes, source(), 0, &mut entropy);
        same("CONF", &conf.send[0].bytes, v.get("CONF"));
        // The CONF, relayed.
        for named in [wc.peer_id, principal] {
            let got = hub.relayed_datagram_in(
                &P,
                &conf.send[0].bytes,
                relayed_name(0xA1),
                &named,
                0,
                &mut entropy,
            );
            wrong += 1;
            assert!(nothing(&got), "suite {n}: a relayed join CONF got an ACK");
            assert_eq!(hub.counters().relay_wrong_principal, wrong);
            assert_eq!(hub.invite_bound_to(&id), None, "the invite is not bound");
            assert!(
                Slot::ALL
                    .iter()
                    .all(|slot| hub.session(&principal, *slot).is_none()),
                "no session was made"
            );
        }
        // Directly: the ACK of the vector, and the invite bound.
        let ack = hub.datagram_in(&P, &conf.send[0].bytes, source(), 0, &mut entropy);
        same("ACK", &ack.send[0].bytes, v.get("ACK"));
        assert!(hub.invite_bound_to(&id).is_some());
        assert_eq!(hub.counters().relay_wrong_principal, wrong);
    }
}

/// What A sends when it is asked what is due at `now`, by type.
fn due_types(pair: &mut Pair<Counting>, now: u64) -> Vec<u8> {
    let out = pair.a.tick(&P, now, &mut pair.a_entropy);
    let types = out.send.iter().map(|d| d.bytes[0]).collect();
    Pair::<Counting>::keep(out, &mut pair.a_out, &mut pair.a_got);
    types
}

/// B's process starts again: the same identity, no session, and a new `rk` (the
/// entropy's next values).
fn restart_b(pair: &mut Pair<Counting>, hub: bool) {
    pair.b = endpoint(&who(false), hub, &mut pair.b_entropy);
    pair.b.set_member(member(&who(true)), KeyStore::default());
    pair.b_out.clear();
}

/// N58 (a) (§4.6, §9.1, draft 48), through two endpoints, with a member and with a hub
/// in the responder's place: a normal session on a path marked small, a cookie 30 s old,
/// and the responder restarts. The initiator's next packet is unanswered; 15 s later
/// (`DEAD_AFTER`) it forgets the cookie and sends a cookie request and no fragment; the
/// new process answers, the INIT goes as fragments under the NEW cookie, and a session
/// comes of it. (Before draft 48 the fragments went under the old process's cookie, were
/// dropped without an answer, and the initiator went on until the cookie was 120 s old.)
#[test]
fn n58_a_a_dead_session_on_a_small_path_begins_with_a_cookie_request() {
    for hub in [false, true] {
        let mut pair: Pair<Counting> = Pair::new(hub);
        assert!(pair.a.set_small_path(&pair.b_id, &NO_TARGET, true, 0));
        pair.a_connects(0);
        pair.settle(0);
        let before = pair
            .a
            .session(&pair.b_id, Slot::Current)
            .expect("a normal session");
        restart_b(&mut pair, hub);
        // 30 s on: a packet that nothing answers.
        pair.a_sends_control(0x10, b"head", 30_000)
            .expect("sent on the session");
        pair.a_out.clear();
        assert!(
            due_types(&mut pair, 44_999).is_empty(),
            "hub {hub}: nothing before 45 s"
        );
        assert_eq!(
            due_types(&mut pair, 45_000),
            [0x07],
            "hub {hub}: a cookie request and no fragment"
        );
        // The new process answers; the fragments follow, and the handshake runs.
        let mut seen = Vec::new();
        let mut rounds = 0;
        while !pair.a_out.is_empty() || !pair.b_out.is_empty() {
            if !pair.a_out.is_empty() {
                seen.push((true, pair.a_to_b(45_000)[0]));
            }
            if !pair.b_out.is_empty() {
                seen.push((false, pair.b_to_a(45_000)[0]));
            }
            rounds += 1;
            assert!(rounds < 1_000, "the two endpoints never stop talking");
        }
        assert_eq!(
            seen[..4],
            [(true, 0x07), (false, 0x03), (true, 0x05), (true, 0x05)],
            "hub {hub}: the request, its reply, the INIT as two fragments"
        );
        assert!(
            Slot::ALL
                .iter()
                .any(|slot| pair.b.session(&pair.a_id, *slot).is_some()),
            "hub {hub}: the new process holds a session with A"
        );
        let after: Vec<(u32, Kind)> = Slot::ALL
            .iter()
            .filter_map(|slot| pair.a.session(&pair.b_id, *slot))
            .collect();
        assert!(
            after.iter().any(|s| *s != before),
            "hub {hub}: A has a session it did not have: {after:?}"
        );
    }
}

/// The same on a path NOT marked small (draft 48: "on a path marked small or not"): the
/// handshake `DEAD_AFTER` starts is a whole INIT with no `mac2`.
#[test]
fn a_dead_session_forgets_the_cookie_on_a_path_that_is_not_small_too() {
    let mut pair: Pair<Counting> = Pair::new(false);
    // The session is made on a small path, so A holds a cookie; then the path is found
    // to carry 1400 bytes and the mark is cleared.
    pair.a.set_small_path(&pair.b_id, &NO_TARGET, true, 0);
    pair.a_connects(0);
    pair.settle(0);
    pair.a.set_small_path(&pair.b_id, &NO_TARGET, false, 1_000);
    restart_b(&mut pair, false);
    pair.a_sends_control(0x10, b"head", 30_000)
        .expect("sent on the session");
    pair.a_out.clear();
    assert_eq!(due_types(&mut pair, 45_000), [0x01]);
    let init = pair.a_out.pop_front().expect("the INIT");
    assert_eq!(init.len(), 1400);
    assert_eq!(
        init[1400 - 16..],
        [0u8; 16],
        "no mac2: the cookie was forgotten"
    );
}

/// A direct address of B's, as a handshake target (IPv4-mapped).
const DIRECT: Source = Source {
    addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 7],
    port: 51820,
};

/// A relayed path's name (`k5p-relay-v1.md` §5: `0xFF`, then hashes; port 0), as a
/// handshake target.
const RELAYED: Source = Source {
    addr: [
        0xFF, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x22,
    ],
    port: 0,
};

/// A pair whose first session A made with its handshakes going to `to`, marked small
/// there: A holds `to`'s cookie and its mark.
fn made_at(to: &Source) -> Pair<Counting> {
    let mut pair: Pair<Counting> = Pair::new(false);
    assert_eq!(pair.a.handshake_target(&pair.b_id), Some(NO_TARGET));
    assert!(pair.a.handshake_target_changed(&pair.b_id, to));
    assert_eq!(pair.a.handshake_target(&pair.b_id), Some(*to));
    assert!(pair.a.set_small_path(&pair.b_id, to, true, 0));
    pair.a_connects(0);
    pair.settle(0);
    pair
}

/// What a handshake A starts by hand at `now` sends: each datagram's type and length.
fn by_hand(pair: &mut Pair<Counting>, now: u64) -> Vec<(u8, usize)> {
    let mut out = Output::default();
    pair.a
        .connect_by_hand(&P, &pair.b_id, now, &mut pair.a_entropy, &mut out)
        .expect("starts");
    let sent = out
        .send
        .iter()
        .map(|d| (d.bytes[0], d.bytes.len()))
        .collect();
    Pair::<Counting>::keep(out, &mut pair.a_out, &mut pair.a_got);
    sent
}

/// The handshake target of a peer changes (§4.6 and §4.8 keep a cookie and the mark "for
/// a responder address"; relay §5: each relayed path has its own). A direct path marked
/// small, with a cookie; the path rules move the handshake to a relayed path's name:
/// neither the direct address's cookie nor its mark is used there, and neither is
/// forgotten. When the target moves back, the next handshake goes as fragments under
/// the direct address's cookie, with no cookie request.
#[test]
fn a_new_handshake_target_keeps_each_addresss_cookie_and_mark() {
    let mut pair = made_at(&DIRECT);
    assert!(
        !pair.a.handshake_target_changed(&[0xEE; 16], &RELAYED),
        "an unknown peer"
    );
    assert_eq!(pair.a.handshake_target(&[0xEE; 16]), None);
    // Without a move: a handshake by hand goes as fragments under the cookie held.
    assert_eq!(by_hand(&mut pair, 10_000), [(0x05, 728), (0x05, 728)]);
    // The same pair again, and this time the target moves to the relayed name.
    let mut pair = made_at(&DIRECT);
    assert!(pair.a.handshake_target_changed(&pair.b_id, &RELAYED));
    assert_eq!(
        by_hand(&mut pair, 10_000),
        [(0x01, 1400)],
        "the relayed name has no mark: the whole INIT"
    );
    let init = pair.a_out.back().expect("the INIT");
    assert_eq!(init[1400 - 16..], [0u8; 16], "and no cookie: no mac2");
    // Once more, and the target moves there and back.
    let mut pair = made_at(&DIRECT);
    assert!(pair.a.handshake_target_changed(&pair.b_id, &RELAYED));
    assert!(pair.a.handshake_target_changed(&pair.b_id, &DIRECT));
    assert_eq!(
        by_hand(&mut pair, 10_000),
        [(0x05, 728), (0x05, 728)],
        "the direct address's cookie and mark kept: fragments, no cookie request"
    );
}

/// Direct, relayed, direct within 120 s, on a direct path that is not small: the second
/// INIT on the direct path carries `mac2` from the cookie it learned there (§4.6); the
/// INIT on the relayed name between them carries none.
#[test]
fn direct_relayed_direct_the_second_direct_init_carries_mac2() {
    let mut pair = made_at(&DIRECT);
    // The direct path is found to carry 1400 bytes: its mark is cleared, its cookie kept.
    assert!(pair.a.set_small_path(&pair.b_id, &DIRECT, false, 1_000));
    assert!(pair.a.handshake_target_changed(&pair.b_id, &RELAYED));
    assert_eq!(by_hand(&mut pair, 10_000), [(0x01, 1400)]);
    let init = pair.a_out.back().expect("the INIT").clone();
    assert_eq!(init[1400 - 16..], [0u8; 16], "no mac2 on the relayed name");
    pair.settle(10_000);
    assert!(pair.a.handshake_target_changed(&pair.b_id, &DIRECT));
    assert_eq!(by_hand(&mut pair, 20_000), [(0x01, 1400)]);
    let init = pair.a_out.back().expect("the INIT");
    assert_ne!(
        init[1400 - 16..],
        [0u8; 16],
        "mac2 from the direct address's cookie, received at 0 s"
    );
}

/// A mark set for a relayed path's name marks that name only: the INIT to the direct
/// address A's handshakes go to goes whole.
#[test]
fn a_mark_on_a_relayed_name_leaves_the_direct_init_whole() {
    let mut pair: Pair<Counting> = Pair::new(false);
    assert!(pair.a.handshake_target_changed(&pair.b_id, &DIRECT));
    assert!(pair.a.set_small_path(&pair.b_id, &RELAYED, true, 0));
    pair.a_connects(0);
    assert_eq!(
        pair.a_out
            .iter()
            .map(|d| (d[0], d.len()))
            .collect::<Vec<_>>(),
        [(0x01, 1400)],
        "the whole INIT, not a cookie request"
    );
}

/// §4.6's `DEAD_AFTER` rule with two addresses, through two endpoints: A learned a
/// cookie under a relayed name (a small path), then its handshakes moved to a direct
/// address. B restarts; when `DEAD_AFTER` fires, every cookie A holds for B's addresses
/// is forgotten, the relayed name's too: back on that name, A's next handshake begins
/// with a cookie request, not fragments under the old process's cookie.
#[test]
fn dead_after_forgets_the_cookie_of_every_address() {
    let mut pair = made_at(&RELAYED);
    assert!(pair.a.handshake_target_changed(&pair.b_id, &DIRECT));
    assert!(pair.a.set_small_path(&pair.b_id, &DIRECT, true, 0));
    restart_b(&mut pair, false);
    pair.a_sends_control(0x10, b"head", 30_000)
        .expect("sent on the session");
    pair.a_out.clear();
    assert_eq!(
        due_types(&mut pair, 45_000),
        [0x07],
        "DEAD_AFTER: a cookie request to the direct address"
    );
    pair.settle(45_000);
    assert!(pair.a.handshake_target_changed(&pair.b_id, &RELAYED));
    assert_eq!(
        by_hand(&mut pair, 46_000),
        [(0x07, 64)],
        "the relayed name's cookie was forgotten too: a cookie request"
    );
}

/// The `after_gap` of every session A saw become Established since the last look, with
/// its kind.
fn gaps_at_a(pair: &mut Pair<Counting>) -> Vec<(Kind, bool)> {
    let events = std::mem::take(&mut pair.a_got.events);
    events
        .iter()
        .filter_map(|e| match e {
            Event::Established {
                kind, after_gap, ..
            } => Some((*kind, *after_gap)),
            _ => None,
        })
        .collect()
}

/// `Event::Established` says whether the session came up after a gap (relay §3
/// re-opens its path sets at once then, and not at a rekey). First contact: both of its
/// sessions come up with no normal session alive. A rekey of a session with a hub: the
/// session being replaced is alive, so no gap. A hub that restarted: the old session was
/// declared dead before the new one came up, and a dead one does not count (§8.4).
#[test]
fn established_says_whether_the_session_came_up_after_a_gap() {
    for hub in [true, false] {
        let mut pair: Pair<Counting> = Pair::new(hub);
        pair.a_connects(0);
        pair.settle(0);
        assert_eq!(
            gaps_at_a(&mut pair),
            [(Kind::Restricted, true), (Kind::Normal, true)],
            "hub {hub}: first contact"
        );
    }
    // A rekey: A renews its session with the hub at REKEY_AFTER, and both are alive.
    let mut pair = connected(true);
    gaps_at_a(&mut pair);
    pair.b_got.events.clear();
    pair.tick(120_000);
    pair.settle(120_000);
    assert_eq!(gaps_at_a(&mut pair), [(Kind::Normal, false)], "a rekey");
    let at_b: Vec<bool> = pair
        .b_got
        .events
        .iter()
        .filter_map(|e| match e {
            Event::Established { after_gap, .. } => Some(*after_gap),
            _ => None,
        })
        .collect();
    assert_eq!(at_b, [false], "a rekey, at the hub");
    // The hub restarts. A's next packet goes unanswered; 15 s later the session is dead
    // and A handshakes; every session that then comes up does so after a gap.
    let mut pair = connected(true);
    gaps_at_a(&mut pair);
    restart_b(&mut pair, true);
    pair.a_sends_control(0x10, b"head", 30_000)
        .expect("sent on the session");
    pair.a_out.clear();
    pair.tick(45_000);
    pair.settle(45_000);
    let after = gaps_at_a(&mut pair);
    assert!(!after.is_empty(), "a session came of it");
    assert!(
        after.iter().all(|(_, gap)| *gap),
        "after a hub's restart: {after:?}"
    );
    assert!(
        after.iter().any(|(kind, _)| *kind == Kind::Normal),
        "a normal session among them: {after:?}"
    );
    // A restart noticed BEFORE the old session is dead (a handshake by hand 5 s after the
    // unanswered packet): the old session still counts, so no gap is said. That is the
    // rule's limit, not a fault: a session is dead only when DEAD_AFTER has fired.
    let mut pair = connected(true);
    gaps_at_a(&mut pair);
    restart_b(&mut pair, true);
    pair.a_sends_control(0x10, b"head", 30_000)
        .expect("sent on the session");
    pair.a_out.clear();
    let mut out = Output::default();
    pair.a
        .connect_by_hand(&P, &pair.b_id, 35_000, &mut pair.a_entropy, &mut out)
        .expect("starts");
    Pair::<Counting>::keep(out, &mut pair.a_out, &mut pair.a_got);
    pair.settle(35_000);
    let early = gaps_at_a(&mut pair);
    assert!(
        early.iter().all(|(_, gap)| !*gap) && !early.is_empty(),
        "before DEAD_AFTER the old session still counts: {early:?}"
    );
}

/// Control §8.1's rows `0x28` to `0x2C`: `INVITE_RESULT`, `INVITE_SIGN`,
/// `INVITE_SIGNED` and `INVITE_END` are "R/C no"; `HELD_END` is "R/C yes; and from a hub
/// to a suspended member at its door (§7)". None is a join session's frame.
const INVITE_FRAMES: [u8; 4] = [0x28, 0x29, 0x2A, 0x2C];
const HELD_END: u8 = 0x2B;
const ROWS_0X28_TO_0X2C: [u8; 5] = [0x28, 0x29, 0x2A, 0x2B, 0x2C];

/// The `ctype`s handed to the layer above, in order.
fn delivered(got: &Output) -> Vec<u8> {
    got.control.iter().map(|c| c.ctype).collect()
}

#[test]
fn rows_0x28_to_0x2c_cross_a_normal_session_both_ways_with_a_member_and_with_a_hub() {
    for b_is_hub in [false, true] {
        let mut pair = connected(b_is_hub);
        assert!(matches!(
            pair.a.session(&pair.b_id, Slot::Current),
            Some((_, Kind::Normal))
        ));
        pair.a_got.control.clear();
        pair.b_got.control.clear();
        for ctype in ROWS_0X28_TO_0X2C {
            pair.a_sends_control(ctype, &[ctype; 9], 1)
                .unwrap_or_else(|e| panic!("{ctype:#04x} from A: {e:?}"));
        }
        pair.settle(1);
        for ctype in ROWS_0X28_TO_0X2C {
            pair.b_sends_control(ctype, &[ctype; 11], 2)
                .unwrap_or_else(|e| panic!("{ctype:#04x} from B: {e:?}"));
        }
        pair.settle(2);
        assert_eq!(delivered(&pair.b_got), ROWS_0X28_TO_0X2C, "hub: {b_is_hub}");
        assert_eq!(delivered(&pair.a_got), ROWS_0X28_TO_0X2C, "hub: {b_is_hub}");
        for c in &pair.b_got.control {
            assert_eq!((c.peer, &c.body[..]), (pair.a_id, &[c.ctype; 9][..]));
        }
        for c in &pair.a_got.control {
            assert_eq!((c.peer, &c.body[..]), (pair.b_id, &[c.ctype; 11][..]));
        }
        assert_eq!(pair.a.counters().ctype_refused, 0);
        assert_eq!(pair.b.counters().ctype_refused, 0);
    }
}

#[test]
fn on_a_restricted_session_held_end_crosses_and_the_invite_frames_are_refused() {
    let mut pair = restricted_pair(false);
    pair.a_sends_control(HELD_END, b"held end", 1)
        .expect("R/C yes");
    pair.b_sends_control(HELD_END, b"held end", 1)
        .expect("R/C yes");
    pair.settle(1);
    assert_eq!(delivered(&pair.a_got), [HELD_END]);
    assert_eq!(delivered(&pair.b_got), [HELD_END]);
    for ctype in INVITE_FRAMES {
        assert_eq!(
            pair.a_sends_control(ctype, b"invite", 2),
            Err(Refused::NotAllowed),
            "{ctype:#04x}"
        );
        assert_eq!(
            pair.b_sends_control(ctype, b"invite", 2),
            Err(Refused::NotAllowed),
            "{ctype:#04x}"
        );
    }
    assert!(pair.a_out.is_empty() && pair.b_out.is_empty());
    assert_eq!(pair.a.counters().ctype_refused, 0);
    assert_eq!(pair.b.counters().ctype_refused, 0);
}

#[test]
fn on_a_control_only_session_held_end_crosses_and_the_invite_frames_are_refused_at_the_receiver() {
    let mut pair = connected(false);
    // B learns that A's lease is out; A doesn't know and still treats the session as
    // normal, so its own table lets all five out.
    let mut a_at_b = member(&who(true));
    a_at_b.lease_out = true;
    pair.b.set_member(a_at_b, KeyStore::default());
    pair.a_got.control.clear();
    pair.b_got.control.clear();
    let before = pair.b.counters().ctype_refused;
    for ctype in ROWS_0X28_TO_0X2C {
        pair.a_sends_control(ctype, b"five", 1)
            .unwrap_or_else(|e| panic!("{ctype:#04x}: A's table allows it: {e:?}"));
    }
    pair.settle(1);
    assert_eq!(
        delivered(&pair.b_got),
        [HELD_END],
        "HELD_END only, never an invite frame"
    );
    assert_eq!(
        pair.b.counters().ctype_refused,
        before + 4,
        "the four invite frames, dropped and counted"
    );
    // B itself sends HELD_END on it and none of the four.
    pair.b_sends_control(HELD_END, b"held end", 2)
        .expect("R/C yes");
    for ctype in INVITE_FRAMES {
        assert_eq!(
            pair.b_sends_control(ctype, b"invite", 2),
            Err(Refused::NotAllowed),
            "{ctype:#04x}"
        );
    }
    pair.settle(2);
    assert_eq!(delivered(&pair.a_got), [HELD_END]);
}

#[test]
fn at_the_suspended_members_door_the_hub_sends_held_end_and_takes_none_of_the_five() {
    // B is a hub and holds a notice against A; A doesn't know. A's side is a plain
    // restricted session, so A's own table lets a HELD_END out: the hub drops it.
    let mut pair: Pair<Counting> = Pair::new(true);
    let mut a_at_b = member(&who(true));
    a_at_b.suspended = true;
    pair.b.set_member(a_at_b, KeyStore::default());
    pair.a_connects(0);
    pair.settle(0);
    pair.a_got.control.clear();
    pair.b_got.control.clear();
    let (a_before, b_before) = (
        pair.a.counters().ctype_refused,
        pair.b.counters().ctype_refused,
    );
    pair.b_sends_control(HELD_END, b"held end", 1)
        .expect("the hub sends it at the door");
    for ctype in INVITE_FRAMES {
        assert_eq!(
            pair.b_sends_control(ctype, b"invite", 1),
            Err(Refused::NotAllowed),
            "{ctype:#04x}"
        );
    }
    pair.settle(1);
    assert_eq!(delivered(&pair.a_got), [HELD_END]);
    assert_eq!(pair.a.counters().ctype_refused, a_before);
    pair.a_sends_control(HELD_END, b"held end", 2)
        .expect("A's restricted table allows it");
    pair.settle(2);
    assert!(
        pair.b_got.control.is_empty(),
        "never handed to the hub's layer above"
    );
    assert_eq!(pair.b.counters().ctype_refused, b_before + 1);

    // A knows it is suspended: its session with the hub is the door at its own end too.
    let mut pair: Pair<Counting> = Pair::new(true);
    let mut a_at_b = member(&who(true));
    a_at_b.suspended = true;
    pair.b.set_member(a_at_b, KeyStore::default());
    pair.a.set_suspended(true);
    pair.a_connects(0);
    pair.settle(0);
    pair.a_got.control.clear();
    for ctype in ROWS_0X28_TO_0X2C {
        assert_eq!(
            pair.a_sends_control(ctype, b"member", 1),
            Err(Refused::NotAllowed),
            "{ctype:#04x}: a suspended member sends none of the five"
        );
    }
    let a_before = pair.a.counters().ctype_refused;
    pair.b_sends_control(HELD_END, b"held end", 1)
        .expect("the hub sends it at the door");
    pair.settle(1);
    assert_eq!(delivered(&pair.a_got), [HELD_END]);
    assert_eq!(pair.a.counters().ctype_refused, a_before);
}

// ---------------------------------------------------------------------------
// K5P drafts 64 and 65: a replaced join session, no join handshake after J_DONE, and
// an index in use drawn again (rows N65, N66 and N67), at two real endpoints.
// ---------------------------------------------------------------------------

/// `Counting`, but with the indexes a test names: the next INIT's, the next RESP's, and
/// those given when an index is asked for again (draft 65). A draw nobody named is
/// `Counting`'s; an index asked for again with none named fails the test.
#[derive(Default)]
struct Chosen {
    inner: Counting,
    init: VecDeque<u32>,
    resp: VecDeque<u32>,
    again: VecDeque<u32>,
    asked_again: u32,
}

impl Entropy for Chosen {
    fn init(&mut self) -> InitRandom {
        let mut random = self.inner.init();
        if let Some(index) = self.init.pop_front() {
            random.sender_index = index;
        }
        random
    }

    fn responder(&mut self) -> ResponderRandom {
        let mut random = self.inner.responder();
        if let Some(index) = self.resp.pop_front() {
            random.resp.sender_index = index;
        }
        random
    }

    fn exchange(&mut self) -> ExchangeRandom {
        self.inner.exchange()
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        self.inner.rotation()
    }

    fn jitter(&mut self) -> u8 {
        0
    }

    fn index(&mut self) -> u32 {
        self.asked_again += 1;
        self.again
            .pop_front()
            .expect("an index was asked for again and the test named none")
    }
}

const J_HELLO: u8 = 0x20;
const J_NONCE: u8 = 0x21;
const J_DONE: u8 = 0x23;
const GET_ENTRIES: u8 = 0x11;

/// A joiner and a hub with a live invite, each with its own entropy.
struct Joining {
    joiner: Endpoint<OpenGate>,
    hub: Endpoint<OpenGate>,
    principal: [u8; 16],
    je: Chosen,
    he: Chosen,
}

impl Joining {
    fn new(suite: Suite) -> Self {
        let v = vector("v03-v14-join");
        let code = normalize_code(v.get("suite 1").get("join code").text()).expect("a code");
        let id = invite_id(&P, &NETWORK, &code);
        let psk = join_psk(&P, &NETWORK, &code, &id).expect("ok");
        let (wj, wh) = (who(true), who(false));
        let (mut je, mut he) = (Chosen::default(), Chosen::default());
        let mut hub = machine_of(&wh, true, suite, &mut he);
        let principal = hub.add_invite(id, Zeroizing::new(*psk));
        let mut joiner = machine_of(&wj, false, suite, &mut je);
        joiner.join_held(P.dh_public(&wh.secret), id, Zeroizing::new(*psk));
        Joining {
            joiner,
            hub,
            principal,
            je,
            he,
        }
    }

    /// The joiner's INIT `init` through to both ends Established, at `now`. Returns
    /// what the hub sent before the CONF reached it, by `before_conf`.
    fn finish(
        &mut self,
        init: &[u8],
        now: u64,
        before_conf: impl FnOnce(&mut Self) -> Vec<Datagram>,
    ) -> Vec<Datagram> {
        let resp = self.hub.datagram_in(&P, init, source(), now, &mut self.he);
        assert_eq!(resp.send.len(), 1, "a RESP");
        let conf = self
            .joiner
            .datagram_in(&P, &resp.send[0].bytes, source(), now, &mut self.je);
        assert_eq!(conf.send[0].bytes[0], 0x04, "a CONF");
        let held = before_conf(self);
        let ack = self
            .hub
            .datagram_in(&P, &conf.send[0].bytes, source(), now, &mut self.he);
        assert_eq!(ack.send.len(), 1, "an ACK");
        self.joiner
            .datagram_in(&P, &ack.send[0].bytes, source(), now, &mut self.je);
        held
    }

    /// The first join session, at 0.
    fn first(&mut self) {
        let mut out = Output::default();
        self.joiner
            .connect(&P, &self.principal, 0, &mut self.je, &mut out)
            .expect("the joiner starts");
        let init = out.send[0].bytes.clone();
        self.finish(&init, 0, |_| Vec::new());
    }

    fn joiner_sends(&mut self, ctype: u8, now: u64) -> (Result<(), Refused>, Vec<Datagram>) {
        let mut out = Output::default();
        let r = self.joiner.send_control(
            &P,
            &self.principal,
            &ControlOut {
                ctype,
                body: b"join",
            },
            now,
            &mut self.je,
            &mut out,
        );
        (r, out.send)
    }

    fn hub_sends(&mut self, ctype: u8, now: u64) -> (Result<(), Refused>, Vec<Datagram>) {
        let mut out = Output::default();
        let r = self.hub.send_control(
            &P,
            &self.principal,
            &ControlOut {
                ctype,
                body: b"join",
            },
            now,
            &mut self.he,
            &mut out,
        );
        (r, out.send)
    }

    /// The joiner's rekey at `now`: a frame of `ctype`, the INIT it brings, and the
    /// handshake to its end. Returns what `before_conf` had the hub send.
    fn rekey(
        &mut self,
        ctype: u8,
        now: u64,
        before_conf: impl FnOnce(&mut Self) -> Vec<Datagram>,
    ) -> Vec<Datagram> {
        let (r, sent) = self.joiner_sends(ctype, now);
        r.expect("the frame is sent");
        assert_eq!(
            types(&sent),
            [0x06, 0x01],
            "a frame, and an INIT at REKEY_AFTER"
        );
        let got = self
            .hub
            .datagram_in(&P, &sent[0].bytes, source(), now, &mut self.he);
        assert_eq!(got.control.len(), 1, "the frame is delivered at the hub");
        self.finish(&sent[1].bytes, now, before_conf)
    }

    fn joiner_slot(&self, slot: Slot) -> Option<(u32, Kind)> {
        self.joiner.session(&self.principal, slot)
    }

    fn hub_slot(&self, slot: Slot) -> Option<(u32, Kind)> {
        self.hub.session(&self.principal, slot)
    }
}

fn types(sent: &[Datagram]) -> Vec<u8> {
    sent.iter().map(|d| d.bytes[0]).collect()
}

fn index_of(message: &[u8]) -> u32 {
    u32::from_le_bytes(message[4..8].try_into().expect("four bytes"))
}

/// N65's rules (§4.9 and §5; drafts 64, 67 and 68), **stepped, at instants of this test's
/// own: not the row as draft 90 has it.** The joiner is never asked what is due at
/// 120 s here, so it does not renew there as it would on the clock; its `J_HELLO` at
/// 121 s starts the rekey. The row itself, on the clock and on the reference's record,
/// is `n65_on_the_references_record_a_replaced_join_session` in `tests/clocked.rs`. The
/// joiner's rekey at 121 s makes a second join session; the first is PREVIOUS at each end
/// from 121 s, not erased. Two frames the hub sealed on the first before the CONF reached
/// it arrive at the joiner at 126 and 130 s (what "the hub sends on the first session"
/// is in practice: frames in flight across the handshake). They are accepted; the joiner
/// sends the empty packet it owes there at 136 s and starts no handshake for it, and
/// erases the session at 140 s. The hub's end went at 131 s (nothing authenticated on
/// it there after 121 s), so that empty packet finds no session at the hub and is
/// dropped and counted. The hub's next frame goes on the second; the hub starts no
/// handshake.
#[test]
fn n65_a_replaced_join_session_is_previous_answered_and_never_renewed() {
    for suite in [Suite::AesGcm, Suite::ChaChaPoly] {
        let what = format!("{suite:?}");
        let mut j = Joining::new(suite);
        j.first();
        let (j1, h1) = (
            j.joiner_slot(Slot::RestrictedMine).expect("a session").0,
            j.hub_slot(Slot::RestrictedTheirs).expect("a session").0,
        );
        let held = j.rekey(J_HELLO, 121_000, |j| {
            let (r, a) = j.hub_sends(J_NONCE, 121_000);
            r.expect("the hub's frame");
            let (r, b) = j.hub_sends(J_NONCE, 121_000);
            r.expect("the hub's second frame");
            assert_eq!(types(&a), [0x06], "the hub starts no handshake");
            assert_eq!(types(&b), [0x06]);
            vec![
                a.into_iter().next().expect("one"),
                b.into_iter().next().expect("one"),
            ]
        });
        assert_eq!(
            held[0].session,
            Some(h1),
            "{what}: sealed on the first session"
        );
        // Each end: the second session where the first was, the first previous.
        let (j2, h2) = (
            j.joiner_slot(Slot::RestrictedMine).expect("a session").0,
            j.hub_slot(Slot::RestrictedTheirs).expect("a session").0,
        );
        assert_ne!((j2, h2), (j1, h1), "{what}");
        assert_eq!(
            j.joiner_slot(Slot::Previous),
            Some((j1, Kind::Join)),
            "{what}"
        );
        assert_eq!(j.hub_slot(Slot::Previous), Some((h1, Kind::Join)), "{what}");
        // The frames in flight arrive on the first session at 126 and 130 s, each
        // machine asked what is due a millisecond before and at each instant.
        for (at, frame) in [(126_000, &held[0]), (130_000, &held[1])] {
            for end in [&mut j.joiner, &mut j.hub] {
                let due = end.tick(&P, at - 1, &mut Counting::default());
                assert!(due.send.is_empty(), "{what}: nothing is due before {at}");
            }
            let got = j
                .joiner
                .datagram_in(&P, &frame.bytes, source(), at, &mut j.je);
            assert_eq!(got.control.len(), 1, "{what}: delivered at {at}");
            assert_eq!(
                (got.control[0].session, got.control[0].ctype),
                (j1, J_NONCE)
            );
            assert!(
                got.send.is_empty(),
                "{what}: nothing is sent for it at {at}"
            );
        }
        // The hub's end of the first session: there at 130.999 s, gone at 131 s.
        j.hub.tick(&P, 130_999, &mut j.he);
        assert_eq!(j.hub_slot(Slot::Previous).map(|s| s.0), Some(h1), "{what}");
        let h = j.hub.tick(&P, 131_000, &mut j.he);
        assert_eq!(j.hub_slot(Slot::Previous), None, "{what}: gone at 131 s");
        assert!(
            !types(&h.send).contains(&0x01),
            "{what}: the hub starts no handshake"
        );
        // 136 s: the empty packet KEEPALIVE_AFTER owes on the first session, and no INIT,
        // though that session is 136 s old.
        let before = j.joiner.tick(&P, 135_999, &mut j.je);
        assert!(before.send.is_empty(), "{what}: nothing before it is owed");
        let owed = j.joiner.tick(&P, 136_000, &mut j.je);
        assert_eq!(types(&owed.send), [0x06], "{what}: one packet and no INIT");
        assert_eq!(
            owed.send[0].session,
            Some(j1),
            "{what}: on the first session"
        );
        // At the hub it finds no session: dropped and counted.
        let dropped = j.hub.counters().dropped;
        let got = j
            .hub
            .datagram_in(&P, &owed.send[0].bytes, source(), 136_000, &mut j.he);
        assert!(got.control.is_empty() && got.send.is_empty(), "{what}");
        assert_eq!(j.hub.counters().dropped, dropped + 1, "{what}: no session");
        // The joiner's end: 10 s after the frame of 130 s.
        j.joiner.tick(&P, 139_999, &mut j.je);
        assert_eq!(
            j.joiner_slot(Slot::Previous).map(|s| s.0),
            Some(j1),
            "{what}"
        );
        let at_140 = j.joiner.tick(&P, 140_000, &mut j.je);
        assert_eq!(j.joiner_slot(Slot::Previous), None, "{what}: gone at 140 s");
        assert!(!types(&at_140.send).contains(&0x01), "{what}");
        // The second session is where each end sends, and where it stays.
        let (r, sent) = j.hub_sends(J_NONCE, 150_000);
        r.expect("the hub's frame");
        assert_eq!(sent[0].session, Some(h2), "{what}: on the second session");
        assert_eq!(j.joiner_slot(Slot::RestrictedMine).map(|s| s.0), Some(j2));
        assert_eq!(j.hub_slot(Slot::RestrictedTheirs).map(|s| s.0), Some(h2));
    }
}

/// N68 (§5 `KEEP_PREVIOUS`, draft 68): a previous session's limit holds from its instant,
/// whatever has or has not run. Here the previous session is a joiner's first join
/// session, previous from 121 s (the rule is one for every kind), and each packet is one
/// the hub sealed on it before the handshake completed, given to the joiner BEFORE the
/// joiner is asked what is due. (a) One at 131 s: dropped and counted, nothing
/// delivered. (b) One at 130.999 s, then one at 140.998 s: both accepted. (c) One at
/// 130.999 s, then one at 140.999 s: the second is dropped, it came at the limit.
#[test]
fn n68_a_packet_at_a_previous_sessions_limit_is_dropped_with_no_timer_run() {
    for (run, instants, taken) in [
        ("(a)", vec![131_000u64], vec![false]),
        ("(b)", vec![130_999, 140_998], vec![true, true]),
        ("(c)", vec![130_999, 140_999], vec![true, false]),
    ] {
        let mut j = Joining::new(Suite::AesGcm);
        j.first();
        let held = j.rekey(J_HELLO, 121_000, |j| {
            let (_, a) = j.hub_sends(J_NONCE, 121_000);
            let (_, b) = j.hub_sends(J_NONCE, 121_000);
            vec![
                a.into_iter().next().expect("one"),
                b.into_iter().next().expect("one"),
            ]
        });
        for ((at, frame), accepted) in instants.iter().zip(&held).zip(&taken) {
            let dropped = j.joiner.counters().dropped;
            let got = j
                .joiner
                .datagram_in(&P, &frame.bytes, source(), *at, &mut j.je);
            assert_eq!(
                got.control.len(),
                usize::from(*accepted),
                "{run}: the packet at {at}"
            );
            assert_eq!(
                j.joiner.counters().dropped,
                dropped + u64::from(!*accepted),
                "{run}: at {at}, dropped and counted, or neither"
            );
        }
        // Asked what is due at the last instant: the session is gone exactly where the
        // last packet was refused.
        let last = *instants.last().expect("an instant");
        j.joiner.tick(&P, last, &mut j.je);
        assert_eq!(
            j.joiner_slot(Slot::Previous).is_some(),
            *taken.last().expect("one"),
            "{run}: the previous session after {last}"
        );
    }
}

/// N66 (a) (§4.9, draft 64): after a `J_DONE` is delivered the joiner starts no join
/// handshake. Its `GET_ENTRIES` go on the one session, past `REKEY_AFTER`, until that
/// session is erased at 180 s; then there is no session and still no handshake.
#[test]
fn n66_a_no_join_handshake_after_a_j_done_is_delivered() {
    for suite in [Suite::AesGcm, Suite::ChaChaPoly] {
        let what = format!("{suite:?}");
        let mut j = Joining::new(suite);
        j.first();
        let (r, sent) = j.hub_sends(J_DONE, 100_000);
        r.expect("J_DONE");
        let got = j
            .joiner
            .datagram_in(&P, &sent[0].bytes, source(), 100_000, &mut j.je);
        assert_eq!(got.control.len(), 1, "{what}: J_DONE is delivered");
        for at in (101_000..180_000).step_by(10_000) {
            let (r, sent) = j.joiner_sends(GET_ENTRIES, at);
            r.unwrap_or_else(|e| panic!("{what}: GET_ENTRIES at {at}: {e:?}"));
            assert_eq!(types(&sent), [0x06], "{what}: a frame and no INIT at {at}");
            let got = j
                .hub
                .datagram_in(&P, &sent[0].bytes, source(), at, &mut j.he);
            assert_eq!(got.control.len(), 1, "{what}: carried at {at}");
            assert_eq!(got.control[0].ctype, GET_ENTRIES);
        }
        let end = j.joiner.tick(&P, 180_000, &mut j.je);
        assert!(!types(&end.send).contains(&0x01), "{what}");
        assert_eq!(
            j.joiner_slot(Slot::RestrictedMine),
            None,
            "{what}: erased at 180 s"
        );
        let (r, sent) = j.joiner_sends(GET_ENTRIES, 181_000);
        assert_eq!(r, Err(Refused::NoSession), "{what}");
        assert!(sent.is_empty(), "{what}");
        let mut out = Output::default();
        let principal = j.principal;
        assert_eq!(
            j.joiner
                .connect(&P, &principal, 181_000, &mut j.je, &mut out),
            Err(Refused::NotAllowed),
            "{what}: asked to connect, it starts no join handshake"
        );
        assert!(out.send.is_empty(), "{what}");
        let later = j.joiner.tick(&P, 200_000, &mut j.je);
        assert!(later.send.is_empty(), "{what}: and none by itself");
    }
}

/// N66 (b)'s rules, **stepped, at instants of this test's own: not the row as draft 90
/// has it** (the joiner is never asked what is due at 120 s here; the row, on the clock
/// and on the reference's record, is
/// `n66_b_on_the_references_record_a_j_done_after_the_renewal` in `tests/clocked.rs`).
/// The joiner's rekey completes at 121 s, before the `J_DONE`. The hub's
/// `J_DONE` at 125 s goes on the second session, like every join frame, and that one
/// carries the catch-up; the joiner starts no handshake when the second session is 120 s
/// old. (The row's two frames ON THE FIRST session are not made here: nothing in this
/// crate sends a frame on a session it would not choose.)
#[test]
fn n66_b_a_j_done_after_a_rekey_goes_on_the_newer_session() {
    for suite in [Suite::AesGcm, Suite::ChaChaPoly] {
        let what = format!("{suite:?}");
        let mut j = Joining::new(suite);
        j.first();
        j.rekey(J_HELLO, 121_000, |_| Vec::new());
        let (j2, h2) = (
            j.joiner_slot(Slot::RestrictedMine).expect("a session").0,
            j.hub_slot(Slot::RestrictedTheirs).expect("a session").0,
        );
        let (r, sent) = j.hub_sends(J_DONE, 125_000);
        r.expect("J_DONE");
        assert_eq!(sent[0].session, Some(h2), "{what}: on the second session");
        let got = j
            .joiner
            .datagram_in(&P, &sent[0].bytes, source(), 125_000, &mut j.je);
        assert_eq!((got.control[0].session, got.control[0].ctype), (j2, J_DONE));
        let (r, sent) = j.joiner_sends(GET_ENTRIES, 126_000);
        r.expect("GET_ENTRIES after J_DONE");
        assert_eq!(sent[0].session, Some(j2), "{what}");
        let got = j
            .hub
            .datagram_in(&P, &sent[0].bytes, source(), 126_000, &mut j.he);
        assert_eq!(got.control[0].ctype, GET_ENTRIES, "{what}: carried");
        // 242 s: the second session is 121 s old and the joiner sends on it.
        j.joiner.tick(&P, 241_000, &mut j.je);
        let (r, sent) = j.joiner_sends(GET_ENTRIES, 242_000);
        r.expect("GET_ENTRIES on a session past REKEY_AFTER");
        assert_eq!(types(&sent), [0x06], "{what}: a frame and no INIT");
    }
}

/// What `e` is told of the other machine of the pair: its lease out or in.
fn lease(e: &mut Endpoint<OpenGate>, of_a: bool, out: bool) {
    let mut m = member(&who(of_a));
    m.lease_out = out;
    e.set_member(m, KeyStore::default());
}

fn sends_ip(e: &mut Endpoint<OpenGate>, to: &[u8; 16], entropy: &mut Counting, now: u64) -> Output {
    let packet = [0x45u8; 32];
    let mut out = Output::default();
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    e.send_ip(&P, to, &ip, now, entropy, &mut out)
        .expect("an IP packet is sent");
    out
}

/// A and B hold a pair key and no session, at `t0`: the sessions of their first contact
/// (at 0 s) are over.
fn a_pair_key_and_no_session(b_is_hub: bool, t0: u64) -> Pair<Counting> {
    let mut pair = connected(b_is_hub);
    let a = pair.a.pair_keys(&pair.b_id).expect("known").current;
    assert!(a.is_some() && a == pair.b.pair_keys(&pair.a_id).expect("known").current);
    let _ = pair.a.tick(&P, t0, &mut pair.a_entropy);
    let _ = pair.b.tick(&P, t0, &mut pair.b_entropy);
    for slot in Slot::ALL {
        assert_eq!(pair.a.session(&pair.b_id, slot), None, "A, {slot:?}");
        assert_eq!(pair.b.session(&pair.a_id, slot), None, "B, {slot:?}");
    }
    pair.a_out.clear();
    pair.b_out.clear();
    pair.a_got = Output::default();
    pair.b_got = Output::default();
    pair
}

/// A starts a handshake by hand at `now`, and everything is delivered.
fn a_handshakes(pair: &mut Pair<Counting>, now: u64) {
    let mut out = Output::default();
    pair.a
        .connect_by_hand(&P, &pair.b_id, now, &mut pair.a_entropy, &mut out)
        .expect("A starts a handshake");
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.settle(now);
}

/// N69 (§2, §5, drafts 69 and 73): a control-only session whose lease returns is a normal
/// session from that moment, Established when its handshake completed; nothing is sent
/// and no handshake is started because of it.
#[test]
fn n69_a_control_only_session_whose_lease_returns_is_normal_from_that_moment() {
    let t0 = 1_000_000;
    let mut pair = a_pair_key_and_no_session(false, t0);
    // B's lease is out and A's is not. A handshakes at 0 s: normal and current at A,
    // control-only at B.
    lease(&mut pair.b, true, true);
    a_handshakes(&mut pair, t0);
    let (at_a, kind) = pair.a.session(&pair.b_id, Slot::Current).expect("A's");
    assert_eq!(kind, Kind::Normal);
    let (at_b, kind) = pair.b.session(&pair.a_id, Slot::ControlOnly).expect("B's");
    assert_eq!(kind, Kind::ControlOnly);
    assert_eq!(pair.b.session(&pair.a_id, Slot::Current), None);
    // (a) At 1 s A sends an IP packet: it authenticates at B and is dropped and counted.
    let limited = pair.b.counters().limited;
    let out = sends_ip(&mut pair.a, &pair.b_id, &mut pair.a_entropy, t0 + 1_000);
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.settle(t0 + 1_000);
    assert!(pair.b_got.ip.is_empty(), "(a): not delivered");
    assert_eq!(pair.b.counters().limited, limited + 1, "(a): counted");
    // (b) At 2 s B's lease is back. The session is normal and current at B, the same
    // one; the control-only slot is empty; nothing is sent because of it.
    pair.b_got = Output::default();
    lease(&mut pair.b, true, false);
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::Current),
        Some((at_b, Kind::Normal)),
        "(b): the session of 0 s, normal and current at B"
    );
    assert_eq!(pair.b.session(&pair.a_id, Slot::ControlOnly), None);
    let out = pair.b.tick(&P, t0 + 2_000, &mut pair.b_entropy);
    assert!(out.send.is_empty(), "(b): no packet is sent because of it");
    assert_eq!(
        out.events,
        [Event::Promoted {
            peer: pair.a_id,
            session: at_b,
            lanes: Config::default().lanes
        }],
        "(b): the layer above is told, with the next output"
    );
    // At that instant A sends an IP packet and B sends one: both are delivered, on the
    // session of 0 s.
    let out = sends_ip(&mut pair.a, &pair.b_id, &mut pair.a_entropy, t0 + 2_000);
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    let out = sends_ip(&mut pair.b, &pair.a_id, &mut pair.b_entropy, t0 + 2_000);
    assert!(out.events.is_empty(), "(b): told once");
    pair.b_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.settle(t0 + 2_000);
    assert_eq!(pair.b_got.ip.len(), 1, "(b): A's packet is delivered at B");
    assert_eq!(pair.a_got.ip.len(), 1, "(b): B's packet is delivered at A");
    // No handshake is started by either end before REKEY_AFTER (120 s after 0 s).
    for at in (t0 + 3_000..t0 + 115_000).step_by(1_000) {
        pair.tick(at);
        for (who, sent) in [("A", &pair.a_out), ("B", &pair.b_out)] {
            assert!(
                sent.iter().all(|d| d[0] != 0x01),
                "(b): {who} starts a handshake at {at}"
            );
        }
        pair.settle(at);
    }
    assert_eq!(
        pair.a.session(&pair.b_id, Slot::Current).map(|s| s.0),
        Some(at_a)
    );
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::Current),
        Some((at_b, Kind::Normal)),
        "(b): current at both ends to the end"
    );

    // (c) The same, with a normal session made 100 s before, which B treats as
    // restricted since its lease went out.
    let mut pair = connected(false);
    let (older, _) = pair.b.session(&pair.a_id, Slot::Current).expect("B's");
    lease(&mut pair.b, true, true);
    a_handshakes(&mut pair, 100_000);
    let (at_b, kind) = pair.b.session(&pair.a_id, Slot::ControlOnly).expect("B's");
    assert_eq!(kind, Kind::ControlOnly);
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::Current),
        Some((older, Kind::Normal)),
        "(c): the older session is still in its place before the lease is back"
    );
    // The endpoint is told the instant, and nothing else, before the lease is given:
    // the older session is previous from 2 s, not from the last packet B saw.
    pair.b.clock(102_000);
    lease(&mut pair.b, true, false);
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::Current),
        Some((at_b, Kind::Normal)),
        "(c): the session of 0 s is current"
    );
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::Previous),
        Some((older, Kind::Normal)),
        "(c): the older one is previous from 2 s"
    );
    // KEEP_PREVIOUS runs from 2 s: with nothing arriving on it, it is kept to 12 s and
    // not beyond.
    let _ = pair.b.tick(&P, 111_999, &mut pair.b_entropy);
    assert!(pair.b.session(&pair.a_id, Slot::Previous).is_some());
    let _ = pair.b.tick(&P, 112_000, &mut pair.b_entropy);
    assert_eq!(pair.b.session(&pair.a_id, Slot::Previous), None, "(c)");
    pair.a_out.clear();
    let out = sends_ip(&mut pair.a, &pair.b_id, &mut pair.a_entropy, 112_000);
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.b_got = Output::default();
    pair.settle(112_000);
    assert_eq!(pair.b_got.ip.len(), 1, "(c): data on the session of 0 s");
}

/// N70 (§2, draft 69): the session a hub gives a suspended member is never made normal.
/// Each end erases it when the suspension ends there, and the member starts a handshake
/// at once.
#[test]
fn n70_a_session_made_behind_the_door_is_not_kept() {
    for both_at_once in [true, false] {
        let what = if both_at_once { "(a)" } else { "(b)" };
        let t0 = 1_000_000;
        let mut pair = a_pair_key_and_no_session(true, t0);
        // The member is suspended at both; it handshakes at 0 s: the door, at both ends.
        let mut a_at_b = member(&who(true));
        a_at_b.suspended = true;
        pair.b.set_member(a_at_b, KeyStore::default());
        pair.a.set_suspended(true);
        a_handshakes(&mut pair, t0);
        let (door_a, kind) = pair.a.session(&pair.b_id, Slot::ControlOnly).expect("A's");
        assert_eq!(kind, Kind::ControlOnly, "{what}");
        let (door_b, kind) = pair.b.session(&pair.a_id, Slot::ControlOnly).expect("B's");
        assert_eq!(kind, Kind::ControlOnly, "{what}");
        // At 10 s the suspension ends at the hub: it erases its end.
        let _ = pair.b.tick(&P, t0 + 10_000, &mut pair.b_entropy);
        pair.b.set_member(member(&who(true)), KeyStore::default());
        for slot in Slot::ALL {
            assert_eq!(
                pair.b.session(&pair.a_id, slot),
                None,
                "{what}: B, {slot:?}"
            );
        }
        let out = pair.b.tick(&P, t0 + 10_000, &mut pair.b_entropy);
        assert!(out.send.is_empty(), "{what}: the hub sends nothing");
        assert_eq!(
            out.events,
            [Event::Erased {
                peer: pair.a_id,
                session: door_b
            }],
            "{what}"
        );
        let ends_at_a = if both_at_once {
            t0 + 10_000
        } else {
            t0 + 20_000
        };
        if !both_at_once {
            // (b) The member's frame of 11 s finds no session at the hub: dropped and
            // counted, with no answer.
            let dropped = pair.b.counters().dropped;
            pair.a_sends_control(0x25, b"held?", t0 + 11_000)
                .expect("the member's end of the door sends it");
            assert_eq!(pair.a_out.len(), 1, "{what}");
            pair.a_to_b(t0 + 11_000);
            assert!(pair.b_out.is_empty(), "{what}: no answer");
            assert!(pair.b_got.control.is_empty(), "{what}");
            assert_eq!(pair.b.counters().dropped, dropped + 1, "{what}: counted");
            assert!(
                pair.a.session(&pair.b_id, Slot::ControlOnly).is_some(),
                "{what}: the member's end is kept until the suspension ends there"
            );
        }
        // A roster entry for the hub that changes nothing of it, while the suspension is
        // in force at the member: its end of the door is never made normal (§2).
        pair.a
            .set_member(member(&who(false)).hub(true), KeyStore::default());
        assert_eq!(
            pair.a.session(&pair.b_id, Slot::ControlOnly),
            Some((door_a, Kind::ControlOnly)),
            "{what}: the member's end of the door is never promoted"
        );
        assert_eq!(pair.a.session(&pair.b_id, Slot::Current), None, "{what}");
        // The suspension ends at the member: it erases its end and starts a handshake
        // at once.
        let _ = pair.a.tick(&P, ends_at_a, &mut pair.a_entropy);
        pair.a.set_suspended(false);
        assert_eq!(
            pair.a.session(&pair.b_id, Slot::ControlOnly),
            None,
            "{what}"
        );
        assert!(
            pair.a.next_deadline().is_some_and(|at| at <= ends_at_a),
            "{what}: the handshake is due at once: {:?}",
            pair.a.next_deadline()
        );
        let out = pair.a.tick(&P, ends_at_a, &mut pair.a_entropy);
        assert_eq!(
            out.events,
            [Event::Erased {
                peer: pair.b_id,
                session: door_a
            }],
            "{what}"
        );
        assert_eq!(out.send.len(), 1, "{what}: one datagram");
        assert_eq!(out.send[0].bytes[0], 0x01, "{what}: an INIT at once");
        pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
        pair.settle(ends_at_a);
        // The session it makes is normal at both ends, with a new index at each.
        let (new_a, kind) = pair.a.session(&pair.b_id, Slot::Current).expect("A's");
        assert_eq!(kind, Kind::Normal, "{what}");
        let (new_b, kind) = pair.b.session(&pair.a_id, Slot::Current).expect("B's");
        assert_eq!(kind, Kind::Normal, "{what}");
        assert!(new_a != door_a && new_b != door_b, "{what}: new indices");
        // And nothing more is owed: a second tick starts no second handshake.
        let out = pair.a.tick(&P, ends_at_a, &mut pair.a_entropy);
        assert!(out.send.iter().all(|d| d.bytes[0] != 0x01), "{what}");
    }
}

/// The frame types a machine's layer above was handed, in order.
fn handed(got: &Output) -> Vec<u8> {
    got.control.iter().map(|c| c.ctype).collect()
}

/// N75 (§2, draft 72): the member's own end of a session with a hub is the door's
/// while the suspension is in force at the member, whatever the hub's end is. It sends
/// a request for entries too, which a hub that holds it suspended drops.
#[test]
fn n75_the_members_end_of_the_door() {
    for in_force_at_the_hub in [true, false] {
        let what = if in_force_at_the_hub { "(a)" } else { "(b)" };
        let t0 = 1_000_000;
        let mut pair = a_pair_key_and_no_session(true, t0);
        pair.a.clock(t0);
        pair.a.set_suspended(true);
        if in_force_at_the_hub {
            let mut a_at_b = member(&who(true));
            a_at_b.suspended = true;
            pair.b.set_member(a_at_b, KeyStore::default());
        }
        a_handshakes(&mut pair, t0);
        assert_eq!(
            pair.a.session(&pair.b_id, Slot::ControlOnly).map(|s| s.1),
            Some(Kind::ControlOnly),
            "{what}: M's end"
        );
        assert_eq!(pair.a.session(&pair.b_id, Slot::Current), None, "{what}");
        if in_force_at_the_hub {
            assert_eq!(
                pair.b.session(&pair.a_id, Slot::ControlOnly).map(|s| s.1),
                Some(Kind::ControlOnly),
                "{what}: the hub's end is the door"
            );
        } else {
            assert_eq!(
                pair.b.session(&pair.a_id, Slot::Current).map(|s| s.1),
                Some(Kind::Normal),
                "{what}: the hub's end is a normal session"
            );
        }
        // M sends a GET_ENTRIES and a GET_HELD.
        // And its candidate list, which either end of the hub's takes (paths §7.1).
        pair.b_got = Output::default();
        let refused = pair.b.counters().ctype_refused;
        pair.a_sends_control(0x11, b"entries?", t0 + 1_000)
            .expect("the member's end sends a request for entries");
        pair.a_sends_control(0x25, b"held?", t0 + 1_000)
            .expect("the member's end sends GET_HELD");
        pair.a_sends_control(0x30, b"candidates", t0 + 1_000)
            .expect("the member's end sends its candidate list");
        pair.settle(t0 + 1_000);
        if in_force_at_the_hub {
            assert_eq!(handed(&pair.b_got), [0x25, 0x30], "{what}: at the hub");
            assert_eq!(pair.b.counters().ctype_refused, refused + 1, "{what}");
        } else {
            assert_eq!(
                handed(&pair.b_got),
                [0x11, 0x25, 0x30],
                "{what}: at the hub"
            );
            assert_eq!(pair.b.counters().ctype_refused, refused, "{what}");
        }
        // The hub sends an ENTRY, a HEAD and the CAND_ACK, and from a normal end a
        // HEARTBEAT, a PK_REQ and (what no hub does) a CAND too.
        pair.a_got = Output::default();
        let refused = pair.a.counters().ctype_refused;
        for ctype in [0x12u8, 0x10, 0x31] {
            pair.b_sends_control(ctype, b"hub", t0 + 2_000)
                .expect("the hub's end sends it");
        }
        if !in_force_at_the_hub {
            for ctype in [0x13u8, 0x04, 0x30] {
                pair.b_sends_control(ctype, b"", t0 + 2_000)
                    .expect("a normal session carries it");
            }
        }
        pair.settle(t0 + 2_000);
        assert_eq!(handed(&pair.a_got), [0x12, 0x10, 0x31], "{what}: at M");
        assert_eq!(
            pair.a.counters().ctype_refused,
            refused + if in_force_at_the_hub { 0 } else { 3 },
            "{what}: what M dropped and counted"
        );
        // M's end sends nothing else: not what the hub's end sends, nor a heartbeat, a
        // pass or a submission.
        for ctype in [0x10u8, 0x12, 0x13, 0x16, 0x17, 0x26, 0x31] {
            assert_eq!(
                pair.a_sends_control(ctype, b"no", t0 + 3_000),
                Err(Refused::NotAllowed),
                "{what}: {ctype:#04x}"
            );
        }
    }
}

/// §2 (draft 74; N77 (b)): the end of a machine behind the door is the door's when the
/// HUB starts the handshake too.
#[test]
fn n77_b_a_session_the_hub_starts_is_the_door_at_the_suspended_member() {
    let t0 = 1_000_000;
    let mut pair = a_pair_key_and_no_session(true, t0);
    pair.a.clock(t0);
    pair.a.set_suspended(true);
    let mut out = Output::default();
    pair.b
        .connect_by_hand(&P, &pair.a_id, t0, &mut pair.b_entropy, &mut out)
        .expect("the hub starts a handshake");
    pair.b_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.settle(t0);
    assert_eq!(
        pair.a.session(&pair.b_id, Slot::ControlOnly).map(|s| s.1),
        Some(Kind::ControlOnly),
        "control-only at M"
    );
    assert_eq!(pair.a.session(&pair.b_id, Slot::Current), None);
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::Current).map(|s| s.1),
        Some(Kind::Normal),
        "normal at the hub"
    );
    // The door's limits at M.
    let refused = pair.a.counters().ctype_refused;
    pair.b_sends_control(0x13, b"heartbeat", t0 + 1_000)
        .expect("a normal session carries it");
    pair.b_sends_control(0x10, b"head", t0 + 1_000)
        .expect("a normal session carries it");
    pair.a_got = Output::default();
    pair.settle(t0 + 1_000);
    assert_eq!(handed(&pair.a_got), [0x10]);
    assert_eq!(pair.a.counters().ctype_refused, refused + 1);
    pair.a_sends_control(0x11, b"entries?", t0 + 2_000)
        .expect("the member's end sends a request for entries");
    assert_eq!(
        pair.a_sends_control(0x17, b"submit", t0 + 2_000),
        Err(Refused::NotAllowed)
    );
}

/// §2 (draft 72): at the door the table's two ends are the hub's and the suspended
/// machine's, and a suspended machine that is itself a hub has the member's end.
#[test]
fn a_suspended_hubs_own_end_with_another_hub_is_the_members_end() {
    let (wa, wb) = (who(true), who(false));
    let mut pair: Pair<Counting> = Pair::new(true);
    pair.a = endpoint(&wa, true, &mut pair.a_entropy);
    pair.a
        .set_member(member(&wb).hub(true), KeyStore::default());
    pair.b
        .set_member(member(&wa).hub(true), KeyStore::default());
    pair.a_connects(0);
    pair.settle(0);
    assert!(
        pair.a
            .pair_keys(&pair.b_id)
            .expect("known")
            .current
            .is_some()
    );
    // A notice against the hub A is in force at A and at B.
    let t0 = 1_000_000;
    let _ = pair.a.tick(&P, t0, &mut pair.a_entropy);
    let _ = pair.b.tick(&P, t0, &mut pair.b_entropy);
    pair.a_out.clear();
    pair.b_out.clear();
    pair.a.set_suspended(true);
    let mut a_at_b = member(&wa).hub(true);
    a_at_b.suspended = true;
    pair.b.set_member(a_at_b, KeyStore::default());
    a_handshakes(&mut pair, t0);
    assert_eq!(
        pair.a.session(&pair.b_id, Slot::ControlOnly).map(|s| s.1),
        Some(Kind::ControlOnly)
    );
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::ControlOnly).map(|s| s.1),
        Some(Kind::ControlOnly)
    );
    // A's end is the suspended machine's: it sends GET_HELD and a request for entries,
    // and not a HEAD.
    pair.b_got = Output::default();
    pair.a_sends_control(0x25, b"held?", t0 + 1_000)
        .expect("the suspended machine's end sends GET_HELD");
    pair.a_sends_control(0x11, b"entries?", t0 + 1_000)
        .expect("and a request for entries");
    assert_eq!(
        pair.a_sends_control(0x10, b"head", t0 + 1_000),
        Err(Refused::NotAllowed),
        "a HEAD is the hub's end's to send"
    );
    pair.settle(t0 + 1_000);
    assert_eq!(handed(&pair.b_got), [0x25], "B's end is the hub's");
    // B's end sends the HEAD, and A takes it.
    pair.a_got = Output::default();
    pair.b_sends_control(0x10, b"head", t0 + 2_000)
        .expect("the hub's end sends HEAD");
    assert_eq!(
        pair.b_sends_control(0x25, b"held?", t0 + 2_000),
        Err(Refused::NotAllowed)
    );
    pair.settle(t0 + 2_000);
    assert_eq!(handed(&pair.a_got), [0x10]);
}

/// N77 (a) (§2, drafts 74 and 75): a normal session made before the member learned of
/// the notice against it is under the door's limits at the member's end from that
/// moment. The hub, at which no suspension is in force, has a normal session
/// throughout. (No IP packet travels on a session with a hub in any case, §6.)
#[test]
fn n77_an_older_normal_session_under_the_door() {
    let mut pair = connected(true);
    let (at_a, kind) = pair.a.session(&pair.b_id, Slot::Current).expect("A's");
    assert_eq!(kind, Kind::Normal);
    // Before the notice a normal session carries all eight frames of the row.
    for ctype in [0x11u8, 0x25, 0x13, 0x17] {
        pair.a_sends_control(ctype, b"before", 1_000)
            .expect("a normal session carries it");
    }
    for ctype in [0x13u8, 0x10, 0x12] {
        pair.b_sends_control(ctype, b"before", 1_000)
            .expect("a normal session carries it");
    }
    pair.a_got = Output::default();
    pair.b_got = Output::default();
    pair.settle(1_000);
    assert_eq!(handed(&pair.b_got), [0x11, 0x25, 0x13, 0x17]);
    assert_eq!(handed(&pair.a_got), [0x13, 0x10, 0x12]);
    // At 5 s M learns that a notice against it is in force.
    pair.a.clock(5_000);
    pair.a.set_suspended(true);
    assert_eq!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((at_a, Kind::Normal)),
        "the session keeps the kind it was made with"
    );
    // At 6 s M is given a GET_ENTRIES, a GET_HELD, a CAND, a HEARTBEAT, a SUBMIT and a
    // CAND_ACK: it sends the first three, and no packet for the others.
    pair.b_got = Output::default();
    pair.a_sends_control(0x11, b"entries?", 6_000)
        .expect("the member's end sends a request for entries");
    pair.a_sends_control(0x25, b"held?", 6_000)
        .expect("the member's end sends GET_HELD");
    pair.a_sends_control(0x30, b"candidates", 6_000)
        .expect("the member's end sends its candidate list");
    let queued = pair.a_out.len();
    for ctype in [0x13u8, 0x17, 0x31] {
        assert_eq!(
            pair.a_sends_control(ctype, b"no", 6_000),
            Err(Refused::NotAllowed),
            "{ctype:#04x}"
        );
    }
    assert_eq!(pair.a_out.len(), queued, "no packet for any");
    let refused = pair.b.counters().ctype_refused;
    pair.settle(6_000);
    assert_eq!(
        handed(&pair.b_got),
        [0x11, 0x25, 0x30],
        "the hub takes all three"
    );
    assert_eq!(pair.b.counters().ctype_refused, refused);
    // The hub sends M a HEARTBEAT, a PK_REQ, a CAND, a HEAD, an ENTRY and a CAND_ACK on
    // that session.
    let refused = pair.a.counters().ctype_refused;
    for ctype in [0x13u8, 0x04, 0x30, 0x10, 0x12, 0x31] {
        pair.b_sends_control(ctype, b"hub", 6_000)
            .expect("the hub's end is a normal session's");
    }
    pair.a_got = Output::default();
    pair.settle(6_000);
    assert_eq!(
        handed(&pair.a_got),
        [0x10, 0x12, 0x31],
        "the HEAD, the ENTRY and the CAND_ACK"
    );
    assert_eq!(
        pair.a.counters().ctype_refused,
        refused + 3,
        "the HEARTBEAT, the PK_REQ and the CAND are dropped and counted"
    );
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::Current).map(|s| s.1),
        Some(Kind::Normal),
        "the hub's end is a normal session's throughout"
    );
}

/// A pair whose hub is A and whose member is B, with a normal session B started at 0 s.
/// B has the smaller `peer_id`, so the member is the pair's refresher (§8.1).
fn connected_with_a_the_hub() -> Pair<Counting> {
    let (wa, wb) = (who(true), who(false));
    let (mut a_entropy, mut b_entropy) = (Counting::default(), Counting::default());
    let mut a = endpoint(&wa, true, &mut a_entropy);
    let mut b = endpoint(&wb, false, &mut b_entropy);
    a.set_member(member(&wb), KeyStore::default());
    b.set_member(member(&wa).hub(true), KeyStore::default());
    let mut pair = Pair {
        a,
        b,
        a_id: wa.peer_id,
        b_id: wb.peer_id,
        a_entropy,
        b_entropy,
        a_out: VecDeque::new(),
        b_out: VecDeque::new(),
        a_got: Output::default(),
        b_got: Output::default(),
    };
    pair.b_connects(0);
    pair.settle(0);
    pair
}

/// §2 (draft 74) with §8.4: behind the door a session with a hub that was made before
/// the notice is under the door's limits with the rest, so the suspended member, when
/// it is the pair's refresher, runs no pair-key exchange in it. Asked for a refresh at
/// 6 s it sends no packet; the same machine without the notice sends its `PK1`.
#[test]
fn behind_the_door_the_refresher_starts_no_exchange_in_an_older_normal_session() {
    let asked = |suspended: bool| -> usize {
        let mut pair = connected_with_a_the_hub();
        let keys = pair.b.pair_keys(&pair.a_id).expect("known");
        assert!(keys.refresher, "the member is the refresher of this pair");
        assert!(keys.current.is_some(), "and holds a pair key with the hub");
        let (older, kind) = pair.b.session(&pair.a_id, Slot::Current).expect("B's");
        assert_eq!(kind, Kind::Normal);
        pair.b.clock(5_000);
        if suspended {
            pair.b.set_suspended(true);
        }
        assert_eq!(
            pair.b.session(&pair.a_id, Slot::Current),
            Some((older, Kind::Normal)),
            "the session made before the notice is still held"
        );
        let mut out = Output::default();
        pair.b
            .refresh_pair_key(&P, &pair.a_id, 6_000, &mut pair.b_entropy, &mut out);
        out.send.len()
    };
    assert_eq!(
        asked(false),
        1,
        "without the notice the ask starts an exchange"
    );
    assert_eq!(
        asked(true),
        0,
        "behind the door no exchange runs in that session"
    );
}

/// N78 (§2, draft 74): when the suspension ends at the member it erases every session
/// it holds with the hub, the older normal one with the one made behind the door, and
/// starts one handshake.
#[test]
fn n78_the_end_of_a_suspension_erases_the_older_session_with_the_doors() {
    let mut pair = connected(true);
    let (older, _) = pair.a.session(&pair.b_id, Slot::Current).expect("A's");
    pair.a.clock(5_000);
    pair.a.set_suspended(true);
    // At 8 s M handshakes: the door at M, normal at the hub.
    a_handshakes(&mut pair, 8_000);
    let (door, kind) = pair.a.session(&pair.b_id, Slot::ControlOnly).expect("A's");
    assert_eq!(kind, Kind::ControlOnly);
    assert_eq!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((older, Kind::Normal)),
        "the older session is still held"
    );
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::Current).map(|s| s.1),
        Some(Kind::Normal)
    );
    // At 20 s the suspension ends at M.
    let _ = pair.a.tick(&P, 19_999, &mut pair.a_entropy);
    pair.a_out.clear();
    pair.a.clock(20_000);
    pair.a.set_suspended(false);
    for slot in Slot::ALL {
        assert_eq!(pair.a.session(&pair.b_id, slot), None, "{slot:?}");
    }
    assert!(pair.a.next_deadline().is_some_and(|at| at <= 20_000));
    let out = pair.a.tick(&P, 20_000, &mut pair.a_entropy);
    let mut erased: Vec<u32> = out
        .events
        .iter()
        .filter_map(|e| match e {
            Event::Erased { session, .. } => Some(*session),
            _ => None,
        })
        .collect();
    erased.sort_unstable();
    let mut both = vec![older, door];
    both.sort_unstable();
    assert_eq!(erased, both, "both sessions, each told once");
    assert_eq!(
        out.send.iter().filter(|d| is_an_init(&d.bytes)).count(),
        1,
        "one INIT"
    );
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    // No second INIT at that instant.
    let again = pair.a.tick(&P, 20_000, &mut pair.a_entropy);
    assert!(
        again.send.iter().all(|d| !is_an_init(&d.bytes)),
        "no second"
    );
    pair.settle(20_000);
    let (new_a, kind) = pair.a.session(&pair.b_id, Slot::Current).expect("A's");
    assert_eq!(kind, Kind::Normal);
    assert!(new_a != older && new_a != door, "a new index at M");
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::Current).map(|s| s.1),
        Some(Kind::Normal)
    );
    // The door's limits are gone with the suspension.
    pair.a_got = Output::default();
    pair.b_got = Output::default();
    pair.b_sends_control(0x13, b"heartbeat", 21_000)
        .expect("a normal session carries it");
    pair.a_sends_control(0x17, b"submit", 21_000)
        .expect("a normal session carries it");
    pair.settle(21_000);
    assert_eq!(handed(&pair.a_got), [0x13]);
    assert_eq!(handed(&pair.b_got), [0x17]);
}

/// §2 (draft 74): a session of the member's own handshake that still waits for its ACK
/// when the suspension ends was made behind the door. It goes with the rest, and its
/// handshake is abandoned: the ACK that comes later makes no session.
#[test]
fn a_session_half_made_behind_the_door_goes_when_the_suspension_ends() {
    let t0 = 1_000_000;
    let mut pair = a_pair_key_and_no_session(true, t0);
    pair.a.clock(t0);
    pair.a.set_suspended(true);
    let mut out = Output::default();
    pair.a
        .connect_by_hand(&P, &pair.b_id, t0, &mut pair.a_entropy, &mut out)
        .expect("A starts a handshake");
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    // INIT to the hub, RESP back: M has sent its CONF and waits for the ACK.
    pair.a_to_b(t0);
    pair.b_to_a(t0);
    assert_eq!(pair.a_out.len(), 1, "the CONF");
    // The suspension ends at M before the ACK.
    pair.a.clock(t0 + 100);
    pair.a.set_suspended(false);
    // The CONF reaches the hub, which makes its session and sends the ACK.
    pair.a_to_b(t0 + 100);
    while !pair.b_out.is_empty() {
        pair.b_to_a(t0 + 100);
    }
    for slot in Slot::ALL {
        assert_eq!(pair.a.session(&pair.b_id, slot), None, "{slot:?}");
    }
    // The next handshake makes a normal session.
    pair.a_out.clear();
    let out = pair.a.tick(&P, t0 + 100, &mut pair.a_entropy);
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    if pair.a_out.is_empty() {
        a_handshakes(&mut pair, t0 + 1_000);
    } else {
        pair.settle(t0 + 100);
    }
    assert_eq!(
        pair.a.session(&pair.b_id, Slot::Current).map(|s| s.1),
        Some(Kind::Normal)
    );
    assert_eq!(pair.a.session(&pair.b_id, Slot::ControlOnly), None);
}

/// §2 (draft 74): a session under the door's limits is never made normal. A control-only
/// session the lease made so before the notice stays control-only when the lease
/// returns behind the door, and a roster update of the hub does not end the door.
#[test]
fn behind_the_door_a_lease_that_returns_makes_no_session_normal() {
    let t0 = 1_000_000;
    let mut pair = a_pair_key_and_no_session(true, t0);
    let hub = || member(&who(false)).hub(true);
    // The hub's lease is out at M. M handshakes: control-only at M, by the lease.
    let mut out_of_lease = hub();
    out_of_lease.lease_out = true;
    pair.a.set_member(out_of_lease, KeyStore::default());
    a_handshakes(&mut pair, t0);
    let (at_a, kind) = pair.a.session(&pair.b_id, Slot::ControlOnly).expect("A's");
    assert_eq!(kind, Kind::ControlOnly);
    // M learns of the notice against it; then the lease is back.
    pair.a.clock(t0 + 1_000);
    pair.a.set_suspended(true);
    pair.a.clock(t0 + 2_000);
    pair.a.set_member(hub(), KeyStore::default());
    assert_eq!(
        pair.a.session(&pair.b_id, Slot::ControlOnly),
        Some((at_a, Kind::ControlOnly)),
        "not made normal"
    );
    assert_eq!(pair.a.session(&pair.b_id, Slot::Current), None);
    let out = pair.a.tick(&P, t0 + 2_000, &mut pair.a_entropy);
    assert!(
        !out.events
            .iter()
            .any(|e| matches!(e, Event::Promoted { .. })),
        "and nothing is told of a promotion"
    );
    // The door's limits hold after the roster update.
    assert_eq!(
        pair.a_sends_control(0x13, b"heartbeat", t0 + 2_000),
        Err(Refused::NotAllowed)
    );
    pair.a_sends_control(0x11, b"entries?", t0 + 2_000)
        .expect("the member's end sends a request for entries");
    // It goes with the rest when the suspension ends.
    pair.a.clock(t0 + 3_000);
    pair.a.set_suspended(false);
    for slot in Slot::ALL {
        assert_eq!(pair.a.session(&pair.b_id, slot), None, "{slot:?}");
    }
}

/// §2 (drafts 72 and 74): a hub this machine learns of while a suspension against it
/// is in force is behind the door from its first session, a first contact included.
#[test]
fn a_hub_learned_while_suspended_is_behind_the_door_from_its_first_session() {
    let mut pair: Pair<Counting> = Pair::new(true);
    pair.a.remove_member(&pair.b_id);
    pair.a.set_suspended(true);
    pair.a
        .set_member(member(&who(false)).hub(true), KeyStore::default());
    pair.a_connects(0);
    pair.settle(0);
    let held: Vec<Slot> = Slot::ALL
        .into_iter()
        .filter(|slot| pair.a.session(&pair.b_id, *slot).is_some())
        .collect();
    assert!(!held.is_empty(), "M holds a session with the hub");
    assert_eq!(pair.a.session(&pair.b_id, Slot::Current), None);
    // The member's end of the door: no heartbeat, and a request for entries.
    assert_eq!(
        pair.a_sends_control(0x13, b"heartbeat", 1_000),
        Err(Refused::NotAllowed)
    );
    pair.a_sends_control(0x11, b"entries?", 1_000)
        .expect("the member's end sends a request for entries");
    // The hub's HEARTBEAT is dropped and counted at M; its HEAD is delivered.
    let refused = pair.a.counters().ctype_refused;
    pair.a_got = Output::default();
    pair.b_sends_control(0x13, b"heartbeat", 1_000)
        .expect("the hub's own end carries it");
    pair.b_sends_control(0x10, b"head", 1_000)
        .expect("the hub's own end carries it");
    pair.settle(1_000);
    assert_eq!(handed(&pair.a_got), [0x10]);
    assert_eq!(pair.a.counters().ctype_refused, refused + 1);
}

/// Sends one control frame and returns the session it was sealed under (the sender's
/// index for it).
fn frame_on(
    e: &mut Endpoint<OpenGate>,
    to: &[u8; 16],
    entropy: &mut Counting,
    ctype: u8,
    now: u64,
) -> (u32, Vec<Vec<u8>>) {
    let mut out = Output::default();
    e.send_control(
        &P,
        to,
        &ControlOut {
            ctype,
            body: b"which session",
        },
        now,
        entropy,
        &mut out,
    )
    .expect("the frame is sent");
    let on: Vec<u32> = out.send.iter().filter_map(|d| d.session).collect();
    assert_eq!(on.len(), 1, "one packet, sealed under a session");
    (on[0], out.send.into_iter().map(|d| d.bytes).collect())
}

/// N80 (§5, draft 76): a control frame goes on whichever of the current normal session
/// and the control-only session became Established last. With its lease out, B holds an
/// older normal session, which A keeps only 10 s once a newer one has replaced it.
#[test]
fn n80_with_the_lease_out_a_control_frame_goes_on_the_session_made_last() {
    let mut pair = connected(false);
    let (of_0s, kind) = pair.b.session(&pair.a_id, Slot::Current).expect("B's");
    assert_eq!(kind, Kind::Normal);
    // Before: B's frames go on its one session.
    let (on, sent) = frame_on(&mut pair.b, &pair.a_id, &mut pair.b_entropy, 0x10, 5_000);
    assert_eq!(on, of_0s);
    pair.b_out.extend(sent);
    pair.settle(5_000);
    // At 10 s B's lease goes out; at 20 s B handshakes: control-only at B, normal and
    // current at A, where the session of 0 s becomes previous.
    pair.b.clock(10_000);
    lease(&mut pair.b, true, true);
    let mut out = Output::default();
    pair.b
        .connect_by_hand(&P, &pair.a_id, 20_000, &mut pair.b_entropy, &mut out)
        .expect("B starts a handshake");
    pair.b_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.settle(20_000);
    let (of_20s, kind) = pair
        .b
        .session(&pair.a_id, Slot::ControlOnly)
        .expect("B's new one");
    assert_eq!(kind, Kind::ControlOnly);
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::Current),
        Some((of_0s, Kind::Normal)),
        "B still holds the session of 0 s"
    );
    assert!(pair.a.session(&pair.b_id, Slot::Previous).is_some());
    // Nothing is sent on the session of 0 s: A erases it 10 s after it became previous.
    let _ = pair.a.tick(&P, 31_000, &mut pair.a_entropy);
    assert_eq!(pair.a.session(&pair.b_id, Slot::Previous), None);
    assert!(matches!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
    pair.a_out.clear();
    // At 40 s B is given a HEAD: it goes on the session of 20 s and is delivered.
    let dropped = pair.a.counters().dropped;
    pair.a_got = Output::default();
    let (on, sent) = frame_on(&mut pair.b, &pair.a_id, &mut pair.b_entropy, 0x10, 40_000);
    assert_eq!(on, of_20s, "the session made last, not the one of 0 s");
    pair.b_out.extend(sent);
    while !pair.b_out.is_empty() {
        pair.b_to_a(40_000);
    }
    assert_eq!(handed(&pair.a_got), [0x10], "delivered at A");
    assert_eq!(pair.a.counters().dropped, dropped, "nothing for no session");
}

/// A holder of `b`'s X25519 key alone (its `peer_id`, no pair key, an ML-KEM key of its
/// own) completes a handshake at A: a restricted session there, in the slot for
/// sessions the peer initiated.
fn an_impostor_handshakes_at_a(pair: &mut Pair<Counting>, now: u64) -> u32 {
    let stolen = Who {
        kem_seed: [0x5A; 64],
        ..who(false)
    };
    let mut entropy = Counting { n: 7_000 };
    let mut impostor = endpoint(&stolen, false, &mut entropy);
    impostor.set_member(member(&who(true)), KeyStore::default());
    let mut out = Output::default();
    impostor
        .connect(&P, &pair.a_id, now, &mut entropy, &mut out)
        .expect("the impostor starts a handshake");
    let init = out.send.remove(0).bytes;
    let resp = pair
        .a
        .datagram_in(&P, &init, source(), now, &mut pair.a_entropy);
    let resp = resp.send[0].bytes.clone();
    let conf = impostor.datagram_in(&P, &resp, source(), now, &mut entropy);
    let conf = conf.send[0].bytes.clone();
    let _ = pair
        .a
        .datagram_in(&P, &conf, source(), now, &mut pair.a_entropy);
    let (_, theirs) = restricted_of(&pair.a, &pair.b_id);
    theirs.expect("the impostor's session, in the peer's slot")
}

/// N81 (§5, draft 76), the limit, which is a security rule: a restricted session never
/// carries a control frame while a normal or a control-only session with that peer
/// exists, however new the restricted one is.
#[test]
fn n81_a_restricted_session_made_last_draws_no_control_frame() {
    // Beside a normal session.
    let mut pair = connected(false);
    let (normal, kind) = pair.a.session(&pair.b_id, Slot::Current).expect("A's");
    assert_eq!(kind, Kind::Normal);
    let restricted = an_impostor_handshakes_at_a(&mut pair, 5_000);
    assert_ne!(restricted, normal);
    for now in [6_000, 7_000] {
        let (on, sent) = frame_on(&mut pair.a, &pair.b_id, &mut pair.a_entropy, 0x10, now);
        assert_eq!(on, normal, "on the session of 0 s");
        pair.b_got = Output::default();
        for bytes in sent {
            pair.a_out.push_back(bytes);
        }
        while !pair.a_out.is_empty() {
            pair.a_to_b(now);
        }
        assert_eq!(handed(&pair.b_got), [0x10], "and B takes it");
        pair.b_out.clear();
    }
    // Beside a control-only session (A's lease is out).
    let t0 = 1_000_000;
    let mut pair = a_pair_key_and_no_session(false, t0);
    lease(&mut pair.a, false, true);
    a_handshakes(&mut pair, t0);
    let (control_only, kind) = pair.a.session(&pair.b_id, Slot::ControlOnly).expect("A's");
    assert_eq!(kind, Kind::ControlOnly);
    assert_eq!(pair.a.session(&pair.b_id, Slot::Current), None);
    let restricted = an_impostor_handshakes_at_a(&mut pair, t0 + 5_000);
    assert_ne!(restricted, control_only);
    let (on, _) = frame_on(
        &mut pair.a,
        &pair.b_id,
        &mut pair.a_entropy,
        0x10,
        t0 + 6_000,
    );
    assert_eq!(on, control_only, "on the control-only session");
}

/// N79 (§2, draft 75): the moment a suspension against it is in force at a machine, it
/// erases its sessions with every member that is not a hub, and while it is in force
/// it starts no handshake with one and answers none. (The pair key with such a member
/// is the caller's to erase, with `remove_member`.)
#[test]
fn n79_a_suspended_machine_holds_no_session_with_a_member_that_is_no_hub() {
    let mut pair = connected(false);
    assert!(matches!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((_, Kind::Normal))
    ));
    let out = sends_ip(&mut pair.a, &pair.b_id, &mut pair.a_entropy, 1_000);
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.settle(1_000);
    assert_eq!(pair.b_got.ip.len(), 1, "before: data");
    assert!(
        pair.a
            .pair_keys(&pair.b_id)
            .is_some_and(|k| k.current.is_some()),
        "before: M holds a pair key with P"
    );
    // At 5 s M learns that a notice against it is in force.
    pair.a.clock(5_000);
    pair.a.set_suspended(true);
    for slot in Slot::ALL {
        assert_eq!(pair.a.session(&pair.b_id, slot), None, "{slot:?}");
    }
    // Its pair key with P goes at that instant too (§2), and nothing of that is left to
    // the caller: P is still a member here, and no key is held with it.
    let keys = pair.a.pair_keys(&pair.b_id).expect("P is still a member");
    assert_eq!(
        (keys.current, keys.previous, keys.pending, keys.done),
        (None, None, None, false),
        "M holds no pair key with P, and no exchange"
    );
    // At 6 s M is given an IP packet for P: no packet and no INIT.
    let packet = [0x45u8; 32];
    let ip = IpOut {
        class: Class::Ip,
        lane: 0,
        packet: &packet,
    };
    let mut out = Output::default();
    assert!(
        pair.a
            .send_ip(&P, &pair.b_id, &ip, 6_000, &mut pair.a_entropy, &mut out)
            .is_err()
    );
    assert!(out.send.is_empty(), "nothing goes to P");
    // The next output tells the caller that the stored keys changed: it erases its copy.
    assert!(
        out.events
            .iter()
            .any(|e| matches!(e, Event::KeysChanged { peer } if *peer == pair.b_id)),
        "the caller is told that the pair keys with P changed: {:?}",
        out.events
    );
    let mut out = Output::default();
    assert_eq!(
        pair.a
            .connect_by_hand(&P, &pair.b_id, 6_000, &mut pair.a_entropy, &mut out),
        Err(Refused::NotAllowed),
        "nor a handshake by hand"
    );
    assert!(out.send.is_empty());
    let out = pair.a.tick(&P, 6_500, &mut pair.a_entropy);
    assert!(out.send.is_empty(), "nor by the clock");
    // At 7 s P, at which no notice is in force, sends M an IP packet: dropped at M.
    pair.a_out.clear();
    pair.a_got = Output::default();
    let out = sends_ip(&mut pair.b, &pair.a_id, &mut pair.b_entropy, 7_000);
    pair.b_out.extend(out.send.into_iter().map(|d| d.bytes));
    while !pair.b_out.is_empty() {
        pair.b_to_a(7_000);
    }
    assert!(
        pair.a_got.ip.is_empty(),
        "M holds no session it could open it on"
    );
    assert!(pair.a_out.is_empty());
    // At 8 s P starts a handshake with M: M answers nothing.
    let mut out = Output::default();
    pair.b
        .connect_by_hand(&P, &pair.a_id, 8_000, &mut pair.b_entropy, &mut out)
        .expect("P starts a handshake");
    assert!(out.send.iter().any(|d| is_an_init(&d.bytes)));
    pair.b_out.extend(out.send.into_iter().map(|d| d.bytes));
    while !pair.b_out.is_empty() {
        pair.b_to_a(8_000);
    }
    assert!(pair.a_out.is_empty(), "no RESP");
    assert!(
        matches!(
            pair.b.session(&pair.a_id, Slot::Current),
            Some((_, Kind::Normal))
        ),
        "P still holds its session"
    );
    // When the suspension ends nothing is owed to P; M's next packet starts a
    // handshake as with any peer it holds no session with.
    pair.a.clock(20_000);
    pair.a.set_suspended(false);
    let out = pair.a.tick(&P, 20_000, &mut pair.a_entropy);
    assert!(
        out.send.iter().all(|d| !is_an_init(&d.bytes)),
        "no handshake is owed to a member that is no hub"
    );
    let mut out = Output::default();
    let _ = pair
        .a
        .send_ip(&P, &pair.b_id, &ip, 21_000, &mut pair.a_entropy, &mut out);
    assert_eq!(
        out.send.iter().filter(|d| is_an_init(&d.bytes)).count(),
        1,
        "something to send starts one"
    );
}

/// N76 (c) (§5, §8.5, draft 73): a restricted session made beside a control-only one is
/// erased at the moment the control-only one becomes normal, and not before.
#[test]
fn n76_c_a_promotion_erases_a_restricted_session() {
    let t0 = 1_000_000;
    let mut pair = a_pair_key_and_no_session(false, t0);
    // A's lease for B is out at A; B handshakes at 0 s: control-only at A.
    lease(&mut pair.a, false, true);
    let mut out = Output::default();
    pair.b
        .connect_by_hand(&P, &pair.a_id, t0, &mut pair.b_entropy, &mut out)
        .expect("B starts a handshake");
    pair.b_out.extend(out.send.into_iter().map(|d| d.bytes));
    pair.settle(t0);
    let (at_a, kind) = pair.a.session(&pair.b_id, Slot::ControlOnly).expect("A's");
    assert_eq!(kind, Kind::ControlOnly);
    // At 50 s a holder of B's X25519 key alone completes a handshake at A.
    let stolen = Who {
        kem_seed: [0x5A; 64],
        ..who(false)
    };
    let now = t0 + 50_000;
    let mut impostor_entropy = Counting { n: 9_000 };
    let mut impostor = endpoint(&stolen, false, &mut impostor_entropy);
    impostor.set_member(member(&who(true)), KeyStore::default());
    let mut out = Output::default();
    impostor
        .connect(&P, &pair.a_id, now, &mut impostor_entropy, &mut out)
        .expect("the impostor starts a handshake");
    let init = out.send.remove(0).bytes;
    let resp = pair
        .a
        .datagram_in(&P, &init, source(), now, &mut pair.a_entropy);
    let conf = impostor.datagram_in(
        &P,
        &resp.send[0].bytes,
        source(),
        now,
        &mut impostor_entropy,
    );
    let ack = pair
        .a
        .datagram_in(&P, &conf.send[0].bytes, source(), now, &mut pair.a_entropy);
    assert!(!ack.send.is_empty(), "A answers with its ACK");
    let (_, theirs) = restricted_of(&pair.a, &pair.b_id);
    let restricted = theirs.expect("a restricted session beside the other");
    // It is there at 99 s.
    let _ = pair.a.tick(&P, t0 + 99_000, &mut pair.a_entropy);
    assert_eq!(restricted_of(&pair.a, &pair.b_id), (None, Some(restricted)));
    // At 100 s A's lease is back: the session of 0 s is normal, and the restricted one
    // is erased at that moment.
    let _ = pair.a.tick(&P, t0 + 100_000, &mut pair.a_entropy);
    lease(&mut pair.a, false, false);
    assert_eq!(
        pair.a.session(&pair.b_id, Slot::Current),
        Some((at_a, Kind::Normal))
    );
    assert_eq!(restricted_of(&pair.a, &pair.b_id), (None, None), "erased");
    let out = pair.a.tick(&P, t0 + 100_000, &mut pair.a_entropy);
    assert!(out.send.is_empty(), "nothing is sent because of it");
    assert_eq!(
        out.events,
        [
            Event::Promoted {
                peer: pair.b_id,
                session: at_a,
                lanes: Config::default().lanes
            },
            Event::Erased {
                peer: pair.b_id,
                session: restricted
            }
        ]
    );
}

/// An entropy source that notes which values were asked for, in order.
#[derive(Default)]
struct Logged {
    inner: Counting,
    log: Vec<&'static str>,
}

impl Entropy for Logged {
    fn init(&mut self) -> InitRandom {
        self.log.push("init");
        self.inner.init()
    }

    fn responder(&mut self) -> ResponderRandom {
        self.log.push("responder");
        self.inner.responder()
    }

    fn exchange(&mut self) -> ExchangeRandom {
        self.log.push("exchange");
        self.inner.exchange()
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        self.log.push("rotation");
        self.inner.rotation()
    }

    fn jitter(&mut self) -> u8 {
        self.log.push("jitter");
        0
    }

    fn index(&mut self) -> u32 {
        self.log.push("index");
        self.inner.init().sender_index
    }

    fn resp(&mut self) -> RespRandom {
        self.log.push("resp");
        self.inner.responder().resp
    }

    fn cookie_nonce(&mut self) -> [u8; 24] {
        self.log.push("cookie_nonce");
        self.inner.responder().cookie_nonce
    }
}

/// A's handshake with B, started at `at` (both began at 0 s), as far as A's CONF,
/// which is held back in `a_out`.
fn conf_held_back(at: u64) -> Pair<Logged> {
    let mut pair: Pair<Logged> = Pair::new(false);
    // The first `bk` and `rk` were drawn at the start.
    assert_eq!(pair.b_entropy.log, ["rotation"], "the keys of the start");
    pair.b_entropy.log.clear();
    pair.a_connects(at);
    pair.a_to_b(at);
    pair.b_to_a(at);
    assert_eq!(pair.a_out.len(), 1, "A's CONF");
    pair
}

/// N72 (§4.4, §4.6, draft 70): `bk` and `rk` rotate at the start + n × 120 s, each
/// window half-open and holding from its instant; a machine that was given no turn at
/// one or more of those instants makes every due rotation, in order, before anything
/// else it does, a packet delivered at that instant included; and the next rotation is
/// a deadline. B is the responder; it began at 0 s. (The cookie's half of the row, `rk`
/// under the same schedule, is `responder`'s test of the two keys.)
#[test]
fn n72_bk_and_rk_rotate_on_the_schedule_fixed_by_the_start() {
    let made = |pair: &Pair<Logged>| {
        pair.b.session(&pair.a_id, Slot::RestrictedTheirs).is_some()
            || pair.b.session(&pair.a_id, Slot::Current).is_some()
    };
    // (a) An INIT answered at 110 s. Its CONF at 239.999 s: the rotation of 120 s is
    // made first, and the biscuit opens under the previous key.
    let mut pair = conf_held_back(110_000);
    assert!(
        !pair.b_entropy.log.contains(&"rotation"),
        "none before 120 s"
    );
    assert_eq!(
        pair.b.next_deadline(),
        Some(120_000),
        "the rotation is a deadline"
    );
    pair.b_entropy.log.clear();
    pair.a_to_b(239_999);
    assert_eq!(pair.b_entropy.log.first(), Some(&"rotation"));
    assert_eq!(
        pair.b_entropy
            .log
            .iter()
            .filter(|l| **l == "rotation")
            .count(),
        1
    );
    assert!(
        made(&pair),
        "(a): opened under the previous key at 239.999 s"
    );
    // At 240 s: the rotation of 240 s is made before the CONF is taken, and the key
    // that sealed its biscuit was erased at that instant.
    let mut pair = conf_held_back(110_000);
    pair.b_entropy.log.clear();
    pair.a_to_b(240_000);
    assert_eq!(
        pair.b_entropy.log,
        ["rotation", "rotation"],
        "(a): 120 s, then 240 s"
    );
    assert!(!made(&pair), "(a): dropped at 240 s");
    // (b) No turn from 111 s to 500 s. At 500 s the four rotations of 120, 240, 360 and
    // 480 s are made, in order, before the CONF is taken; it is dropped; and the next
    // rotation is due at 600 s, not 120 s after this turn.
    let mut pair = conf_held_back(110_000);
    pair.b_entropy.log.clear();
    pair.a_to_b(500_000);
    assert_eq!(pair.b_entropy.log, ["rotation"; 4], "(b)");
    assert!(!made(&pair), "(b): the CONF of 110 s is dropped");
    assert_eq!(
        pair.b.next_deadline(),
        Some(600_000),
        "(b): 600 s, not 620 s"
    );
    // A new handshake, answered by B at 505 s under the key of 480 s: its CONF at
    // 599.999 s opens under that key as current.
    let again = |pair: &mut Pair<Logged>| {
        pair.a_out.clear();
        let mut out = Output::default();
        pair.a.tick(&P, 500_000, &mut pair.a_entropy);
        pair.a
            .connect_by_hand(&P, &pair.b_id, 505_000, &mut pair.a_entropy, &mut out)
            .expect("A starts again");
        pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
        pair.a_to_b(505_000);
        pair.b_to_a(505_000);
        assert_eq!(pair.a_out.len(), 1, "A's second CONF");
        pair.b_entropy.log.clear();
    };
    again(&mut pair);
    pair.a_to_b(599_999);
    assert!(
        !pair.b_entropy.log.contains(&"rotation"),
        "(b): none before 600 s"
    );
    assert!(made(&pair), "(b): opened under the key of 480 s as current");
    // In a second run that CONF arrives at 720 s: the rotations of 600 and 720 s come
    // first, and the key of 480 s was erased at 720 s.
    let mut pair = conf_held_back(110_000);
    pair.a_to_b(500_000);
    again(&mut pair);
    pair.a_to_b(720_000);
    assert_eq!(
        pair.b_entropy.log,
        ["rotation", "rotation"],
        "(b): 600 s, then 720 s"
    );
    assert!(!made(&pair), "(b): dropped at 720 s");
    // (c) An INIT at exactly 120 s: the rotation of 120 s is made first, and the RESP's
    // biscuit is sealed under the second key. So its CONF still opens at 359.999 s,
    // when the first key has been gone for 120 s.
    let mut pair: Pair<Logged> = Pair::new(false);
    pair.b_entropy.log.clear();
    pair.a_connects(120_000);
    pair.a_to_b(120_000);
    assert_eq!(
        pair.b_entropy.log.first(),
        Some(&"rotation"),
        "(c): before the RESP"
    );
    assert_eq!(
        pair.b_entropy
            .log
            .iter()
            .filter(|l| **l == "rotation")
            .count(),
        1
    );
    pair.b_to_a(120_000);
    assert_eq!(pair.a_out.len(), 1, "A's CONF");
    pair.a_to_b(359_999);
    assert!(
        made(&pair),
        "(c): the biscuit was sealed under the key of 120 s"
    );
}

/// A machine's random bytes as one stream (K5P §10, "what a machine draws, and in what
/// order"): every draw is one read of it, so the order of the draws is the order of the
/// bytes. The test puts bytes in front; when they are used up, the rest are numbered.
#[derive(Default)]
struct Stream {
    given: VecDeque<u8>,
    rest: Counting,
    /// Each read since the test last cleared it: what for, and whether it was read
    /// from the bytes the test gave.
    log: Vec<(&'static str, bool)>,
}

impl Stream {
    fn give(&mut self, bytes: &[u8]) {
        self.given.extend(bytes);
        self.log.clear();
    }

    fn read<const N: usize>(&mut self, what: &'static str, salt: u8) -> [u8; N] {
        let given = !self.given.is_empty();
        self.log.push((what, given));
        if !given {
            return self.rest.bytes(salt);
        }
        assert!(self.given.len() >= N, "{what} reads past the bytes given");
        let mut out = [0u8; N];
        for b in &mut out {
            *b = self.given.pop_front().expect("counted");
        }
        out
    }

    fn read_index(&mut self, what: &'static str, base: u32) -> u32 {
        if self.given.is_empty() {
            self.log.push((what, false));
            self.rest.n += 1;
            return base + self.rest.n;
        }
        u32::from_le_bytes(self.read(what, 0))
    }
}

impl Entropy for Stream {
    fn init(&mut self) -> InitRandom {
        panic!("a stream is read draw by draw: no INIT's values are made together")
    }

    fn responder(&mut self) -> ResponderRandom {
        panic!("a stream is read draw by draw: no RESP's values are made together")
    }

    fn init_index(&mut self) -> (u32, Option<InitSecrets>) {
        (self.read_index("init index", 0x1000_0000), None)
    }

    fn init_secrets(&mut self) -> InitSecrets {
        InitSecrets {
            e_i: Zeroizing::new(self.read("e_i", 0xE1)),
            kem_seed: Zeroizing::new(self.read("kem seed", 0xE2)),
        }
    }

    fn resp_index(&mut self) -> (u32, Option<RespSecrets>) {
        (self.read_index("resp index", 0x2000_0000), None)
    }

    fn resp_secrets(&mut self) -> RespSecrets {
        RespSecrets {
            e_r: Zeroizing::new(self.read("e_r", 0xE3)),
            kem_randomness: Zeroizing::new(self.read("kem m", 0xE4)),
        }
    }

    fn index(&mut self) -> u32 {
        self.read_index("index again", 0x3000_0000)
    }

    fn cookie_nonce(&mut self) -> [u8; 24] {
        self.read("cookie nonce", 0xE5)
    }

    fn exchange(&mut self) -> ExchangeRandom {
        ExchangeRandom {
            xid: self.read("xid", 0xE6),
            kem_randomness: Zeroizing::new(self.read("pair m", 0xE7)),
        }
    }

    fn rotation(&mut self) -> (Secret, Secret) {
        (
            Zeroizing::new(self.read("bk", 0xE8)),
            Zeroizing::new(self.read("rk", 0xE9)),
        )
    }

    fn jitter(&mut self) -> u8 {
        self.log.push(("jitter", false));
        0
    }
}

/// N73 (§4 "unused locally", draft 70; §10's order of the draws, draft 71): the index is
/// the first value drawn for an INIT and for a RESP, one in use is drawn again before
/// any other value of the message, and a message that is not built draws nothing more.
/// Each machine's random bytes are one stream.
#[test]
fn n73_the_index_is_the_first_value_drawn_for_an_init_and_a_resp() {
    let mut pair: Pair<Stream> = Pair::new(false);
    pair.a_connects(0);
    pair.settle(0);
    let in_use = |e: &Endpoint<OpenGate>, peer: &[u8; 16]| {
        e.session(peer, Slot::Current)
            .expect("a current session")
            .0
            .to_le_bytes()
    };
    // (a) An initiator that holds a session with index X is given X, Y, then the bytes
    // its ephemeral values take.
    let (x, y) = (in_use(&pair.a, &pair.b_id), 0x5A5A_0001u32.to_le_bytes());
    let (e_i, seed) = ([0x71u8; 32], [0x72u8; 64]);
    pair.a_entropy
        .give(&[&x[..], &y[..], &e_i[..], &seed[..]].concat());
    let mut out = Output::default();
    pair.a
        .connect_by_hand(&P, &pair.b_id, 1_000, &mut pair.a_entropy, &mut out)
        .expect("(a): A starts a handshake");
    assert_eq!(
        pair.a_entropy.log,
        [
            ("init index", true),
            ("index again", true),
            ("e_i", true),
            ("kem seed", true)
        ],
        "(a): the index, the index again, and only then the ephemeral values"
    );
    assert!(pair.a_entropy.given.is_empty(), "(a): every byte was taken");
    assert_eq!(out.send.len(), 1, "(a): the INIT");
    let init = Init::parse(&out.send[0].bytes).expect("an INIT");
    assert_eq!(init.sender_index().to_le_bytes(), y, "(a): it carries Y");
    assert_eq!(
        init.e_i(),
        P.dh_public(&e_i),
        "(a): its ephemeral key is made from the bytes after Y"
    );
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    // (b) The same at a responder, for the RESP.
    let (x, y) = (in_use(&pair.b, &pair.a_id), 0x5A5A_0002u32.to_le_bytes());
    let (e_r, m) = ([0x73u8; 32], [0x74u8; 32]);
    pair.b_entropy
        .give(&[&x[..], &y[..], &e_r[..], &m[..]].concat());
    pair.a_to_b(1_000);
    assert_eq!(
        pair.b_entropy.log,
        [
            ("resp index", true),
            ("index again", true),
            ("e_r", true),
            ("kem m", true)
        ],
        "(b): the index, the index again, and only then the ephemeral values"
    );
    assert!(pair.b_entropy.given.is_empty(), "(b): every byte was taken");
    assert_eq!(pair.b_out.len(), 1, "(b): the RESP");
    let resp = Resp::parse(&pair.b_out[0]).expect("a RESP");
    assert_eq!(resp.sender_index().to_le_bytes(), y, "(b): it carries Y");
    assert_eq!(
        resp.e_r(),
        P.dh_public(&e_r),
        "(b): its ephemeral key is made from the bytes after Y"
    );
    pair.settle(1_000);
    // (c) Given X 33 times and then other bytes, as an initiator: no INIT, and no byte
    // after the 33rd X is taken.
    let x = in_use(&pair.a, &pair.b_id);
    pair.a_entropy
        .give(&[x.repeat(33), vec![0x75; 96]].concat());
    let broken = pair.a.counters().randomness_broken;
    let mut out = Output::default();
    let refused = pair
        .a
        .connect_by_hand(&P, &pair.b_id, 2_000, &mut pair.a_entropy, &mut out);
    assert!(refused.is_err(), "(c): no handshake is started");
    assert!(out.send.is_empty(), "(c): no INIT");
    let mut all_x = vec![("index again", true); 33];
    all_x[0] = ("init index", true);
    assert_eq!(pair.a_entropy.log, all_x, "(c): 33 draws of an index");
    assert_eq!(
        pair.a_entropy.given, [0x75; 96],
        "(c): no byte after the 33rd X was taken"
    );
    assert_eq!(pair.a.counters().randomness_broken, broken + 1);
    assert_eq!(pair.a.counters().randomness_broken_last_ms, Some(2_000));
    pair.a_entropy.given.clear();
    // (c) As a responder: no RESP, and no byte after the 33rd X is taken.
    let mut out = Output::default();
    pair.a
        .connect_by_hand(&P, &pair.b_id, 3_000, &mut pair.a_entropy, &mut out)
        .expect("(c): A starts a handshake");
    pair.a_out.extend(out.send.into_iter().map(|d| d.bytes));
    assert_eq!(pair.a_out.len(), 1, "(c): A's INIT");
    let x = in_use(&pair.b, &pair.a_id);
    pair.b_entropy
        .give(&[x.repeat(33), vec![0x76; 64]].concat());
    let broken = pair.b.counters().randomness_broken;
    pair.a_to_b(3_000);
    assert!(pair.b_out.is_empty(), "(c): no RESP");
    all_x[0] = ("resp index", true);
    assert_eq!(pair.b_entropy.log, all_x, "(c): 33 draws of an index");
    assert_eq!(
        pair.b_entropy.given, [0x76; 64],
        "(c): no byte after the 33rd X was taken"
    );
    assert_eq!(pair.b.counters().randomness_broken, broken + 1);
    assert_eq!(pair.b.counters().randomness_broken_last_ms, Some(3_000));
}

/// N74 (§4.9, §5, draft 70): `DEAD_AFTER` is for a joiner's newest join session. (a) A
/// join frame sent at 1 s that nothing answers: at 16 s the joiner starts a new join
/// handshake, with the same `S_i` and the same join key (the hub completes it), and
/// keeps the session meanwhile; 16 s is an instant it asks to be run at. (b) After a
/// `J_DONE` was delivered on that session it starts none, at 16 s or later, and asks
/// for no instant it has nothing to do at.
#[test]
fn n74_dead_after_on_a_joiners_join_session() {
    for suite in [Suite::AesGcm, Suite::ChaChaPoly] {
        let what = format!("{suite:?}");
        // (a)
        let mut j = Joining::new(suite);
        j.first();
        let first = j.joiner_slot(Slot::RestrictedMine).expect("a session").0;
        let (r, sent) = j.joiner_sends(J_HELLO, 1_000);
        r.expect("a join frame");
        assert_eq!(types(&sent), [0x06], "{what}");
        let quiet = j.joiner.tick(&P, 15_999, &mut j.je);
        assert!(
            !types(&quiet.send).contains(&0x01),
            "{what}: not before 16 s"
        );
        assert_eq!(
            j.joiner.next_deadline(),
            Some(16_000),
            "{what}: it asks for 16 s"
        );
        let dead = j.joiner.tick(&P, 16_000, &mut j.je);
        assert_eq!(
            types(&dead.send),
            [0x01],
            "{what}: a new join handshake at 16 s"
        );
        assert_eq!(
            j.joiner_slot(Slot::RestrictedMine).map(|s| s.0),
            Some(first),
            "{what}: the session is kept meanwhile"
        );
        let init = dead.send[0].bytes.clone();
        j.finish(&init, 16_000, |_| Vec::new());
        let second = j.joiner_slot(Slot::RestrictedMine).expect("a session").0;
        assert_ne!(
            second, first,
            "{what}: the hub took it: the same S_i and join key"
        );
        // (b)
        let mut j = Joining::new(suite);
        j.first();
        let (r, sent) = j.hub_sends(J_DONE, 500);
        r.expect("J_DONE");
        let got = j
            .joiner
            .datagram_in(&P, &sent[0].bytes, source(), 500, &mut j.je);
        assert_eq!(got.control.len(), 1, "{what}: J_DONE is delivered");
        let (r, sent) = j.joiner_sends(GET_ENTRIES, 1_000);
        r.expect("a frame after J_DONE");
        assert_eq!(types(&sent), [0x06], "{what}");
        for at in [15_999, 16_000, 16_001, 30_000, 60_000, 119_000] {
            let out = j.joiner.tick(&P, at, &mut j.je);
            assert!(
                !types(&out.send).contains(&0x01),
                "{what}: no join handshake at {at}"
            );
            assert!(
                j.joiner.next_deadline().is_none_or(|next| next > at),
                "{what}: at {at} it asks for {:?}, where it has nothing to do",
                j.joiner.next_deadline()
            );
        }
    }
}

/// N67 (a) (§4, draft 65): an initiator that draws an index in use draws again and
/// sends its INIT at once under the second value.
#[test]
fn n67_a_an_initiator_draws_an_index_in_use_again() {
    let mut j = Joining::new(Suite::AesGcm);
    j.first();
    let x = j.joiner_slot(Slot::RestrictedMine).expect("a session").0;
    let y = 0x0BAD_F00D;
    j.je.init.push_back(x);
    j.je.again.push_back(y);
    let (r, sent) = j.joiner_sends(J_HELLO, 121_000);
    r.expect("the frame is sent");
    assert_eq!(types(&sent), [0x06, 0x01], "the INIT goes at once");
    assert_eq!(index_of(&sent[1].bytes), y, "under the second draw");
    assert_eq!(j.je.asked_again, 1);
    // And the handshake under it completes.
    j.finish(&sent[1].bytes.clone(), 121_000, |_| Vec::new());
    assert_eq!(j.joiner_slot(Slot::RestrictedMine).map(|s| s.0), Some(y));
}

/// N67 (b): a responder that draws an index in use draws again; no RESP carries the
/// value in use, and the handshake completes under the second.
#[test]
fn n67_b_a_responder_draws_an_index_in_use_again() {
    let mut j = Joining::new(Suite::AesGcm);
    j.first();
    let x = j.hub_slot(Slot::RestrictedTheirs).expect("a session").0;
    let y = 0x0BAD_CAFE;
    j.he.resp.push_back(x);
    j.he.again.push_back(y);
    let (r, sent) = j.joiner_sends(J_HELLO, 121_000);
    r.expect("the frame is sent");
    let resp = j
        .hub
        .datagram_in(&P, &sent[1].bytes, source(), 121_000, &mut j.he);
    assert_eq!(types(&resp.send), [0x02]);
    assert_eq!(
        index_of(&resp.send[0].bytes),
        y,
        "the RESP carries the second draw"
    );
    assert_eq!(j.he.asked_again, 1);
    let conf = j
        .joiner
        .datagram_in(&P, &resp.send[0].bytes, source(), 121_000, &mut j.je);
    let ack = j
        .hub
        .datagram_in(&P, &conf.send[0].bytes, source(), 121_000, &mut j.he);
    assert_eq!(ack.send.len(), 1, "the handshake completes");
    assert_eq!(j.hub_slot(Slot::RestrictedTheirs).map(|s| s.0), Some(y));
}

/// N67 (c): what drawing again cannot reach, and §4.5 step 5 does. A hub keeps nothing
/// for a RESP it has sent, so two RESPs can be out under one index. The first CONF makes
/// the session; the second, for another principal, is dropped and makes none.
#[test]
fn n67_c_two_resps_out_under_one_index_and_the_second_conf_is_dropped() {
    let v = vector("v03-v14-join");
    let code = normalize_code(v.get("suite 1").get("join code").text()).expect("a code");
    let id = invite_id(&P, &NETWORK, &code);
    let psk = join_psk(&P, &NETWORK, &code, &id).expect("ok");
    let (wj, wh) = (who(true), who(false));
    let (mut je, mut he) = (Chosen::default(), Chosen::default());
    let mut hub = machine_of(&wh, true, Suite::AesGcm, &mut he);
    let principal = hub.add_invite(id, Zeroizing::new(*psk));
    // A member of the hub's roster besides the joiner: the second initiator.
    let wm = Who {
        peer_id: [0x4D; 16],
        secret: [0x03; 32],
        kem_seed: [0x08; 64],
    };
    let mut me = Chosen::default();
    let mut member_machine = machine_of(&wm, false, Suite::AesGcm, &mut me);
    hub.set_member(member(&wm), KeyStore::default());
    member_machine.set_member(member(&wh).hub(true), KeyStore::default());
    let mut joiner = machine_of(&wj, false, Suite::AesGcm, &mut je);
    joiner.join_held(P.dh_public(&wh.secret), id, Zeroizing::new(*psk));

    let z = 0x5A5A_5A5A;
    he.resp.push_back(z);
    he.resp.push_back(z);
    let mut out = Output::default();
    joiner
        .connect(&P, &principal, 0, &mut je, &mut out)
        .expect("the joiner starts");
    let resp_j = hub.datagram_in(&P, &out.send[0].bytes, source(), 0, &mut he);
    let mut out = Output::default();
    member_machine
        .connect(&P, &wh.peer_id, 0, &mut me, &mut out)
        .expect("the member starts");
    let resp_m = hub.datagram_in(&P, &out.send[0].bytes, source(), 0, &mut he);
    assert_eq!(
        (
            index_of(&resp_j.send[0].bytes),
            index_of(&resp_m.send[0].bytes)
        ),
        (z, z),
        "two RESPs are out under one index: neither was in use when it was drawn"
    );
    assert_eq!(he.asked_again, 0);
    let conf_j = joiner.datagram_in(&P, &resp_j.send[0].bytes, source(), 0, &mut je);
    let conf_m = member_machine.datagram_in(&P, &resp_m.send[0].bytes, source(), 0, &mut me);
    let ack = hub.datagram_in(&P, &conf_j.send[0].bytes, source(), 0, &mut he);
    assert_eq!(ack.send.len(), 1, "the first CONF makes the session");
    assert_eq!(hub.indexes(), 1);
    let dropped = hub.counters().dropped;
    let none = hub.datagram_in(&P, &conf_m.send[0].bytes, source(), 0, &mut he);
    assert!(
        none.send.is_empty(),
        "the second CONF is answered with nothing"
    );
    assert_eq!(hub.counters().dropped, dropped + 1, "dropped and counted");
    assert_eq!(hub.indexes(), 1, "and no second session under that index");
    assert_eq!(
        hub.session(&principal, Slot::RestrictedTheirs).map(|s| s.0),
        Some(z)
    );
    assert!(hub.session(&wm.peer_id, Slot::RestrictedTheirs).is_none());
}

/// N67 (d) (§4, draft 66): a machine given an index in use for every draw stops after the
/// first and 32 more. As an initiator it sends no INIT; as a responder it sends no RESP
/// and nothing else. Each counts one broken-source event, and the session whose index
/// was drawn is untouched.
#[test]
fn n67_d_after_32_further_draws_in_use_the_machine_stops_and_counts_it() {
    // The initiator.
    let mut j = Joining::new(Suite::AesGcm);
    j.first();
    let x = j.joiner_slot(Slot::RestrictedMine).expect("a session").0;
    j.je.init.push_back(x);
    j.je.again.extend(std::iter::repeat_n(x, 32));
    assert_eq!(j.joiner.counters().randomness_broken, 0);
    assert_eq!(j.joiner.counters().randomness_broken_last_ms, None);
    let (r, sent) = j.joiner_sends(J_HELLO, 121_000);
    r.expect("the frame is sent on the session it has");
    assert_eq!(types(&sent), [0x06], "the frame and no INIT");
    assert_eq!(j.je.asked_again, 32, "32 further draws, and no 33rd");
    assert_eq!(j.joiner.counters().randomness_broken, 1);
    // "With the count and when the last one was" (§4, draft 104).
    assert_eq!(j.joiner.counters().randomness_broken_last_ms, Some(121_000));
    assert_eq!(j.joiner_slot(Slot::RestrictedMine).map(|s| s.0), Some(x));
    // A later attempt draws anew: with a value that is free it goes.
    let (_, sent) = j.joiner_sends(J_HELLO, 122_000);
    assert_eq!(
        types(&sent),
        [0x06, 0x01],
        "the next attempt, on a free index"
    );
    assert_eq!(j.joiner.counters().randomness_broken, 1);
    assert_eq!(
        j.joiner.counters().randomness_broken_last_ms,
        Some(121_000),
        "an attempt that goes moves neither"
    );

    // The responder.
    let mut j = Joining::new(Suite::AesGcm);
    j.first();
    let x = j.hub_slot(Slot::RestrictedTheirs).expect("a session").0;
    let (_, sent) = j.joiner_sends(J_HELLO, 121_000);
    assert_eq!(types(&sent), [0x06, 0x01]);
    j.he.resp.push_back(x);
    j.he.again.extend(std::iter::repeat_n(x, 32));
    let got = j
        .hub
        .datagram_in(&P, &sent[1].bytes, source(), 121_000, &mut j.he);
    assert!(got.send.is_empty(), "no RESP and nothing else");
    assert_eq!(j.he.asked_again, 32);
    assert_eq!(j.hub.counters().randomness_broken, 1);
    assert_eq!(j.hub.counters().randomness_broken_last_ms, Some(121_000));
    assert_eq!(j.hub_slot(Slot::RestrictedTheirs).map(|s| s.0), Some(x));
    assert_eq!(
        j.hub.indexes(),
        1,
        "the session is untouched, and no other index is held"
    );
}

/// A gate that panics on an INIT while its flag is set, and is otherwise open: a panic
/// inside the endpoint's handling of a packet, as a caller that catches panics sees one.
struct PanicGate(std::rc::Rc<Cell<bool>>);

impl k5p::responder::Gate for PanicGate {
    fn before(
        &mut self,
        _facts: &k5p::responder::InitFacts,
        _now_ms: u64,
    ) -> k5p::responder::Before {
        assert!(!self.0.get(), "the gate's panic, on purpose");
        k5p::responder::Before::Open { repeat: false }
    }

    fn after(
        &mut self,
        _facts: &k5p::responder::InitFacts,
        _principal: &[u8; 16],
        _repeat: bool,
        _now_ms: u64,
    ) -> k5p::responder::After {
        k5p::responder::After::Answer
    }
}

/// A panic caught while a relayed packet was handled (its
/// path set naming one peer, relay §4 peer step 4) must not leave that name set for the
/// next packet. B handles A's INIT in an envelope naming another peer, and panics; then
/// the same INIT, not relayed, must be answered: no name holds it back.
#[test]
fn a_panic_inside_a_relayed_packet_leaves_no_peer_named_for_the_next() {
    let (wa, wb) = (who(true), who(false));
    let mut a_entropy = Counting::default();
    let mut b_entropy = Counting::default();
    let mut a = endpoint(&wa, false, &mut a_entropy);
    a.set_member(member(&wb), KeyStore::default());
    let panic = std::rc::Rc::new(Cell::new(false));
    let me = Identity {
        peer_id: wb.peer_id,
        network_id: NETWORK,
        static_secret: Zeroizing::new(wb.secret),
        kem: P.kem_keygen(&wb.kem_seed),
        hub: false,
    };
    let mut b = Endpoint::new(
        &P,
        me,
        Config::default(),
        PanicGate(panic.clone()),
        &mut b_entropy,
        0,
    );
    b.set_roster(7, [0x1A; 8]);
    b.set_member(member(&wa), KeyStore::default());

    let mut out = Output::default();
    a.connect(&P, &wb.peer_id, 0, &mut a_entropy, &mut out)
        .expect("A starts a handshake");
    let init = out.send.remove(0).bytes;
    assert_eq!(init[0], 0x01, "an INIT");

    // In an envelope whose path set names another peer: the gate panics, caught.
    let mut name = source();
    name.addr = [0xFF; 16];
    name.port = 0;
    panic.set(true);
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut bytes = init.clone();
        let mut out = Output::default();
        b.relayed_datagram_in_place(
            &P,
            &mut bytes,
            name,
            &[0x77; 16],
            0,
            &mut b_entropy,
            &mut out,
        )
    }));
    assert!(
        caught.is_err(),
        "the gate panicked inside the relayed handling"
    );
    panic.set(false);

    // The same INIT, not relayed: B answers A with a RESP.
    let mut bytes = init.clone();
    let mut out = Output::default();
    b.datagram_in_place(&P, &mut bytes, source(), 0, &mut b_entropy, &mut out);
    assert!(
        out.send.iter().any(|d| d.bytes.first() == Some(&0x02)),
        "B answered no RESP: a peer named by the panicked envelope still held it back \
         (sent {:?}, counters {:?})",
        out.send.iter().map(|d| d.bytes.first()).collect::<Vec<_>>(),
        b.counters()
    );
}

/// A direct address a NAT wrote in place of the one A sent its INIT to.
fn rewritten() -> Source {
    let mut addr = [0u8; 16];
    addr[10..12].copy_from_slice(&[0xff, 0xff]);
    addr[12..].copy_from_slice(&[198, 18, 0, 77]);
    Source { addr, port: 40_001 }
}

/// The `resp_from` of every session in `events` that became Established, with its kind.
fn resp_froms(events: &[Event]) -> Vec<(Kind, Option<RespFrom>)> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Established {
                kind, resp_from, ..
            } => Some((*kind, *resp_from)),
            _ => None,
        })
        .collect()
}

/// `k5p-paths-v1.md` §1, cause 3 (the initiator's path to the address an
/// accepted RESP came from). A's INIT goes to B's address; the RESP comes back from
/// another address and port, as behind a NAT, on A's socket 7. `Event::Established`
/// comes later, at B's first authenticated packet, which arrives from the address A sent
/// to by the entry that names no socket: the event still gives the RESP's own source,
/// with its port, and the socket the RESP arrived on. The next session's RESP comes by
/// the plain entry, and its event says so: no socket, and none left over from the first.
#[test]
fn a_resp_from_a_rewritten_address_is_reported_as_it_arrived() {
    let mut pair: Pair<Counting> = Pair::new(false);
    // Where A's handshakes with B go: the INIT's destination.
    assert!(pair.a.handshake_target_changed(&pair.b_id, &source()));
    assert_eq!(pair.a.handshake_target(&pair.b_id), Some(source()));
    pair.a_connects(0);
    pair.a_to_b(0);
    let resp = pair.b_out.pop_front().expect("B answers the INIT");
    assert_eq!(resp.first(), Some(&0x02), "a RESP");
    assert!(pair.b_out.is_empty(), "and nothing else");
    let mut bytes = resp.clone();
    let mut out = Output::default();
    let opened = pair.a.datagram_in_place_on(
        &P,
        &mut bytes,
        rewritten(),
        Local(7),
        0,
        &mut pair.a_entropy,
        &mut out,
    );
    assert!(opened.is_none(), "a RESP is no IP packet");
    assert!(
        resp_froms(&out.events).is_empty(),
        "the session is not Established at the RESP (§5)"
    );
    Pair::<Counting>::keep(out, &mut pair.a_out, &mut pair.a_got);
    pair.settle(0);
    assert_eq!(
        resp_froms(&pair.a_got.events),
        [
            (
                Kind::Restricted,
                Some(RespFrom {
                    source: rewritten(),
                    local: Some(Local(7)),
                })
            ),
            (
                Kind::Normal,
                Some(RespFrom {
                    source: source(),
                    local: None,
                })
            ),
        ],
        "each session A initiated, with its own RESP's source and socket"
    );
}

/// A session this machine ANSWERED carries no address. A responder takes none
/// from a handshake (`k5p-paths-v1.md` §3), even when its caller names the socket of
/// every datagram it gives.
#[test]
fn a_session_this_machine_answered_carries_no_resp_address() {
    let mut pair: Pair<Counting> = Pair::new(false);
    pair.a_connects(0);
    let mut rounds = 0;
    while !pair.a_out.is_empty() || !pair.b_out.is_empty() {
        if let Some(mut bytes) = pair.a_out.pop_front() {
            let mut out = Output::default();
            pair.b.datagram_in_place_on(
                &P,
                &mut bytes,
                source(),
                Local(3),
                0,
                &mut pair.b_entropy,
                &mut out,
            );
            Pair::<Counting>::keep(out, &mut pair.b_out, &mut pair.b_got);
        }
        if !pair.b_out.is_empty() {
            pair.b_to_a(0);
        }
        rounds += 1;
        assert!(rounds < 1_000, "the two endpoints never stop talking");
    }
    assert_eq!(
        resp_froms(&pair.b_got.events),
        [(Kind::Restricted, None), (Kind::Normal, None)],
        "B answered both"
    );
    let plain = Some(RespFrom {
        source: source(),
        local: None,
    });
    assert_eq!(
        resp_froms(&pair.a_got.events),
        [(Kind::Restricted, plain), (Kind::Normal, plain)],
        "A initiated both, and was given no socket"
    );
}

/// B's new static keys (secret 29..., ML-KEM seed 2A...) as A's record of B names them.
fn b_rotated() -> Member {
    member(&Who {
        peer_id: who(false).peer_id,
        secret: [0x29; 32],
        kem_seed: [0x2A; 64],
    })
}

fn b_submits(pair: &mut Pair<Counting>) {
    pair.b
        .submit_rotation(&P, Zeroizing::new([0x29; 32]), P.kem_keygen(&[0x2A; 64]));
}

fn established(out: &Output) -> usize {
    out.events
        .iter()
        .filter(|e| matches!(e, Event::Established { .. }))
        .count()
}

/// Control §3.4, draft 134: once B withdraws the rotation it submitted, an INIT
/// addressed to the withdrawn key is dropped; with none submitted the call changes
/// nothing.
#[test]
fn an_init_to_a_withdrawn_key_is_dropped() {
    let mut pair: Pair<Counting> = Pair::new(false);
    assert!(!pair.b.withdraw_rotation(), "nothing submitted: no change");
    b_submits(&mut pair);
    assert!(pair.b.withdraw_rotation());
    assert!(!pair.b.withdraw_rotation(), "withdrawn already");
    pair.a.set_member(b_rotated(), KeyStore::default());
    pair.a_connects(0);
    pair.a_to_b(0);
    assert!(
        pair.b_out.is_empty(),
        "B answers no INIT to the withdrawn key"
    );
    assert_eq!(established(&pair.b_got), 0);
}

/// The stated limit: a handshake an INIT under the key began before the withdrawal
/// completes.
#[test]
fn a_handshake_begun_before_the_withdrawal_completes() {
    let mut pair: Pair<Counting> = Pair::new(false);
    b_submits(&mut pair);
    pair.a.set_member(b_rotated(), KeyStore::default());
    pair.a_connects(0);
    pair.a_to_b(0);
    assert!(!pair.b_out.is_empty(), "answered while submitted");
    assert!(pair.b.withdraw_rotation());
    pair.settle(0);
    assert!(established(&pair.a_got) >= 1, "A's session");
    assert!(established(&pair.b_got) >= 1, "B's session");
}

/// The current key, and the sessions made with it, are untouched by a withdrawal; and
/// a later submission works as the first did.
#[test]
fn a_withdrawal_leaves_the_current_key_and_a_later_submission_works() {
    let mut pair = connected(false);
    let before = pair.b.session(&pair.a_id, Slot::Current);
    assert!(before.is_some(), "a session on the current key");
    b_submits(&mut pair);
    assert!(pair.b.withdraw_rotation());
    assert_eq!(
        pair.b.session(&pair.a_id, Slot::Current),
        before,
        "untouched"
    );
    // A later submission, to other keys, is answered as the first was.
    let mut fresh: Pair<Counting> = Pair::new(false);
    fresh
        .b
        .submit_rotation(&P, Zeroizing::new([0x2B; 32]), P.kem_keygen(&[0x2C; 64]));
    assert!(fresh.b.withdraw_rotation());
    fresh
        .b
        .submit_rotation(&P, Zeroizing::new([0x2B; 32]), P.kem_keygen(&[0x2C; 64]));
    fresh.a.set_member(
        member(&Who {
            peer_id: who(false).peer_id,
            secret: [0x2B; 32],
            kem_seed: [0x2C; 64],
        }),
        KeyStore::default(),
    );
    fresh.a_connects(0);
    fresh.settle(0);
    assert!(
        established(&fresh.b_got) >= 1,
        "the new submission is answered"
    );
}

/// Control §3.4: a start that finds the binding applied keeps no previous key. B's
/// session made with the old key before the call is erased and told; an INIT to the old
/// key is dropped from then; B initiates with the new key, whatever epoch A showed; and
/// with nothing submitted the call changes nothing.
#[test]
fn applied_at_a_start_no_previous_key_is_kept() {
    let mut idle: Pair<Counting> = Pair::new(false);
    assert!(
        !idle.b.apply_rotation_at_start(),
        "nothing submitted: no change"
    );
    let mut pair = connected(false);
    assert!(pair.b.session(&pair.a_id, Slot::Current).is_some());
    b_submits(&mut pair);
    assert!(pair.b.apply_rotation_at_start());
    assert!(
        pair.b.session(&pair.a_id, Slot::Current).is_none(),
        "the old key's session is erased"
    );
    let out = pair.b.tick(&P, 1, &mut pair.b_entropy);
    assert!(
        out.events
            .iter()
            .any(|e| matches!(e, Event::Erased { peer, .. } if *peer == pair.a_id)),
        "and told: {:?}",
        out.events
    );
    assert_ne!(
        pair.b.next_deadline(),
        Some(86_400_000),
        "no previous key's time is left"
    );
    // An INIT to the old key: dropped at once, not for 24 hours.
    let mut old: Pair<Counting> = Pair::new(false);
    b_submits(&mut old);
    assert!(old.b.apply_rotation_at_start());
    old.a_connects(10);
    old.a_to_b(10);
    assert!(old.b_out.is_empty(), "the old key is not answered");
    // B initiates with the new key toward A, whose record of B names it; A showed the
    // epoch 7, below no entry's: the new key all the same.
    let mut new: Pair<Counting> = Pair::new(false);
    b_submits(&mut new);
    assert!(new.b.apply_rotation_at_start());
    new.a.set_member(b_rotated(), KeyStore::default());
    new.b_connects(10);
    new.b_to_a(10);
    assert!(
        !new.a_out.is_empty(),
        "A answers B's INIT under the new key"
    );
}

/// Applied at a start while a handshake of B's own is in flight under the old key: it
/// is abandoned. A's RESP to it makes no session at B, and B sends no CONF.
#[test]
fn applied_at_a_start_a_handshake_in_flight_is_abandoned() {
    let mut pair: Pair<Counting> = Pair::new(false);
    b_submits(&mut pair);
    pair.b_connects(0);
    assert!(pair.b.apply_rotation_at_start());
    pair.b_to_a(0);
    assert!(!pair.a_out.is_empty(), "A answers the INIT");
    pair.a_to_b(0);
    assert!(pair.b_out.is_empty(), "B sends no CONF");
    assert!(pair.b.session(&pair.a_id, Slot::Current).is_none());
    assert_eq!(established(&pair.b_got), 0, "nothing established at B");
}

/// B's next handshake with A, started by hand at `now`, as one INIT; whether a machine
/// that knows B by its NEW static key alone answers it. (It does only if the INIT was
/// made with that key: an `S_i` no record names is dropped at §4.1 step 6.)
fn next_init_is_under_the_new_key(pair: &mut Pair<Counting>, now: u64) -> bool {
    pair.b_out.clear();
    pair.b_connects(now);
    let init = pair.b_out.pop_front().expect("B's INIT");
    pair.b_out.clear();
    let mut entropy = Counting::default();
    let mut fresh = endpoint(&who(true), false, &mut entropy);
    fresh.set_member(b_rotated(), KeyStore::default());
    let out = fresh.datagram_in(&P, &init, source(), now, &mut entropy);
    !out.send.is_empty()
}

/// B's handshake with A under way gives up: nothing of it is delivered, and the clock
/// runs past §9.1's last resend.
fn let_it_give_up(pair: &mut Pair<Counting>, from: u64) -> u64 {
    let mut now = from;
    for _ in 0..400 {
        now += 100;
        pair.tick(now);
        pair.a_out.clear();
        pair.b_out.clear();
    }
    now
}

/// Control §3.4, K5P §2: the alternation between the two static keys is for a peer
/// that is behind. B rotated at the entry's epoch 7 and A's payload showed 7: A has the
/// entry. B's handshake with its new key gives up; its next one is made with the new
/// key again, not the old one. (Before this, any give-up while a previous key was held
/// made the next attempt use "the other key", so a peer that had the entry was tried
/// with the old one, and a first contact was then stuck on it.)
#[test]
fn a_give_up_toward_a_peer_that_has_the_entry_does_not_bring_the_old_key_back() {
    let mut pair = connected(false);
    b_submits(&mut pair);
    assert!(pair.b.apply_rotation(7));
    assert!(
        next_init_is_under_the_new_key(&mut pair, 1_000),
        "the first attempt after the rotation: the new key"
    );
    let now = let_it_give_up(&mut pair, 1_000);
    assert!(
        next_init_is_under_the_new_key(&mut pair, now),
        "after a give-up: the new key still"
    );
    let now = let_it_give_up(&mut pair, now);
    assert!(
        next_init_is_under_the_new_key(&mut pair, now),
        "and after another"
    );
}

/// The same toward a peer that is behind (the entry's epoch is 8 and A's payload showed
/// 7): the old key first; after a give-up the new one; after another, the old one again.
#[test]
fn toward_a_peer_that_is_behind_the_two_keys_alternate_at_each_give_up() {
    let mut pair = connected(false);
    b_submits(&mut pair);
    assert!(pair.b.apply_rotation(8));
    assert!(
        !next_init_is_under_the_new_key(&mut pair, 1_000),
        "the first attempt: the old key"
    );
    let now = let_it_give_up(&mut pair, 1_000);
    assert!(
        next_init_is_under_the_new_key(&mut pair, now),
        "after a give-up: the new key"
    );
    let now = let_it_give_up(&mut pair, now);
    assert!(
        !next_init_is_under_the_new_key(&mut pair, now),
        "after another: the old key again"
    );
}

/// `session_old_key`: `None` for a slot with no session; false for a session made with
/// current keys; true once this machine's rotation is applied, for the sessions it held.
#[test]
fn a_session_says_whether_it_was_made_with_a_previous_static_key() {
    let mut pair = connected(false);
    assert_eq!(pair.b.session_old_key(&pair.a_id, Slot::Previous), None);
    assert_eq!(
        pair.b.session_old_key(&pair.a_id, Slot::Current),
        Some(false)
    );
    b_submits(&mut pair);
    assert_eq!(
        pair.b.session_old_key(&pair.a_id, Slot::Current),
        Some(false),
        "a submitted rotation changes nothing yet"
    );
    assert!(pair.b.apply_rotation(8));
    assert_eq!(
        pair.b.session_old_key(&pair.a_id, Slot::Current),
        Some(true)
    );
    // At A, which is told B's new record: its session with B was made with what is now
    // B's previous key.
    assert_eq!(
        pair.a.session_old_key(&pair.b_id, Slot::Current),
        Some(false)
    );
    pair.a.set_member(b_rotated(), KeyStore::default());
    assert_eq!(
        pair.a.session_old_key(&pair.b_id, Slot::Current),
        Some(true)
    );
}

/// K5P §2 (draft 98), a first contact after a rotation. B rotated its static keys (the
/// entry's epoch is 8); A has the entry and B's new record, and its payload shows 8. B
/// has never heard A, so its first handshake is made with its OLD key: the session is
/// restricted and, made with a previous key, runs no exchange. Its RESP showed that A
/// has the entry, so B starts a new handshake at once with its new key; the exchange
/// runs on that session and the pair has a normal session in the same instant, not
/// after `RESTRICTED_AFTER`.
#[test]
fn a_first_contact_after_a_rotation_is_normal_after_one_more_handshake() {
    let mut pair: Pair<Counting> = Pair::new(false);
    b_submits(&mut pair);
    assert!(pair.b.apply_rotation(8));
    pair.b.set_roster(8, [0x1B; 8]);
    pair.a.set_member(b_rotated(), KeyStore::default());
    pair.a.set_roster(8, [0x1B; 8]);
    pair.b_connects(1_000);
    pair.settle(1_000);
    for (who, end, peer) in [("A", &pair.a, &pair.b_id), ("B", &pair.b, &pair.a_id)] {
        assert_eq!(
            end.session(peer, Slot::Current).map(|s| s.1),
            Some(Kind::Normal),
            "{who}: a normal session in the instant of the first contact"
        );
        assert_eq!(
            end.session_old_key(peer, Slot::Current),
            Some(false),
            "{who}: made with the current keys"
        );
        assert_eq!(
            restricted_of(end, peer),
            (None, None),
            "{who}: no restricted session left"
        );
    }
}

/// K5P §2 (draft 98), a pair that had a normal session and a pair key. B rotates; A's
/// last payload was from before the entry, so B's next handshake is made with its OLD
/// key: a normal session (the pair key is named and held) in which no exchange runs.
/// Its RESP shows that A has the entry: B starts a new handshake at once with its new
/// key, and the exchange the rotation owes runs on that session, not at the next rekey.
#[test]
fn after_a_rotation_the_exchange_it_owes_runs_at_once() {
    let mut pair = connected(false);
    let keys_before = pair
        .a_got
        .events
        .iter()
        .chain(&pair.b_got.events)
        .filter(|e| matches!(e, Event::KeysChanged { .. }))
        .count();
    b_submits(&mut pair);
    assert!(pair.b.apply_rotation(8));
    pair.b.set_roster(8, [0x1B; 8]);
    pair.a.set_member(b_rotated(), KeyStore::default());
    pair.a.set_roster(8, [0x1B; 8]);
    assert_eq!(
        pair.b.session_old_key(&pair.a_id, Slot::Current),
        Some(true)
    );
    pair.b_connects(1_000);
    pair.settle(1_000);
    for (who, end, peer) in [("A", &pair.a, &pair.b_id), ("B", &pair.b, &pair.a_id)] {
        assert_eq!(
            end.session(peer, Slot::Current).map(|s| s.1),
            Some(Kind::Normal),
            "{who}: a normal session"
        );
        assert_eq!(
            end.session_old_key(peer, Slot::Current),
            Some(false),
            "{who}: the current session is made with the current keys"
        );
    }
    let keys_after = pair
        .a_got
        .events
        .iter()
        .chain(&pair.b_got.events)
        .filter(|e| matches!(e, Event::KeysChanged { .. }))
        .count();
    assert!(
        keys_after > keys_before,
        "a pair-key exchange committed in that instant: the stored keys changed"
    );
}

/// The rule is for a handshake this machine began. B rotated; A shows the entry's epoch
/// but still addresses B's OLD key (its record of B is the old one). The session A made
/// is one made with a previous key at B, and B starts no handshake for it: A could not
/// check B's new key.
#[test]
fn an_old_key_session_this_machine_did_not_begin_starts_no_handshake() {
    let mut pair: Pair<Counting> = Pair::new(false);
    b_submits(&mut pair);
    assert!(pair.b.apply_rotation(8));
    pair.b.set_roster(8, [0x1B; 8]);
    pair.a.set_roster(8, [0x1B; 8]);
    pair.a_connects(1_000);
    pair.settle(1_000);
    assert_eq!(
        pair.b.session_old_key(&pair.a_id, Slot::RestrictedTheirs),
        Some(true),
        "A's session, made with B's previous key"
    );
    for now in [1_100, 2_100, 4_100] {
        pair.tick(now);
        assert!(
            !pair
                .b_out
                .iter()
                .any(|d| matches!(d.first(), Some(0x01 | 0x05 | 0x07))),
            "B starts no handshake of its own at {now} ms"
        );
        pair.settle(now);
    }
}

/// A device-key replacement (control §3.4, change `0x04`) at the machine that holds the
/// replaced one's record: the new record has another `peer_id` and the same static keys,
/// and the old one is removed. Whichever comes first, and whether the new `peer_id` is
/// below or above the old one, the static key names the new `peer_id` after both, and
/// the replaced machine, started again under it, comes to a normal session.
#[test]
fn a_replaced_device_keys_new_peer_id_keeps_its_static_key_whichever_comes_first() {
    for new_id in [[0x00; 16], [0xFF; 16]] {
        for admit_first in [true, false] {
            let what = format!(
                "new peer_id {:02x}…, admitted first: {admit_first}",
                new_id[0]
            );
            let mut pair: Pair<Counting> = Pair::new(true);
            let old = pair.a_id;
            assert_ne!(old, new_id);
            let wa = who(true);
            let replaced = Who {
                peer_id: new_id,
                secret: wa.secret,
                kem_seed: wa.kem_seed,
            };
            if admit_first {
                pair.b.set_member(member(&replaced), KeyStore::default());
                pair.b.remove_member(&old);
            } else {
                pair.b.remove_member(&old);
                pair.b.set_member(member(&replaced), KeyStore::default());
            }
            // A starts again under its new peer_id, with the same static keys.
            pair.a = endpoint(&replaced, false, &mut pair.a_entropy);
            pair.a
                .set_member(member(&who(false)).hub(true), KeyStore::default());
            pair.a_id = new_id;
            pair.a_connects(0);
            pair.settle(0);
            assert!(
                matches!(
                    pair.b.session(&new_id, Slot::Current),
                    Some((_, Kind::Normal))
                ),
                "the INIT is answered under the new peer_id, and a normal session made ({what})"
            );
            assert_eq!(pair.b.counters().dropped, 0, "nothing dropped ({what})");
            for slot in Slot::ALL {
                assert_eq!(pair.b.session(&old, slot), None, "{slot:?} ({what})");
            }
        }
    }
}
